//! One SigV4-signed call to any AWS service, driven by the bundled service table.
//! Replaces per-service SDK crates; only the credential chain comes from `aws-config`.

use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_credential_types::provider::ProvideCredentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;

use crate::error::{Result, ScanError};
use crate::services::Service;

/// One AWS call, so code that reads an account can run against a fake in tests.
pub trait Call: Sized {
    fn call(
        &self,
        svc: &Service,
        op: &str,
        method: &str,
        uri: &str,
        params: &[(&str, &str)],
    ) -> Outcome;
    /// The same credentials against another Region of the partition, for services
    /// with one endpoint per partition.
    fn in_region(&self, region: &str) -> Result<Self>;
}

impl Call for Caller {
    /// Calls `op`. Query and EC2 protocols send `params` in the form body; REST
    /// protocols send them as the query string of `method uri`; JSON sends them as
    /// an object of strings.
    fn call(
        &self,
        svc: &Service,
        op: &str,
        method: &str,
        uri: &str,
        params: &[(&str, &str)],
    ) -> Outcome {
        let (host, sign_region) = self.endpoint(svc);
        let mut attempt = 0;
        loop {
            let (req, body) = request(svc, op, uri, params);
            let url = format!("https://{host}{}", req.path_and_query);
            let mut headers = req.headers;
            headers.push(("host".into(), host.clone()));
            let outcome = match self.send(svc, &sign_region, method, &url, headers, body) {
                Ok(o) => o,
                Err(e) => Outcome::Failed(e),
            };
            attempt += 1;
            if !outcome.is_throttled() || attempt == MAX_ATTEMPTS {
                return outcome;
            }
            std::thread::sleep(std::time::Duration::from_millis(500 << attempt));
        }
    }

    fn in_region(&self, region: &str) -> Result<Self> {
        check_endpoint_parts(region, &self.dns_suffix)?;
        Ok(Self {
            creds: self.creds.clone(),
            region: region.into(),
            partition: partition_of(region),
            dns_suffix: self.dns_suffix.clone(),
            http: self.http.clone(),
        })
    }
}

/// SigV4 settings: S3 also signs the payload hash in `x-amz-content-sha256`, which it
/// requires on every request.
fn signing_settings(signing_name: &str) -> SigningSettings {
    let mut s = SigningSettings::default();
    if signing_name == "s3" {
        s.payload_checksum_kind = aws_sigv4::http_request::PayloadChecksumKind::XAmzSha256;
        s.percent_encoding_mode = aws_sigv4::http_request::PercentEncodingMode::Single;
        s.uri_path_normalization_mode = aws_sigv4::http_request::UriPathNormalizationMode::Disabled;
    }
    s
}

pub struct Caller {
    creds: Credentials,
    region: String,
    /// The partition of `region`, empty for a Region the bundled data does not know.
    partition: String,
    dns_suffix: String,
    http: reqwest::blocking::Client,
}

/// The parameter that carries the raw JSON body of a REST-JSON call.
pub const BODY: &str = "@body";

/// Throttled calls are retried with exponential backoff, about 15 s in total.
const MAX_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok(String),
    /// The service answered with an error code.
    Error(String),
    /// The host name does not resolve: the service has no endpoint in the region.
    NoEndpoint,
    Failed(String),
}

impl Outcome {
    pub fn is_denied(&self) -> bool {
        matches!(self, Outcome::Error(code)
            if code.starts_with("AccessDenied") || code.starts_with("Unauthorized"))
    }

    pub fn is_throttled(&self) -> bool {
        matches!(self, Outcome::Error(code)
            if code.contains("Throttl") || code == "TooManyRequestsException" || code == "RequestLimitExceeded")
    }

    /// The body of a successful call, or an error for anything else.
    pub fn body(self, what: &str) -> Result<String> {
        match self {
            Outcome::Ok(b) => Ok(b),
            o if o.is_denied() => Err(ScanError::Auth(format!("{what}: {o:?}"))),
            o => Err(ScanError::DataSource(format!("{what}: {o:?}"))),
        }
    }
}

impl Caller {
    pub fn new(
        region: &str,
        dns_suffix: &str,
        profile: Option<&str>,
        role_arn: Option<&str>,
        timeout: Duration,
    ) -> Result<Self> {
        check_endpoint_parts(region, dns_suffix)?;
        let creds = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| ScanError::DataSource(format!("cannot start runtime: {e}")))?
            .block_on(credentials(region, profile, role_arn))?;
        let http = reqwest::blocking::Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(10)))
            .timeout(timeout)
            // A redirect would carry the signed request and session token to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ScanError::DataSource(format!("cannot build HTTP client: {e}")))?;
        Ok(Self {
            creds,
            region: region.into(),
            partition: partition_of(region),
            dns_suffix: dns_suffix.into(),
            http,
        })
    }

    /// Whether a name that does not resolve shows that the service is not offered here.
    /// In ESC every service answers at `<prefix>.<region>.<suffix>` or at its row of
    /// [`GLOBAL_ENDPOINTS`], apart from the few in [`ESC_OTHER_HOSTS`]. Elsewhere newer
    /// services answer at `api.aws` hosts and a few at other forms, so a failed lookup
    /// of the regional name proves nothing.
    pub fn no_endpoint_means_not_offered(&self, prefix: &str) -> bool {
        shows_absence(&self.partition, prefix)
    }

    /// The host to call and the Region to sign for: `<prefix>.<region>.<suffix>`, except
    /// for services with one endpoint per partition.
    fn endpoint(&self, svc: &Service) -> (String, String) {
        endpoint(
            &self.partition,
            &svc.endpoint_prefix,
            &self.region,
            &self.dns_suffix,
        )
    }

    fn send(
        &self,
        svc: &Service,
        sign_region: &str,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: String,
    ) -> std::result::Result<Outcome, String> {
        let identity = self.creds.clone().into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(sign_region)
            .name(&svc.signing_name)
            .time(SystemTime::now())
            .settings(signing_settings(&svc.signing_name))
            .build()
            .map_err(|e| e.to_string())?
            .into();
        let signable = SignableRequest::new(
            method,
            url,
            headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            SignableBody::Bytes(body.as_bytes()),
        )
        .map_err(|e| e.to_string())?;
        let (signed, _) = sign(signable, &params)
            .map_err(|e| e.to_string())?
            .into_parts();
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let mut req = self.http.request(method, url).body(body);
        for (k, v) in headers.iter().filter(|(k, _)| k != "host") {
            req = req.header(k, v);
        }
        for (k, v) in signed.headers() {
            req = req.header(k, v);
        }
        let resp = match req.send() {
            Ok(r) => r,
            Err(e) if is_dns_failure(&e) => return Ok(Outcome::NoEndpoint),
            Err(e) => return Err(e.to_string()),
        };
        let status = resp.status();
        let header_code = resp
            .headers()
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.split(':').next().unwrap_or(s).to_string());
        let text = match super::http::read_capped(resp, super::http::MAX_BODY) {
            Ok(Some(b)) => String::from_utf8_lossy(&b).into_owned(),
            Ok(None) => {
                return Err(format!(
                    "response larger than {} bytes",
                    super::http::MAX_BODY
                ));
            }
            Err(e) => return Err(e.to_string()),
        };
        if status.is_success() {
            return Ok(Outcome::Ok(text));
        }
        match header_code.or_else(|| error_code(&text)) {
            // A denial keeps its message: SSM, for one, explains why it denied. So does a
            // validation error, whose code alone says nothing.
            Some(code)
                if code.starts_with("AccessDenied")
                    || code == "ValidationError"
                    || code == "ValidationException" =>
            {
                Ok(Outcome::Error(match error_message(&text) {
                    Some(m) => format!("{code}: {m}"),
                    None => code,
                }))
            }
            Some(code) => Ok(Outcome::Error(code)),
            None => Err(format!("HTTP {status} without an error code")),
        }
    }
}

struct Request {
    path_and_query: String,
    headers: Vec<(String, String)>,
}

fn request(svc: &Service, op: &str, uri: &str, params: &[(&str, &str)]) -> (Request, String) {
    match svc.protocol.as_str() {
        "query" | "ec2" => {
            let mut form = vec![("Action", op), ("Version", svc.api_version.as_str())];
            form.extend_from_slice(params);
            let body = encode(&form);
            let headers = vec![(
                "content-type".into(),
                "application/x-www-form-urlencoded; charset=utf-8".into(),
            )];
            (req("/", headers), body)
        }
        "json" => {
            let headers = vec![
                (
                    "x-amz-target".into(),
                    format!("{}.{op}", svc.target_prefix.as_deref().unwrap_or_default()),
                ),
                (
                    "content-type".into(),
                    format!(
                        "application/x-amz-json-{}",
                        svc.json_version.as_deref().unwrap_or("1.0")
                    ),
                ),
            ];
            // A body with lists or numbers is passed whole as the `BODY` parameter.
            if let Some((_, raw)) = params.iter().find(|(k, _)| *k == BODY) {
                return (req("/", headers), (*raw).to_string());
            }
            let body: serde_json::Map<String, serde_json::Value> = params
                .iter()
                .map(|(k, v)| ((*k).to_string(), serde_json::Value::from(*v)))
                .collect();
            (
                req("/", headers),
                serde_json::Value::Object(body).to_string(),
            )
        }
        // A REST-JSON body, such as Resource Explorer's, is passed as the `BODY` parameter.
        _ if params.iter().any(|(k, _)| *k == BODY) => {
            let body = params
                .iter()
                .find(|(k, _)| *k == BODY)
                .map_or("", |(_, v)| v);
            let rest: Vec<(&str, &str)> =
                params.iter().copied().filter(|(k, _)| *k != BODY).collect();
            let q = encode(&rest);
            let path = if q.is_empty() {
                uri.to_string()
            } else {
                format!("{uri}?{q}")
            };
            let headers = vec![("content-type".into(), "application/json".into())];
            (req(&path, headers), body.to_string())
        }
        _ => {
            let q = encode(params);
            let path = if q.is_empty() {
                uri.to_string()
            } else {
                format!("{uri}?{q}")
            };
            (req(&path, Vec::new()), String::new())
        }
    }
}

fn req(path_and_query: &str, headers: Vec<(String, String)>) -> Request {
    Request {
        path_and_query: path_and_query.into(),
        headers,
    }
}

/// RFC 3986 form encoding, as SigV4 expects.
fn encode(pairs: &[(&str, &str)]) -> String {
    let esc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", esc(k), esc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// `<Message>` for XML protocols, `message`/`Message` for JSON ones.
fn error_message(body: &str) -> Option<String> {
    if let Some(m) = xml_first(body, "Message") {
        return Some(m);
    }
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v["message"]
        .as_str()
        .or(v["Message"].as_str())
        .map(str::to_string)
}

/// `<Code>X</Code>` for XML protocols, `__type`/`code` for JSON ones.
fn error_code(body: &str) -> Option<String> {
    if let Some(c) = xml_first(body, "Code") {
        return Some(c);
    }
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let raw = v["__type"]
        .as_str()
        .or(v["code"].as_str())
        .or(v["Code"].as_str())?;
    Some(raw.rsplit('#').next().unwrap_or(raw).to_string())
}

/// Text of every `<tag>...</tag>` element. AWS responses carry no CDATA or attributes on
/// the elements read here, so a scan is enough.
pub fn xml_values(body: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    body.split(&open)
        .skip(1)
        .filter_map(|s| s.split_once(&close).map(|(v, _)| unescape(v)))
        .collect()
}

/// Text of the first `<tag>...</tag>` element.
pub fn xml_first(body: &str, tag: &str) -> Option<String> {
    xml_values(body, tag).into_iter().next()
}

/// The five named entities and numeric character references, in one pass, so an
/// escaped `&amp;` never starts a second reference.
fn unescape(s: &str) -> String {
    const NAMED: &[(&str, char)] = &[
        ("lt", '<'),
        ("gt", '>'),
        ("quot", '"'),
        ("apos", '\''),
        ("amp", '&'),
    ];
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let decoded = tail.split_once(';').and_then(|(name, after)| {
            let c = match name.strip_prefix('#') {
                Some(num) => char::from_u32(match num.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => num.parse().ok()?,
                })?,
                None => NAMED.iter().find(|(n, _)| *n == name)?.1,
            };
            Some((c, after))
        });
        match decoded {
            Some((c, after)) => {
                out.push(c);
                rest = after;
            }
            None => {
                out.push('&');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

/// DNS suffixes of AWS partitions. The endpoint host is checked against them before
/// any request is signed, so a signed request and session token never go elsewhere.
const AWS_DNS_SUFFIXES: &[&str] = &[
    "amazonaws.com",
    "amazonaws.com.cn",
    "amazonaws.eu",
    "c2s.ic.gov",
    "sc2s.sgov.gov",
    "cloud.adc-e.uk",
    "csp.hci.ic.gov",
];

const ESC_PARTITION: &str = "aws-eusc";

/// ESC services that the AWS SDK endpoint rules place under the partition's
/// `api.amazonwebservices.eu` hosts, outside the signing allowlist: a missing regional
/// name says nothing about them. From the endpoint rules, not from DNS, so a service
/// that launches later is already covered.
const ESC_OTHER_HOSTS: &[&str] = &[
    "account-access-runtime",
    "aidevops",
    "airflow-serverless",
    "api.iotmanagedintegrations",
    "application-signals",
    "arc-region-switch",
    "backup-search",
    "bcm-dashboards",
    "bcm-data-exports",
    "bcm-pricing-calculator",
    "bcm-recommended-actions",
    "budgets",
    "cassandra-streams",
    "ce",
    "continuum",
    "datazone",
    "dsql",
    "freetier",
    "gameliftstreams",
    "health",
    "health-agent",
    "interconnect",
    "invoicing",
    "kendra-ranking",
    "network-security-manager",
    "networkflowmonitor",
    "notifications",
    "notifications-contacts",
    "partnercentral-account",
    "partnercentral-benefits",
    "partnercentral-channel",
    "partnercentral-selling",
    "qbusiness",
    "route53globalresolver",
    "s3files",
    "supportauthz",
    "uxc",
    "workspaces-instances",
];

fn shows_absence(partition: &str, prefix: &str) -> bool {
    partition == ESC_PARTITION && !ESC_OTHER_HOSTS.contains(&prefix)
}

fn partition_of(region: &str) -> String {
    super::partition::facts(region)
        .map(|f| f.target_partition)
        .unwrap_or_default()
}

/// Services with one endpoint per partition, which no Region-named host reaches:
/// `(partition, endpoint prefix, host label, Region to sign for)`. The host is
/// `<prefix>.<label>.<suffix>`, or `<prefix>.<suffix>` for an empty label. From the
/// AWS SDK endpoint rules; the ignored test `global_endpoints_resolve` looks them up.
/// ESC serves IAM and Organizations in its one Region like any other service.
const GLOBAL_ENDPOINTS: &[(&str, &str, &str, &str)] = &[
    ("aws-eusc", "route53", "", "eusc-de-east-1"),
    ("aws-eusc", "cloudfront", "", "eusc-de-east-1"),
    ("aws", "iam", "", "us-east-1"),
    ("aws", "route53", "", "us-east-1"),
    ("aws", "cloudfront", "", "us-east-1"),
    ("aws", "waf", "", "us-east-1"),
    ("aws", "budgets", "", "us-east-1"),
    ("aws", "savingsplans", "", "us-east-1"),
    ("aws", "organizations", "us-east-1", "us-east-1"),
    ("aws", "account", "us-east-1", "us-east-1"),
    ("aws", "artifact", "us-east-1", "us-east-1"),
    ("aws", "billingconductor", "us-east-1", "us-east-1"),
    ("aws", "ce", "us-east-1", "us-east-1"),
    ("aws", "chime", "us-east-1", "us-east-1"),
    ("aws", "shield", "us-east-1", "us-east-1"),
    ("aws", "support", "us-east-1", "us-east-1"),
    ("aws", "tax", "us-east-1", "us-east-1"),
    ("aws", "networkmanager", "us-west-2", "us-west-2"),
    (
        "aws",
        "route53-recovery-control-config",
        "us-west-2",
        "us-west-2",
    ),
    ("aws-us-gov", "iam", "us-gov", "us-gov-west-1"),
    ("aws-us-gov", "route53", "us-gov", "us-gov-west-1"),
    (
        "aws-us-gov",
        "organizations",
        "us-gov-west-1",
        "us-gov-west-1",
    ),
    ("aws-us-gov", "artifact", "us-gov-west-1", "us-gov-west-1"),
    (
        "aws-us-gov",
        "networkmanager",
        "us-gov-west-1",
        "us-gov-west-1",
    ),
    ("aws-us-gov", "support", "us-gov-west-1", "us-gov-west-1"),
    ("aws-cn", "iam", "cn-north-1", "cn-north-1"),
    ("aws-cn", "support", "cn-north-1", "cn-north-1"),
    ("aws-cn", "route53", "", "cn-northwest-1"),
    ("aws-cn", "budgets", "", "cn-northwest-1"),
    (
        "aws-cn",
        "organizations",
        "cn-northwest-1",
        "cn-northwest-1",
    ),
    ("aws-cn", "account", "cn-northwest-1", "cn-northwest-1"),
    ("aws-cn", "ce", "cn-northwest-1", "cn-northwest-1"),
    ("aws-cn", "cloudfront", "cn-northwest-1", "cn-northwest-1"),
];

/// The host and the Region to sign for. The suffix was checked against
/// [`AWS_DNS_SUFFIXES`] and the Region against its pattern; the table's labels are
/// fixed text, so no new host form leaves the allowlist.
fn endpoint(partition: &str, prefix: &str, region: &str, suffix: &str) -> (String, String) {
    match GLOBAL_ENDPOINTS
        .iter()
        .find(|(p, s, ..)| *p == partition && *s == prefix)
    {
        Some((_, _, "", sign)) => (format!("{prefix}.{suffix}"), (*sign).into()),
        Some((_, _, label, sign)) => (format!("{prefix}.{label}.{suffix}"), (*sign).into()),
        None => (format!("{prefix}.{region}.{suffix}"), region.into()),
    }
}

fn check_endpoint_parts(region: &str, dns_suffix: &str) -> Result<()> {
    let region_ok = !region.is_empty()
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !region_ok {
        return Err(ScanError::DataSource(format!(
            "refusing to sign requests: invalid region {region:?}"
        )));
    }
    if !AWS_DNS_SUFFIXES.contains(&dns_suffix) {
        return Err(ScanError::DataSource(format!(
            "refusing to sign requests: {dns_suffix:?} is not an AWS DNS suffix"
        )));
    }
    Ok(())
}

fn is_dns_failure(e: &reqwest::Error) -> bool {
    let mut src: Option<&dyn std::error::Error> = Some(e);
    while let Some(s) = src {
        let msg = s.to_string();
        if msg.contains("dns error") || msg.contains("failed to lookup address") {
            return true;
        }
        src = s.source();
    }
    false
}

async fn credentials(
    region: &str,
    profile: Option<&str>,
    role_arn: Option<&str>,
) -> Result<Credentials> {
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new(region.to_string()));
    if let Some(p) = profile {
        check_profile(p).await?;
        loader = loader.profile_name(p);
    }
    let base = loader.load().await;
    let auth = |e: aws_credential_types::provider::error::CredentialsError| {
        let hint = match profile {
            Some(p) => format!(
                " Check that profile `{p}` can produce credentials, for example with `aws sts get-caller-identity --profile {p}`."
            ),
            None => " Pass --profile, or set AWS credentials in the environment.".into(),
        };
        ScanError::Auth(format!("cannot load credentials: {e}.{hint}"))
    };
    match role_arn {
        None => base
            .credentials_provider()
            .ok_or_else(|| ScanError::Auth("no credentials found".into()))?
            .provide_credentials()
            .await
            .map_err(auth),
        Some(arn) => aws_config::sts::AssumeRoleProvider::builder(arn)
            .session_name("preflight-cli")
            .configure(&base)
            .build()
            .await
            .provide_credentials()
            .await
            .map_err(auth),
    }
}

/// A named profile must exist in the AWS config or credentials file. Without this
/// check the SDK reports only that "the credential provider was not enabled".
async fn check_profile(name: &str) -> Result<()> {
    let env = aws_types::os_shim_internal::Env::real();
    let fs = aws_types::os_shim_internal::Fs::real();
    let set = aws_config::profile::load(&fs, &env, &Default::default(), None)
        .await
        .ok();
    if set.as_ref().is_some_and(|s| s.get_profile(name).is_some()) {
        return Ok(());
    }
    let known: Vec<&str> = set
        .as_ref()
        .map(|s| s.profiles().collect())
        .unwrap_or_default();
    Err(ScanError::Profile(missing_profile(name, &known)))
}

/// Names a close configured profile when there is one, so the user's other profile
/// names are not listed in an error that may be pasted elsewhere.
fn missing_profile(name: &str, known: &[&str]) -> String {
    match closest(name, known) {
        Some(c) => format!("profile `{name}` not found. Did you mean `{c}`?"),
        None => {
            format!("profile `{name}` not found (run `aws configure list-profiles` to see yours)")
        }
    }
}

/// The configured name sharing the longest prefix of at least 3 characters with
/// `name`, or within 2 edits of it. Ties go to the alphabetically first name.
fn closest<'a>(name: &str, known: &[&'a str]) -> Option<&'a str> {
    let prefix = |k: &str| {
        name.chars()
            .zip(k.chars())
            .take_while(|(a, b)| a == b)
            .count()
    };
    let mut sorted = known.to_vec();
    sorted.sort_unstable();
    let by_edit = sorted.iter().copied().find(|k| edits(name, k) <= 2);
    let by_prefix = sorted
        .iter()
        .copied()
        .filter(|k| prefix(k) >= 3)
        .max_by(|a, b| prefix(a).cmp(&prefix(b)).then(b.cmp(a)));
    by_edit.or(by_prefix)
}

/// Levenshtein distance.
fn edits(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = (prev + usize::from(ca != *cb)).min(row[j] + 1).min(cur + 1);
            prev = cur;
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services;

    #[test]
    fn xml_entities_are_decoded() {
        let body = "<Schema>{&quot;a&quot;:&quot;x&#xD;&#10;&amp;lt;&amp;quot;&#9731;&quot;}&#bad; & y</Schema>";
        assert_eq!(
            xml_values(body, "Schema"),
            ["{\"a\":\"x\r\n&lt;&quot;\u{2603}\"}&#bad; & y"]
        );
    }

    #[test]
    fn missing_profile_suggests_a_close_name_or_points_to_the_cli() {
        let known = ["prod", "target-scanner", "admin"];
        assert_eq!(
            missing_profile("target-ro", &known),
            "profile `target-ro` not found. Did you mean `target-scanner`?"
        );
        assert_eq!(
            missing_profile("prdo", &known),
            "profile `prdo` not found. Did you mean `prod`?"
        );
        assert_eq!(
            missing_profile("staging", &known),
            "profile `staging` not found (run `aws configure list-profiles` to see yours)"
        );
        assert!(missing_profile("x", &[]).contains("list-profiles"));
    }

    #[test]
    fn only_aws_endpoints_are_signed_for() {
        assert!(check_endpoint_parts("eusc-de-east-1", "amazonaws.eu").is_ok());
        assert!(check_endpoint_parts("eusc-de-east-1", "attacker.example").is_err());
        assert!(check_endpoint_parts("eusc-de-east-1", "amazonaws.eu.attacker.example").is_err());
        assert!(check_endpoint_parts("x.attacker.example/", "amazonaws.eu").is_err());
        assert!(check_endpoint_parts("", "amazonaws.eu").is_err());
    }

    #[test]
    fn services_with_one_endpoint_per_partition_get_their_host_and_signing_region() {
        let at = |part, prefix, region, suffix| endpoint(part, prefix, region, suffix);
        let s = |h: &str, r: &str| (h.to_string(), r.to_string());
        assert_eq!(
            at("aws", "iam", "eu-west-1", "amazonaws.com"),
            s("iam.amazonaws.com", "us-east-1")
        );
        assert_eq!(
            at("aws", "organizations", "eu-west-1", "amazonaws.com"),
            s("organizations.us-east-1.amazonaws.com", "us-east-1")
        );
        assert_eq!(
            at("aws-us-gov", "iam", "us-gov-east-1", "amazonaws.com"),
            s("iam.us-gov.amazonaws.com", "us-gov-west-1")
        );
        assert_eq!(
            at("aws-cn", "route53", "cn-north-1", "amazonaws.com.cn"),
            s("route53.amazonaws.com.cn", "cn-northwest-1")
        );
        // Everything else, and every service in ESC, is named by the Region.
        assert_eq!(
            at("aws", "ec2", "eu-west-1", "amazonaws.com"),
            s("ec2.eu-west-1.amazonaws.com", "eu-west-1")
        );
        assert_eq!(
            at("aws-eusc", "iam", "eusc-de-east-1", "amazonaws.eu"),
            s("iam.eusc-de-east-1.amazonaws.eu", "eusc-de-east-1")
        );
        assert_eq!(
            at("", "iam", "xx-nowhere-1", "amazonaws.com"),
            s("iam.xx-nowhere-1.amazonaws.com", "xx-nowhere-1")
        );
    }

    #[test]
    fn the_global_endpoint_table_is_consistent() {
        let parts: serde_json::Value =
            serde_json::from_str(include_str!("../../data/partitions.json")).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for (part, prefix, label, sign) in GLOBAL_ENDPOINTS {
            assert!(seen.insert((part, prefix)), "{part} {prefix} twice");
            assert!(
                services::index().by_endpoint_prefix(prefix).is_some(),
                "{prefix}"
            );
            let p = parts["partitions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"] == *part)
                .unwrap_or_else(|| panic!("partition {part}"));
            assert!(p["regions"].get(sign).is_some(), "{sign} is not in {part}");
            // The label is one DNS label of a Region name or the partition's `us-gov`.
            assert!(
                label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{label}"
            );
            let suffix = p["outputs"]["dnsSuffix"].as_str().unwrap();
            let (host, _) = endpoint(part, prefix, sign, suffix);
            assert!(
                AWS_DNS_SUFFIXES
                    .iter()
                    .any(|s| host.ends_with(&format!(".{s}"))),
                "{host}"
            );
        }
    }

    #[test]
    fn esc_services_on_other_hosts_are_known_services() {
        for prefix in ESC_OTHER_HOSTS {
            assert!(
                services::index().by_endpoint_prefix(prefix).is_some(),
                "{prefix}"
            );
            assert!(
                !GLOBAL_ENDPOINTS
                    .iter()
                    .any(|(p, s, ..)| *p == ESC_PARTITION && s == prefix),
                "{prefix}"
            );
        }
    }

    #[test]
    fn a_missing_host_shows_absence_in_esc_only() {
        assert!(shows_absence(ESC_PARTITION, "kendra"));
        assert!(!shows_absence(ESC_PARTITION, "budgets"));
        assert!(!shows_absence("aws", "kendra"));
        assert!(!shows_absence("aws-us-gov", "kendra"));
    }

    #[test]
    fn only_esc_reads_a_missing_host_as_absence() {
        assert_eq!(partition_of("eusc-de-east-1"), ESC_PARTITION);
        assert_eq!(partition_of("eu-west-1"), "aws");
        assert_eq!(partition_of("us-gov-west-1"), "aws-us-gov");
        assert_eq!(partition_of("cn-north-1"), "aws-cn");
        assert_eq!(partition_of("xx-nowhere-1"), "");
    }

    /// Every host of the table resolves, in a Region of its partition. Only DNS
    /// lookups, no AWS call. Run with `cargo test -- --ignored global_endpoints_resolve`.
    #[test]
    #[ignore = "network"]
    fn global_endpoints_resolve() {
        use std::net::ToSocketAddrs;
        let parts: serde_json::Value =
            serde_json::from_str(include_str!("../../data/partitions.json")).unwrap();
        let region_of = |part: &str| match part {
            "aws" => "eu-west-1",
            "aws-us-gov" => "us-gov-east-1",
            "aws-eusc" => "eusc-de-east-1",
            _ => "cn-north-1",
        };
        for (part, prefix, ..) in GLOBAL_ENDPOINTS {
            let p = parts["partitions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"] == *part)
                .unwrap();
            let suffix = p["outputs"]["dnsSuffix"].as_str().unwrap();
            let (host, _) = endpoint(part, prefix, region_of(part), suffix);
            assert!(
                (host.as_str(), 443).to_socket_addrs().is_ok(),
                "{host} does not resolve"
            );
        }
    }

    #[test]
    fn builds_each_protocol() {
        let i = services::index();
        let (r, body) = request(
            i.by_endpoint_prefix("cloudformation").unwrap(),
            "ListTypes",
            "/",
            &[("Filters.Category", "AWS_TYPES"), ("NextToken", "a+b/c=")],
        );
        assert_eq!(r.path_and_query, "/");
        assert_eq!(
            body,
            "Action=ListTypes&Version=2010-05-15&Filters.Category=AWS_TYPES&NextToken=a%2Bb%2Fc%3D"
        );
        let (r, body) = request(
            i.by_endpoint_prefix("dynamodb").unwrap(),
            "ListTables",
            "/",
            &[],
        );
        assert_eq!(body, "{}");
        assert!(
            r.headers
                .contains(&("x-amz-target".into(), "DynamoDB_20120810.ListTables".into()))
        );
        let (_, body) = request(
            i.by_endpoint_prefix("ssm").unwrap(),
            "GetParameter",
            "/",
            &[("Name", "/aws/service/x \"y\"")],
        );
        assert_eq!(body, r#"{"Name":"/aws/service/x \"y\""}"#);
        assert_eq!(
            error_message(r#"{"__type":"AccessDeniedException","message":"No access"}"#).as_deref(),
            Some("No access")
        );
        assert!(
            r.headers
                .contains(&("content-type".into(), "application/x-amz-json-1.0".into()))
        );
        let (r, body) = request(
            i.by_endpoint_prefix("bedrock").unwrap(),
            "ListInferenceProfiles",
            "/inference-profiles",
            &[("nextToken", "x y")],
        );
        assert_eq!(r.path_and_query, "/inference-profiles?nextToken=x%20y");
        assert!(body.is_empty());
    }

    #[test]
    fn reads_error_codes() {
        assert_eq!(
            error_code("<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code></Error></ErrorResponse>").as_deref(),
            Some("AccessDenied")
        );
        assert_eq!(
            error_code(
                r#"{"__type":"com.amazonaws.codepipeline#AccessDeniedException","message":"x"}"#
            )
            .as_deref(),
            Some("AccessDeniedException")
        );
        assert!(Outcome::Error("AccessDeniedException".into()).is_denied());
        assert!(!Outcome::Error("ValidationException".into()).is_denied());
        assert!(Outcome::Error("Throttling".into()).is_throttled());
        assert!(Outcome::Error("ThrottlingException".into()).is_throttled());
    }

    #[test]
    fn xml_scan() {
        assert_eq!(
            xml_values("<a><b>x&amp;y</b><b>z</b></a>", "b"),
            ["x&y", "z"]
        );
    }
}
