//! Bundled service index: botocore service metadata and CDK's JS SDK v2 to v3 names.
//! Regenerate `data/botocore-services.json` with `scripts/gen-botocore-services.py`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Service {
    pub service_id: String,
    pub endpoint_prefix: String,
    pub signing_name: String,
    pub protocol: String,
    /// Only query and EC2 requests send it.
    #[serde(default)]
    pub api_version: String,
    pub target_prefix: Option<String>,
    pub json_version: Option<String>,
    /// A read call that needs no input, used to test whether the service answers.
    pub probe: Option<Probe>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Probe {
    pub op: String,
    /// `POST` unless given.
    #[serde(default = "post")]
    pub method: String,
    /// `/` unless given.
    #[serde(default = "root")]
    pub uri: String,
}

fn post() -> String {
    "POST".into()
}

fn root() -> String {
    "/".into()
}

pub struct Index {
    by_id: BTreeMap<String, Service>,
    by_prefix: BTreeMap<String, Service>,
    v2_to_v3: BTreeMap<String, String>,
}

pub fn index() -> &'static Index {
    static INDEX: OnceLock<Index> = OnceLock::new();
    INDEX.get_or_init(|| {
        #[derive(Deserialize)]
        struct File {
            services: Vec<Service>,
        }
        let f: File = serde_json::from_str(include_str!("../data/botocore-services.json"))
            .expect("bundled service table is valid");
        let mut by_id = BTreeMap::new();
        let mut by_prefix: BTreeMap<String, Service> = BTreeMap::new();
        for s in f.services {
            // Several service ids share one endpoint (RDS, Neptune, DocDB); prefer one
            // that has a probe.
            if by_prefix
                .get(&s.endpoint_prefix)
                .is_none_or(|e: &Service| e.probe.is_none() && s.probe.is_some())
            {
                by_prefix.insert(s.endpoint_prefix.clone(), s.clone());
            }
            by_id.insert(normalize(&s.service_id), s);
        }
        let v2_to_v3 = serde_json::from_str(include_str!("../data/cdk-sdk-v2-to-v3.json"))
            .expect("bundled CDK name table is valid");
        Index {
            by_id,
            by_prefix,
            v2_to_v3,
        }
    })
}

/// A service the code calls by its endpoint prefix, such as `sts`.
pub fn service(prefix: &str) -> &'static Service {
    index()
        .by_endpoint_prefix(prefix)
        .expect("service is in the bundled table")
}

impl Index {
    /// By botocore `serviceId`, e.g. `Elastic Load Balancing v2`.
    pub fn by_service_id(&self, id: &str) -> Option<&Service> {
        self.by_id.get(&normalize(id))
    }

    pub fn by_endpoint_prefix(&self, prefix: &str) -> Option<&Service> {
        self.by_prefix.get(prefix)
    }

    /// By the service name a CDK `AwsCustomResource` call uses: a JS SDK v2 class name
    /// (`CognitoIdentityServiceProvider`) or a v3 package (`@aws-sdk/client-ssm`).
    pub fn by_sdk_name(&self, name: &str) -> Option<&Service> {
        let lower = name.to_ascii_lowercase();
        let v3 = match lower.strip_prefix("@aws-sdk/client-") {
            Some(pkg) => pkg.to_string(),
            None => self.v2_to_v3.get(&lower).cloned().unwrap_or(lower),
        };
        self.by_service_id(&v3)
    }
}

/// `Cognito Identity Provider` and `cognito-identity-provider` -> `cognitoidentityprovider`.
pub(crate) fn normalize(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many probes the bundled table has, and the hash of their list.
    const PROBES: usize = 329;
    const PROBE_HASH: u64 = 0x4ae8_8de1_9ca8_8dac;

    /// Live mode is read-only: every service probe is a read call.
    #[test]
    fn probes_are_read_calls() {
        for s in index().by_id.values() {
            if let Some(p) = &s.probe {
                assert!(
                    ["List", "Describe", "Get"]
                        .iter()
                        .any(|r| p.op.starts_with(r)),
                    "{}: {}",
                    s.service_id,
                    p.op
                );
            }
        }
    }

    /// Live mode makes one call per probe, so the list of calls is pinned: a regeneration
    /// of the table that adds or swaps an operation fails here until the new list has
    /// been read. The `Get` probes are named in full, the rest by a hash of the list.
    #[test]
    fn the_probe_list_is_pinned() {
        #[derive(Deserialize)]
        struct File {
            services: Vec<Service>,
        }
        let file: File =
            serde_json::from_str(include_str!("../data/botocore-services.json")).unwrap();
        let mut probes: Vec<String> = file
            .services
            .iter()
            .filter_map(|s| {
                s.probe
                    .as_ref()
                    .map(|p| format!("{}: {}", s.service_id, p.op))
            })
            .collect();
        probes.sort();
        let gets: Vec<&str> = probes
            .iter()
            .filter(|p| p.split(": ").nth(1).is_some_and(|o| o.starts_with("Get")))
            .map(String::as_str)
            .collect();
        assert_eq!(
            gets,
            [
                "API Gateway: GetAccount",
                "ApiGatewayV2: GetApis",
                "AuditManager: GetAccountStatus",
                "Compute Optimizer: GetEnrollmentStatus",
                "Cost Optimization Hub: GetPreferences",
                "DLM: GetLifecyclePolicies",
                "Lambda Web: GetWebAccountSettings",
                "Lex Model Building Service: GetBots",
                "Lightsail: GetInstances",
                "Pinpoint: GetApps",
                "Resource Groups Tagging API: GetResources",
                "STS: GetCallerIdentity",
            ]
        );
        // FNV-1a over the sorted `service: operation` lines.
        let hash = probes
            .join("\n")
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
            });
        assert_eq!(
            (probes.len(), hash),
            (PROBES, PROBE_HASH),
            "the probe list changed; read it before pinning the new hash:\n{}",
            probes.join("\n")
        );
    }

    #[test]
    fn lookups() {
        let i = index();
        assert_eq!(
            i.by_service_id("Elastic Load Balancing v2")
                .unwrap()
                .endpoint_prefix,
            "elasticloadbalancing"
        );
        assert_eq!(i.by_endpoint_prefix("rds").unwrap().signing_name, "rds");
        for (name, prefix) in [
            ("CognitoIdentityServiceProvider", "cognito-idp"),
            ("SSM", "ssm"),
            ("@aws-sdk/client-cloudfront", "cloudfront"),
            ("ELBv2", "elasticloadbalancing"),
        ] {
            assert_eq!(
                i.by_sdk_name(name).unwrap().endpoint_prefix,
                prefix,
                "{name}"
            );
        }
        assert!(i.by_sdk_name("NotAService").is_none());
    }

    #[test]
    fn json_services_carry_a_target_prefix() {
        let i = index();
        assert!(i.by_id.len() > 400);
        for s in i.by_id.values() {
            assert_eq!(
                s.protocol == "json",
                s.target_prefix.is_some(),
                "{}",
                s.service_id
            );
        }
    }
}
