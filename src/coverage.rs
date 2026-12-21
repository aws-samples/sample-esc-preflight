//! What `discover`'s templates leave out: resources of the account that no resource
//! scan of the IaC generator found, from AWS Resource Explorer (the default view), else
//! from the Resource Groups Tagging API, which knows tagged resources only; and the
//! record sets of hosted zones, which the IaC generator does not model.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::provider::aws_call::{BODY, Call, xml_first};
use crate::services::service;

/// Example ARNs kept per resource type.
const EXAMPLES: usize = 3;

#[derive(Debug, Default, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Coverage {
    /// `resource-explorer`, `tagging` (tagged resources only) or `none`.
    pub source: String,
    /// Resources the source lists that no scanned resource matches, by Resource
    /// Explorer resource type (`service:type`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_covered: Vec<TypeCount>,
    /// Record sets in the hosted zones found, other than each zone's own NS and SOA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_sets: Option<RecordSets>,
    /// Why the check is incomplete, where it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct TypeCount {
    pub resource_type: String,
    pub count: usize,
    pub examples: Vec<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct RecordSets {
    pub zones: usize,
    pub records: usize,
}

/// The coverage check. `scanned` holds the identifier values of every resource the
/// scan found, managed by a stack or not; `zones` the IDs of the hosted zones found.
pub fn check(
    caller: &impl Call,
    region: &str,
    tag: Option<&(String, Option<String>)>,
    scanned: &BTreeSet<String>,
    zones: &[String],
) -> Coverage {
    let mut c = Coverage::default();
    // With a tag, the Tagging API lists exactly the tagged resources, and Resource
    // Explorer filters by tag only where its view includes tags; without one, Resource
    // Explorer also lists untagged resources.
    let listed = if tag.is_some() {
        match tagging(caller, tag) {
            Ok(l) => {
                c.source = "tagging".into();
                Some(l)
            }
            Err(why) => match explorer(caller, region, tag) {
                Ok(l) => {
                    c.source = "resource-explorer".into();
                    Some(l)
                }
                Err(e) => {
                    c.source = "none".into();
                    c.note = Some(format!("Tagging API: {why}; Resource Explorer: {e}"));
                    None
                }
            },
        }
    } else {
        match explorer(caller, region, tag) {
            Ok(l) => {
                c.source = "resource-explorer".into();
                Some(l)
            }
            Err(why) => match tagging(caller, tag) {
                Ok(l) => {
                    c.source = "tagging".into();
                    c.note = Some(format!(
                        "Resource Explorer: {why}; the Tagging API lists only resources that have or had a tag"
                    ));
                    Some(l)
                }
                Err(e) => {
                    c.source = "none".into();
                    c.note = Some(format!("Resource Explorer: {why}; Tagging API: {e}"));
                    None
                }
            },
        }
    };
    if let Some(listed) = listed {
        let mut by_type: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (arn, kind) in listed {
            if !matches(scanned, &arn) && !aws_provided(&arn) {
                by_type.entry(kind).or_default().push(arn);
            }
        }
        let mut v: Vec<TypeCount> = by_type
            .into_iter()
            .map(|(resource_type, arns)| TypeCount {
                resource_type,
                count: arns.len(),
                examples: arns.into_iter().take(EXAMPLES).collect(),
            })
            .collect();
        v.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then(a.resource_type.cmp(&b.resource_type))
        });
        c.not_covered = v;
    }
    if !zones.is_empty() {
        let r53 = service("route53");
        let mut records = 0;
        let mut read = 0;
        for z in zones {
            let id = z.trim_start_matches("/hostedzone/");
            let got = caller
                .call(
                    r53,
                    "GetHostedZone",
                    "GET",
                    &format!("/2013-04-01/hostedzone/{id}"),
                    &[],
                )
                .body("GetHostedZone");
            if let Ok(b) = got
                && let Some(n) =
                    xml_first(&b, "ResourceRecordSetCount").and_then(|n| n.parse::<usize>().ok())
            {
                records += n.saturating_sub(2);
                read += 1;
            }
        }
        c.record_sets = Some(RecordSets {
            zones: read,
            records,
        });
    }
    c
}

/// Whether a scanned resource has this ARN, or its resource part, with or without the
/// resource type in front, or the identifier the resource part ends with.
fn matches(scanned: &BTreeSet<String>, arn: &str) -> bool {
    if scanned.contains(arn) {
        return true;
    }
    let resource = arn.splitn(6, ':').nth(5).unwrap_or_default();
    let resource = resource.strip_suffix(":*").unwrap_or(resource);
    let untyped = resource.split_once(['/', ':']).map_or(resource, |(_, r)| r);
    [resource, untyped].iter().any(|r| scanned.contains(*r))
        || resource
            .split(['/', ':'])
            .rev()
            .take(2)
            .any(|p| !p.is_empty() && scanned.contains(p))
}

/// A resource AWS provides, by its ARN: AWS managed key aliases, `aws.` components and
/// `aws/` paths, which no template creates.
fn aws_provided(arn: &str) -> bool {
    let resource = arn.splitn(6, ':').nth(5).unwrap_or_default();
    let untyped = resource.split_once(['/', ':']).map_or(resource, |(_, r)| r);
    untyped.starts_with("aws/") || untyped.starts_with("aws.") || resource.starts_with("aws/")
}

/// ARNs and resource types of the Region from Resource Explorer's default view.
fn explorer(
    caller: &impl Call,
    region: &str,
    tag: Option<&(String, Option<String>)>,
) -> Result<Vec<(String, String)>, String> {
    let svc = service("resource-explorer-2");
    let mut out = Vec::new();
    let mut next: Option<String> = None;
    let mut filter = format!("region:{region}");
    match tag {
        Some((k, Some(v))) => filter.push_str(&format!(" tag:{k}={v}")),
        Some((k, None)) => filter.push_str(&format!(" tag.key:{k}")),
        None => {}
    }
    for _ in 0..1000 {
        let mut body =
            serde_json::json!({ "Filters": { "FilterString": filter }, "MaxResults": 500 });
        if let Some(t) = &next {
            body["NextToken"] = Value::String(t.clone());
        }
        let text = body.to_string();
        let b = caller
            .call(
                svc,
                "ListResources",
                "POST",
                "/ListResources",
                &[(BODY, &text)],
            )
            .body("ListResources")
            .map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(&b).map_err(|e| e.to_string())?;
        for r in v["Resources"].as_array().into_iter().flatten() {
            if let (Some(a), Some(t)) = (r["Arn"].as_str(), r["ResourceType"].as_str()) {
                out.push((a.to_string(), t.to_string()));
            }
        }
        match v["NextToken"].as_str() {
            Some(t) if !t.is_empty() && next.as_deref() != Some(t) => next = Some(t.into()),
            _ => return Ok(out),
        }
    }
    Err("the page list does not end".into())
}

/// ARNs of tagged resources, with a type from the ARN.
fn tagging(
    caller: &impl Call,
    tag: Option<&(String, Option<String>)>,
) -> Result<Vec<(String, String)>, String> {
    let svc = service("tagging");
    let mut out = Vec::new();
    let mut token = String::new();
    for _ in 0..1000 {
        let p: Vec<(&str, &str)> = if token.is_empty() {
            vec![]
        } else {
            vec![("PaginationToken", &token)]
        };
        let b = caller
            .call(svc, "GetResources", "POST", "/", &p)
            .body("GetResources")
            .map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(&b).map_err(|e| e.to_string())?;
        for r in v["ResourceTagMappingList"].as_array().into_iter().flatten() {
            let tagged = tag.is_none_or(|(k, v)| {
                r["Tags"].as_array().into_iter().flatten().any(|t| {
                    t["Key"].as_str() == Some(k)
                        && v.as_ref().is_none_or(|v| t["Value"].as_str() == Some(v))
                })
            });
            if let Some(a) = r["ResourceARN"].as_str()
                && tagged
            {
                out.push((a.to_string(), type_of(a)));
            }
        }
        match v["PaginationToken"].as_str() {
            Some(t) if !t.is_empty() && t != token => token = t.into(),
            _ => return Ok(out),
        }
    }
    Err("the page list does not end".into())
}

/// The stacks that manage a resource with this tag, by the `aws:cloudformation:stack-name`
/// tag CloudFormation adds to the resources it creates.
pub fn stacks_of_tagged(
    caller: &impl Call,
    (key, value): &(String, Option<String>),
) -> Result<BTreeSet<String>, String> {
    let svc = service("tagging");
    let filter = match value {
        Some(v) => serde_json::json!({ "TagFilters": [{ "Key": key, "Values": [v] }] }),
        None => serde_json::json!({ "TagFilters": [{ "Key": key }] }),
    };
    let mut out = BTreeSet::new();
    let mut token = String::new();
    for _ in 0..1000 {
        let mut body = filter.clone();
        if !token.is_empty() {
            body["PaginationToken"] = Value::String(token.clone());
        }
        let text = body.to_string();
        let b = caller
            .call(
                svc,
                "GetResources",
                "POST",
                "/",
                &[(crate::provider::aws_call::BODY, &text)],
            )
            .body("GetResources")
            .map_err(|e| e.to_string())?;
        let v: Value = serde_json::from_str(&b).map_err(|e| e.to_string())?;
        for r in v["ResourceTagMappingList"].as_array().into_iter().flatten() {
            for t in r["Tags"].as_array().into_iter().flatten() {
                if t["Key"].as_str() == Some("aws:cloudformation:stack-name")
                    && let Some(s) = t["Value"].as_str()
                {
                    out.insert(s.to_string());
                }
            }
        }
        match v["PaginationToken"].as_str() {
            Some(t) if !t.is_empty() && t != token => token = t.into(),
            _ => return Ok(out),
        }
    }
    Err("the page list does not end".into())
}

/// `service:type` from an ARN, in Resource Explorer's form.
fn type_of(arn: &str) -> String {
    let mut f = arn.splitn(6, ':');
    let svc = f.nth(2).unwrap_or_default();
    let resource = f.nth(2).unwrap_or_default();
    let kind = match resource.split_once(['/', ':']) {
        Some((k, _)) => k,
        None => "",
    };
    if kind.is_empty() {
        svc.to_string()
    } else {
        format!("{svc}:{kind}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::aws_call::Outcome;
    use crate::services::Service;

    struct Fake;
    impl Call for Fake {
        fn call(&self, s: &Service, op: &str, _: &str, uri: &str, _: &[(&str, &str)]) -> Outcome {
            match (s.endpoint_prefix.as_str(), op) {
                ("resource-explorer-2", _) => Outcome::Ok(
                    r#"{"Resources":[
                        {"Arn":"arn:aws:iam::111122223333:role/app-role","ResourceType":"iam:role"},
                        {"Arn":"arn:aws:sso:::permissionSet/ssoins-1/ps-1","ResourceType":"sso:permissionset"},
                        {"Arn":"arn:aws:sso:::permissionSet/ssoins-1/ps-2","ResourceType":"sso:permissionset"}]}"#
                        .into(),
                ),
                ("route53", _) => {
                    assert_eq!(uri, "/2013-04-01/hostedzone/Z1");
                    Outcome::Ok("<ResourceRecordSetCount>7</ResourceRecordSetCount>".into())
                }
                _ => Outcome::Error("unexpected".into()),
            }
        }
        fn in_region(&self, _: &str) -> crate::error::Result<Self> {
            unreachable!()
        }
    }

    #[test]
    fn lists_what_no_scanned_resource_matches() {
        let scanned = BTreeSet::from(["app-role".to_string(), "Z1".to_string()]);
        let c = check(
            &Fake,
            "eu-central-1",
            None,
            &scanned,
            &["/hostedzone/Z1".to_string()],
        );
        assert_eq!(c.source, "resource-explorer");
        assert_eq!(c.not_covered.len(), 1);
        assert_eq!(
            (
                c.not_covered[0].resource_type.as_str(),
                c.not_covered[0].count
            ),
            ("sso:permissionset", 2)
        );
        let r = c.record_sets.unwrap();
        assert_eq!((r.zones, r.records), (1, 5));
    }

    #[test]
    fn with_a_tag_the_tagging_api_comes_first() {
        struct Tagged;
        impl Call for Tagged {
            fn call(&self, s: &Service, _: &str, _: &str, _: &str, _: &[(&str, &str)]) -> Outcome {
                match s.endpoint_prefix.as_str() {
                    "tagging" => Outcome::Ok(
                        r#"{"ResourceTagMappingList":[
                            {"ResourceARN":"arn:aws:sns:eu-central-1:111122223333:t","Tags":[{"Key":"app","Value":"a"}]},
                            {"ResourceARN":"arn:aws:sns:eu-central-1:111122223333:u","Tags":[{"Key":"app","Value":"b"}]}]}"#
                            .into(),
                    ),
                    _ => Outcome::Error("ValidationException: the view has no tags".into()),
                }
            }
            fn in_region(&self, _: &str) -> crate::error::Result<Self> {
                unreachable!()
            }
        }
        let tag = ("app".to_string(), Some("a".to_string()));
        let c = check(&Tagged, "eu-central-1", Some(&tag), &BTreeSet::new(), &[]);
        assert_eq!(c.source, "tagging");
        assert!(c.note.is_none());
        assert_eq!(
            c.not_covered[0].examples,
            ["arn:aws:sns:eu-central-1:111122223333:t"]
        );
    }

    #[test]
    fn arns_match_the_identifiers_the_scan_has() {
        let s = BTreeSet::from(["/aws/lambda/fn".to_string(), "alias/app".to_string()]);
        assert!(matches(
            &s,
            "arn:aws:logs:eu-central-1:111122223333:log-group:/aws/lambda/fn:*"
        ));
        assert!(matches(
            &s,
            "arn:aws:kms:eu-central-1:111122223333:alias/app"
        ));
        assert!(!matches(
            &s,
            "arn:aws:kms:eu-central-1:111122223333:alias/other"
        ));
        assert!(aws_provided(
            "arn:aws:kms:eu-central-1:111122223333:alias/aws/s3"
        ));
    }

    #[test]
    fn the_coverage_calls_are_in_the_discover_policy() {
        for a in [
            "resource-explorer-2:Search",
            "tag:GetResources",
            "route53:GetHostedZone",
        ] {
            assert!(crate::account_iac::CALLS.contains(&a), "{a}");
        }
    }

    #[test]
    fn types_from_arns() {
        assert_eq!(type_of("arn:aws:iam::111122223333:role/x"), "iam:role");
        assert_eq!(type_of("arn:aws:s3:::bucket"), "s3");
        assert_eq!(
            type_of("arn:aws:lambda:eu-central-1:111122223333:function:f"),
            "lambda:function"
        );
    }
}
