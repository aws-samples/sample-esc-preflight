//! `scan --format sarif`: the scan as SARIF 2.1.0, for code-scanning tools.
//!
//! One rule per cause type, one result per target of a required change, at the target's
//! file and line when the input has them, else at the input. A change of a blocking
//! cause is an `error`; `fix` and `propose` changes of other causes are `warning`s, and
//! `flag`s are `note`s. The finding id is the fingerprint, so a tool keeps a result's
//! state across runs, and an accepted finding is suppressed. Inputs that were not
//! scanned are results of their own.

use serde_json::{Value, json};

use crate::output::{InputStatus, Scan, Target};
use crate::remediation::{CauseType, Tier};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFO_URI: &str = "https://github.com/aws-samples/sample-esc-preflight";

/// The rules, in the order of their `ruleIndex`.
const RULES: &[(&str, &str)] = &[
    (
        "availability",
        "The resource is not available in the target Region.",
    ),
    (
        "deviation",
        "The target documents the feature the resource uses as not available.",
    ),
    (
        "dependency",
        "Something the resource needs stays outside the target.",
    ),
    ("depth", "A property value the target does not offer."),
    (
        "hazard",
        "A hardcoded value that ties the input to one partition, Region or account.",
    ),
    (
        "zones",
        "The input spreads over more zones than the target offers.",
    ),
    (
        "environment",
        "Values written for the environment the input was produced for.",
    ),
    ("account", "A check of the target account fails."),
    (
        "needs-input",
        "A CDK app or Terraform configuration without a synthesized or planned input.",
    ),
    ("input-error", "An input that could not be read."),
];

fn rule(kind: CauseType) -> &'static str {
    match kind {
        CauseType::Availability => "availability",
        CauseType::Deviation => "deviation",
        CauseType::Dependency => "dependency",
        CauseType::Depth => "depth",
        CauseType::Hazard => "hazard",
        CauseType::Zones => "zones",
        CauseType::Environment => "environment",
        CauseType::Account => "account",
    }
}

fn blocks(kind: CauseType) -> bool {
    matches!(
        kind,
        CauseType::Availability
            | CauseType::Deviation
            | CauseType::Depth
            | CauseType::Account
            | CauseType::Zones
    )
}

/// A path as a SARIF artifact URI: a relative reference without `./`, or a `file://`
/// URI for an absolute path, with separators as `/` and other characters
/// percent-encoded.
fn uri(path: &str) -> String {
    let p = path.trim_start_matches("./").replace('\\', "/");
    let mut out = String::with_capacity(p.len());
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if p.starts_with('/') {
        format!("file://{out}")
    } else {
        out
    }
}

fn result(rule_id: &str, level: &str, text: String, location: Value) -> Value {
    let index = RULES.iter().position(|(id, _)| *id == rule_id).unwrap_or(0);
    json!({
        "ruleId": rule_id,
        "ruleIndex": index,
        "level": level,
        "message": {"text": text},
        "locations": [location],
    })
}

fn location(t: &Target, input: &str) -> Value {
    let loc = t.location.as_ref();
    let file = loc.and_then(|l| l.file.as_deref()).unwrap_or(input);
    let mut physical = json!({"artifactLocation": {"uri": uri(file)}});
    let line = loc
        .and_then(|l| l.line)
        .or_else(|| t.places.iter().find_map(|p| p.line));
    if let Some(line) = line {
        physical["region"] = json!({"startLine": line});
    }
    json!({
        "physicalLocation": physical,
        "logicalLocations": [{"name": t.logical_id, "kind": "resource"}],
    })
}

pub fn sarif(scan: &Scan) -> Value {
    let mut results = Vec::new();
    for g in &scan.required_changes {
        let level = if blocks(g.cause.kind) {
            "error"
        } else if g.tier == Tier::Flag {
            "note"
        } else {
            "warning"
        };
        for t in &g.targets {
            let input = t
                .input
                .and_then(|i| scan.inputs.get(i))
                .map_or("", |i| i.path.as_str());
            let mut text = g.change.clone();
            if let Some(r) = &t.reason {
                text = format!("{text} {r}");
            }
            for p in &t.places {
                match (&p.find, &p.replace) {
                    (Some(f), Some(r)) => text.push_str(&format!(" `{f}` -> `{r}` at {}.", p.path)),
                    (Some(f), None) if t.reason.is_none() => {
                        text.push_str(&format!(" `{f}` at {}.", p.path));
                    }
                    _ => {}
                }
            }
            let mut r = result(rule(g.cause.kind), level, text, location(t, input));
            r["properties"] = json!({"tier": g.tier, "cause": g.cause});
            if let Some(id) = &t.id {
                r["partialFingerprints"] = json!({"escPreflightFindingId/v1": id});
                r["properties"]["id"] = json!(id);
            }
            if t.accepted {
                r["suppressions"] =
                    json!([{"kind": "external", "justification": "accepted with --accept"}]);
            }
            results.push(r);
        }
    }
    for i in &scan.inputs {
        let at = json!({"physicalLocation": {"artifactLocation": {"uri": uri(&i.path)}}});
        match i.status {
            InputStatus::NeedsInput => results.push(result(
                "needs-input",
                "note",
                format!(
                    "Not scanned: produce the input with `{}` and scan again.",
                    i.command.as_deref().unwrap_or("")
                ),
                at,
            )),
            InputStatus::Error => results.push(result(
                "input-error",
                "error",
                format!("Not scanned: {}", i.error.as_deref().unwrap_or("")),
                at,
            )),
            InputStatus::Scanned => {}
        }
    }
    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "esc-preflight",
                "version": scan.run.tool_version,
                "informationUri": INFO_URI,
                "rules": RULES.iter().map(|(id, text)| json!({
                    "id": id,
                    "shortDescription": {"text": text},
                })).collect::<Vec<_>>(),
            }},
            "properties": {"targetRegion": scan.run.target_region},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cause_has_a_rule_and_results_point_at_their_input() {
        for k in [
            CauseType::Availability,
            CauseType::Deviation,
            CauseType::Dependency,
            CauseType::Depth,
            CauseType::Hazard,
            CauseType::Zones,
            CauseType::Environment,
            CauseType::Account,
        ] {
            assert!(RULES.iter().any(|(id, _)| *id == rule(k)));
        }
        let r = crate::report::tests::fixed(crate::test_inputs::SAMPLE_TEMPLATE);
        let mut scan = crate::output::scan(&r);
        let first = scan.required_changes[0].targets[0].id.clone().unwrap();
        crate::output::accept(&mut scan, &[first.clone()].into());
        let v = sarif(&scan);
        let results = v["runs"][0]["results"].as_array().unwrap();
        let targets: usize = scan.required_changes.iter().map(|g| g.targets.len()).sum();
        assert_eq!(results.len(), targets);
        assert!(results.iter().all(
            |r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "template.yaml"
        ));
        let suppressed: Vec<_> = results
            .iter()
            .filter(|r| r.get("suppressions").is_some())
            .collect();
        assert_eq!(suppressed.len(), 1);
        assert_eq!(
            suppressed[0]["partialFingerprints"]["escPreflightFindingId/v1"],
            first.as_str()
        );
        assert!(results.iter().any(|r| r["level"] == "error"));
        for r in results {
            let i = r["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(
                v["runs"][0]["tool"]["driver"]["rules"][i]["id"],
                r["ruleId"]
            );
        }
    }

    #[test]
    fn paths_become_valid_uris() {
        assert_eq!(uri("./infra/a b#1.yaml"), "infra/a%20b%231.yaml");
        assert_eq!(uri("/srv/t.yaml"), "file:///srv/t.yaml");
        assert_eq!(uri("../x/ü.json"), "../x/%C3%BC.json");
    }
}
