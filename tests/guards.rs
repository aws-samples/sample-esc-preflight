//! Source-level guards for a model-free scan path and the
//! outbound-host allowlist. They read `src/` as text, so a new host or an LLM
//! client cannot be added without this test being changed on purpose.

use std::fs;
use std::path::Path;

/// Hosts the binary may contact outside the AWS SDK (live mode).
const ALLOWED_HOSTS: &[&str] = &[
    "knowledge-mcp.global.api.aws",
    "prod.capabilities.builder.aws.com",
    "docs.aws.eu",
    // The AWS China and AWS GovCloud (US) User Guides.
    "docs.amazonaws.cn",
    "docs.aws.amazon.com",
    "registry.terraform.io",
    "raw.githubusercontent.com",
    // CloudFormation schema bundles: `schema.cloudformation.<region>.<suffix>`.
    "schema.cloudformation.",
];

/// Hosts of documentation links written into the report, never fetched.
const LINK_ONLY_HOSTS: &[&str] = &[
    "aws.amazon.com",
    // The SARIF report names its schema and the project page.
    "json.schemastore.org",
    "github.com",
];

/// Hosts that appear only inside `#[cfg(test)]` fixtures and test inputs.
const TEST_ONLY_HOSTS: &[&str] = &[
    "example.com",
    "docs.aws.eu.evil.test",
    "sqs.eu-central-1.amazonaws.com",
    "sqs.eusc-de-east-1.amazonaws.eu",
    // The ignored fix test downloads a public AWS Solutions template.
    "solutions-reference.s3.amazonaws.com",
    "schema.cloudformation.eu-west-1.amazonaws.com",
    "schema.cloudformation.cn-north-1.amazonaws.com.cn",
    "schema.cloudformation.amazonaws.com",
    "schema.cloudformation.evil.test.amazonaws.com",
    "schema.cloudformation.eu-west-1.amazonaws.com.evil.test",
    "xschema.cloudformation.eu-west-1.amazonaws.com",
];

fn sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push((p.display().to_string(), fs::read_to_string(&p).unwrap()));
            }
        }
    }
    out
}

fn hosts(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for scheme in ["https://", "http://"] {
        for (i, _) in text.match_indices(scheme) {
            let rest = &text[i + scheme.len()..];
            let host: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                .collect();
            if !host.is_empty() {
                found.push(host);
            }
        }
    }
    found
}

#[test]
fn only_allowlisted_hosts_are_contacted() {
    for (file, text) in sources() {
        for h in hosts(&text) {
            assert!(
                ALLOWED_HOSTS.contains(&h.as_str())
                    || LINK_ONLY_HOSTS.contains(&h.as_str())
                    || TEST_ONLY_HOSTS.contains(&h.as_str()),
                "{file}: host `{h}` is not on the allowlist"
            );
        }
    }
}

/// The quoted strings of `const NAME: &str = "...";` or `const NAME: &[&str] = &[...];`
/// in `src/provider/http.rs`, without those on comment lines.
fn strings_of(source: &str, name: &str) -> Vec<String> {
    let start = source
        .find(&format!("const {name}"))
        .unwrap_or_else(|| panic!("{name} is not in http.rs"));
    let item = &source[start..];
    let eq = item.find('=').unwrap();
    let list = if item[..eq].contains("&[&str]") {
        &item[eq..item.find("];").unwrap()]
    } else {
        &item[eq..item.find(';').unwrap()]
    };
    list.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| {
            l.split('"')
                .skip(1)
                .step_by(2)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What the client lets through and what this file allows must be one list: a host
/// added to `http.rs` alone, or left here after its removal, fails.
#[test]
fn the_clients_allowlist_is_the_guard_list() {
    let http =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/provider/http.rs"))
            .unwrap();
    let mut client: Vec<String> = strings_of(&http, "ALLOWED_HOSTS");
    // The GovCloud guide is one path on a shared host; the schema hosts are a pattern
    // whose fixed part is the prefix, kept here with its trailing dot.
    let govcloud = strings_of(&http, "GOVCLOUD_GUIDE");
    assert_eq!(govcloud.len(), 1, "{govcloud:?}");
    let host = govcloud[0]
        .strip_prefix("https://")
        .and_then(|r| r.split('/').next())
        .expect("an https URL");
    client.push(host.to_string());
    let prefix = strings_of(&http, "SCHEMA_HOST_PREFIX");
    assert_eq!(prefix.len(), 1, "{prefix:?}");
    client.extend(prefix);
    client.sort();
    let mut guard: Vec<String> = ALLOWED_HOSTS.iter().map(|h| h.to_string()).collect();
    guard.sort();
    assert_eq!(client, guard);
    // Every suffix the schema pattern takes is an AWS DNS suffix of a bundled partition.
    let partitions =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("data/partitions.json"))
            .unwrap();
    for sfx in strings_of(&http, "SCHEMA_HOST_SUFFIXES") {
        assert!(
            partitions.contains(&format!(
                "\"dnsSuffix\": \"{}\"",
                sfx.trim_start_matches('.')
            )),
            "{sfx}"
        );
    }
}

#[test]
fn no_model_endpoints_or_llm_clients() {
    let banned = [
        "bedrock-runtime",
        "bedrockruntime",
        "aws_sdk_bedrock",
        "InvokeModel",
        "openai",
        "anthropic",
    ];
    for (file, text) in sources() {
        for b in banned {
            assert!(
                !text.to_ascii_lowercase().contains(&b.to_ascii_lowercase()),
                "{file}: contains `{b}`; the scan path must stay model-free"
            );
        }
    }
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    assert!(
        !manifest.contains("aws-sdk-bedrock"),
        "Cargo.toml must not depend on a Bedrock client"
    );
}
