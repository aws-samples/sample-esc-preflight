# Preflight CLI Developer Guide

This guide is for contributors who change Preflight CLI, which checks infrastructure code for the AWS European Sovereign Cloud (ESC) and other Regions: how to build and test it, where the code is, how the bundled data is maintained, and how to add a rule. Users start with the [user guide](user-guide.md).

## Build and Test

Requires Rust 1.99 or later.

```bash
cargo test                                   # offline, against tests/fixtures
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo deny check                             # licenses, advisories, sources
UPDATE_GOLDEN=1 cargo test                   # after an intended output change; review the diff
cargo test -- --ignored --skip live_esc      # also against the live public sources
PREFLIGHT_CLI_PROFILE=<profile> cargo test -- --ignored live_esc   # live mode in an ESC account
```

The offline tests compare the terminal summaries and JSON reports with golden files in `tests/fixtures/`, and the JSON with the schemas in `schema/`, which `UPDATE_GOLDEN=1` regenerates. A report type derives its schema as `#[cfg_attr(test, derive(schemars::JsonSchema))]`. If a JSON field is removed or renamed, or its meaning changes, increment `SCHEMA_VERSION` in `src/output.rs` and the version the agent skill checks.

The ignored tests catch drift in the outside world: every quoted sentence must still be on its page, every guide rule must still match the live user guide of its partition, and the public sources must still answer in the shape the code reads. `live_china_guide_and_endpoints` in `src/provider/china.rs` lists where the AWS China guide's Region availability and the AWS software development kit (SDK) endpoint data disagree; a new entry means a stale page or a launch. The `live_esc` tests need `PREFLIGHT_CLI_PROFILE`. Run the ignored tests after changing `data/` and before a release. The offline tests read a recorded response of the AWS Knowledge Model Context Protocol (MCP) server, `tests/fixtures/knowledge.json`; record it again when tests should see newer data.

`every_option_is_in_the_cli_reference` fails when an option has no row in its command's tables in the [CLI reference](reference.md), or a row names an option that does not exist.

## Where the Code Is

A run finds its inputs, reads each into one model, maps its resources to what the availability data is keyed by, fetches that data, checks each resource against it, turns the results into required changes, and renders them as a summary for people and as JSON or Static Analysis Results Interchange Format (SARIF) for automation.

| Step | Code |
|---|---|
| Parse the command line and wire the steps | `src/cli.rs` |
| Find the inputs under the scanned paths | `src/discover.rs` |
| Read AWS CloudFormation, AWS Serverless Application Model (AWS SAM), AWS Cloud Development Kit (AWS CDK) `cdk.out` or a Terraform plan into one model | `src/reader.rs`, `src/reader/`, `src/model.rs`, `src/sam.rs` |
| Map resources to CloudFormation types, services and operations | `src/type_mapper.rs`, `src/services.rs` |
| Fetch the public data, or read it from a `--data` file; run live-mode calls | `src/provider/` |
| Find unavailable types and services, values the target does not offer, and documented deviations | `src/matcher.rs`, `src/depth.rs`, `src/deviation.rs`, `src/rules.rs` |
| Find hardcoded values | `src/extractor.rs` |
| Turn findings into required changes with tiers, replacements and mitigations | `src/remediation.rs`, `src/mitigations.rs`, `src/report.rs` |
| Run the live account checks | `src/account.rs` |
| Write the IaC of an account with stack templates and the IaC generator (`discover`) | `src/account_iac.rs` |
| Group generated resources into workloads and wire their references | `src/workloads.rs` |
| Write the CDK app from the workload templates | `src/cdk_app.rs` |
| Find resources the templates leave out | `src/coverage.rs` |
| Build `plan` and `compare` | `src/plan.rs`, `src/compare.rs` |
| Apply the `fix` edits to templates, CDK source and Terraform source, and print the diff | `src/fix/` (`template`, `terraform` with `hcl`, `cdk` with `ts`, `source` for the source directory and the copy) |
| Find each change's file and line | `src/locate.rs` |
| Render the summaries, the JSON and SARIF | `src/summary.rs`, `src/summary/`, `src/tui.rs`, `src/output.rs`, `src/sarif.rs` |
| Errors and their exit codes | `src/error.rs` |
| Inline test inputs | `src/test_inputs.rs` |
| AWS Transform transformation definitions | `transform/` |
| Agent skill | `skills/preflight-cli/` |

`--fix` splices values in place, and `--diff` is a line diff of the old and the new text (`src/fix/mod.rs`). The YAML reader retries a template with `reader::indent_flow_continuations` when a flow collection spans several lines. In live mode, a host name that does not resolve means "not offered" only in ESC; `ESC_OTHER_HOSTS` and `GLOBAL_ENDPOINTS` in `src/provider/aws_call.rs` list the exceptions.

Four design rules hold throughout:

- The CLI never runs customer code and never calls a model. It edits input files only with `--fix` or `--fix-to`, and writes other files only where `--out`, `--data-out` or the `discover` directory names them.
- Live mode is read-only: List, Describe and Get calls only (`probes_are_read_calls`). `discover` adds only the three IaC generator calls that create and delete CloudFormation's records of a scan and of generated templates, never a resource (`only_these_calls_change_anything`).
- Availability data is never bundled. Every run fetches it, or reads a `--data` file a run fetched, and the report's `sources` block records what was read.
- Outbound hosts are an allowlist: `ALLOWED_HOSTS` in `src/provider/http.rs` enforces it at run time, and `tests/guards.rs` holds a copy that every host in the code must match. Adding a host means changing both on purpose.

## Data

`data/` holds what does not change from run to run:

| File | Content | Update |
|---|---|---|
| `rules.json` | Deviations, dependencies, literal forms, quotas and plan mechanisms | By hand, see [Add a Rule](#add-a-rule) |
| `mitigations.json` | Known mitigations for gaps, each with a quoted AWS sentence and a `validation`: `documented` (an AWS page describes it), `field-proven` (also deployed and tested) or `deprecated` (kept for the record, never reported) | By hand; `field-proven` needs evidence in the pull request, and internal-only workarounds do not belong here |
| `sam.json` | Per AWS SAM type, its base CloudFormation type and the properties AWS SAM passes through | From the AWS SAM resource reference |
| `cfn-products.json` | CloudFormation namespaces and types whose product name does not follow from the namespace | By hand; the ignored tests fail on a name the sources no longer list |
| `cfn-service-overrides.json` | CloudFormation namespaces whose SDK endpoint prefix is not the lowercased namespace | By hand |
| `esc-guide-pages.json`, `cn-guide-pages.json`, `gov-guide-pages.json` | User guide pages per service, for the ESC, AWS China and AWS GovCloud (US) guides | By hand, when the live guide test lists an unmapped page |
| `botocore-services.json`, `partitions.json` | Services, their live-mode probe calls, and partition facts | `uv run --with botocore python3 scripts/gen-botocore-services.py <names_data.hcl>`, for a new partition or Region. Live mode makes one call per probe in this table, so a changed probe list fails `the_probe_list_is_pinned` in `src/services.rs` until the new list has been read and its hash pinned |
| `cdk-sdk-v2-to-v3.json` | CDK SDK name mapping | From `aws-cdk-lib` |

## Add a Rule

`data/rules.json` is the one rule set for every command. A rule needs an AWS-documented difference or a deterministic target state; whether a service is available comes from the public data and live mode, never from a rule. This deviation rule ties one sentence of the ESC User Guide to the resources that use the feature:

```json
{
  "id": "lambda-xray",
  "kind": "deviation",
  "scope": { "partitions": ["aws-eusc"] },
  "source": { "guide": { "page": "lambda", "text": "X-Ray Integration is not available" } },
  "types": ["AWS::Lambda::Function", "aws_lambda_function"],
  "when": [{ "path": "TracingConfig.Mode", "equals": "Active" },
           { "path": "tracing_config.mode", "equals": "Active" }]
}
```

| Kind | Use |
|---|---|
| `deviation` | A feature the target does not offer, or offers differently (`severity: caveat`) |
| `dependency` | Something the resource needs stays outside the target |
| `literal` | A literal form that works only in some Regions |
| `exemption` | A literal the target requires at a property, so it is not a hazard there |
| `quota` | A quota the input counts against, for live mode |
| `mechanism` | How a resource moves, for `plan` |

A `guide` source must match a list item, paragraph or table row of the differences section on the user guide of its `partition` (default `aws-eusc`; also `aws-cn` and `aws-us-gov`), and the rule stops firing when the sentence leaves the guide. A guide rule's scope is that partition or Regions in it, so a difference that two guides state is two rules. A `doc` source quotes a sentence from docs.aws.amazon.com or docs.amazonaws.cn verbatim. `scope` limits a rule to partitions or Regions, and `when` lists alternative conditions on property paths; the structs in `src/rules.rs` define every field. A rule's `feature` names the product the sentence limits: if the public data lists that product as available, the finding is a guide conflict warning instead of a blocker.

Three more constraints keep rules from contradicting the availability data:

- A blocker deviation rule without conditions lists Terraform `aws_*` types only, unless it carries a `remediation`; the availability data already decides CloudFormation types. Rules for AWS China and AWS GovCloud (US) may list CloudFormation types too, because those schema bundles register types their guides call unavailable.
- AWS China publishes no availability data per Region, so its schema bundle is the type list. Where the China guide lists a service in the other Region only and the AWS SDK endpoint data has no endpoint for it, its types are not available. Where the two disagree, the endpoint data stands. A service the endpoint data lists in no partition is available where the guide lists it in the Region. `scan` and `compare` both apply this.
- The Lambda runtime lists are static, so the output does not depend on the date; the ignored tests fail when the deprecation table changes.

A blocker fails someone's build, so a wrong rule is costly. To add or change one:

1. Quote the sentence that says the feature is not available, or how it differs, and match only values the input shows.
2. Add a case that fires and a near miss to `tests/fixtures/rule-cases.json`.
3. Check types and paths against the CloudFormation and Terraform schemas:
   ```bash
   curl -sSfLO https://schema.cloudformation.us-east-1.amazonaws.com/CloudformationSchema.zip
   terraform providers schema -json > tf-schema.json   # in a config with the aws and awscc providers
   python3 scripts/check-rules.py CloudformationSchema.zip tf-schema.json
   ```
4. Run `cargo test -- --ignored --skip live_esc`, which fails if the sentence is not on its page.

The [limits](user-guide.md#limits) in the user guide are good places to contribute.

## Releases

Preflight CLI is not published to crates.io. For a new version:

1. Bump `version` in `Cargo.toml` and run `cargo build`, which updates `Cargo.lock`.
2. Bump the agent skill's `metadata.version`, and its minimum version in `compatibility` and step 1 if the skill relies on the new version.
3. Change the tag in the README install command and in the skill's `compatibility`.
4. Merge to `main`, and tag the merge commit `<version>` without a `v` prefix, for example `0.5.0`.

## See Also

- [User guide](user-guide.md): what each command does for its users
- [CLI reference](reference.md): every command and option
- [`CONTRIBUTING.md`](../CONTRIBUTING.md): how to send a change
