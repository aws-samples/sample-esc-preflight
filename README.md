# 🛫 esc-preflight

Checks a CloudFormation or AWS SAM template, CDK app or Terraform plan for compatibility with the AWS European Sovereign Cloud (ESC), or any other target Region or partition, before you deploy:

* resource types, services and API operations the target does not offer, with their roadmap state (planned for a quarter, being planned, not expanding)
* features the user guides of the [ESC](https://docs.aws.eu/esc/latest/userguide/services.html), [AWS China](https://docs.amazonaws.cn/en_us/aws/latest/userguide/services.html) and [AWS GovCloud (US)](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-services.html) partitions document as not available, and caveats for features that behave differently
* EC2 instance types, RDS engine versions, ElastiCache node types, Lambda runtimes, and resource properties the target does not offer
* hardcoded Regions, zones, partitions, DNS suffixes, accounts and resource IDs, such as `arn:aws:`, `amazonaws.com`, `eu-central-1` or `ami-0abc...`
* in live mode: Region opt-in, quotas, service control policies and public SSM parameters

Two more commands help plan a move: `plan` says how each resource reaches the target with IaC, which data stores to fill and what blocks, and `compare` lists what one Region offers and another does not.

It runs locally, changes your files only with `--fix`, and makes no AI model calls.

![esc-preflight scanning a CDK app, then its summary](docs/scan.gif)

## What is this good for?

* Find out whether the IaC templates behind your AWS landing zone and cloud workloads deploy in ESC.
* Give your AI coding assistant a deterministic check for the IaC it writes, instead of relying on trial and error.
* Run `esc-preflight scan --fail-on blocker` in CI, so no pipeline ships a service, feature or value ESC does not offer, and upload `--format sarif` to code scanning.
* Migrate many repositories at once through AWS Transform continuous modernization: scan, fix, accept the gaps you decided on, and re-scan until no blockers remain ([Mass migrations with AWS Transform](docs/aws-transform.md)).
* Move between any Regions or partitions, not only to ESC: `--to eu-west-1` for a move within the global partition, `--to us-gov-west-1` for AWS GovCloud (US), or `--to cn-north-1` for AWS China.

## Install

Requires [Rust](https://www.rust-lang.org/tools/install) 1.99 or later.

```bash
cargo install --locked --git https://github.com/aws-samples/sample-esc-preflight --tag 0.4.0
```

## How it works

![How esc-preflight works](docs/how-it-works.png)

## Scan

Run in your project directory:

| Input | Command |
|---|---|
| CDK app | `AWS_REGION=eusc-de-east-1 cdk synth && esc-preflight scan` |
| CloudFormation | `esc-preflight scan template.yaml` |
| Terraform | `d=$(mktemp -d) && { terraform plan -out="$d/tfplan" && terraform show -json "$d/tfplan" \| esc-preflight scan; rm -r "$d"; }` |

* A Terraform plan file holds sensitive values unencrypted, so the example keeps it in a temporary directory outside the project and deletes it afterwards.
* `scan` takes any number of files and directories, by default the current directory, and finds the templates, `cdk.out` directories and plan JSON in them; it names CDK apps and Terraform configurations that have none, with the command that produces it.
* For a target other than ESC, add `--to <region>` and synthesize or plan for that Region.
* For a template that does not say which Region it was written for, add `--from <region>` with the Region it runs in today: a literal of that Region then counts as the deployment's own Region, and its fix is the deployment Region.
* The summary goes to stderr. The JSON report goes to `--out <file>`, or to stdout when it is redirected; the summary's last line says where it went.
* Add `--profile <profile>` to also check your account in the target (live mode, recommended). Use a read-only role: live mode needs [`iam/esc-preflight-readonly.json`](iam/esc-preflight-readonly.json) plus read access to the services in your input, such as the AWS managed `ReadOnlyAccess` policy. The policy allows `iam:ListAttachedRolePolicies` on every role so the scanner can see whether its own role has `ReadOnlyAccess`; to narrow it, set its `Resource` to the scanning role's ARN. That narrows the role only where no other policy, such as `ReadOnlyAccess`, grants `iam:List*`.

## Fix

`--fix` applies the `fix` changes to CloudFormation and AWS SAM templates in place and scans them again; `--diff` shows the edits without writing, and `--fix-to <dir>` writes edited copies for files without version control. [More in the user guide](docs/user-guide.md#fixing-templates).

```bash
esc-preflight scan --from eu-central-1 --diff
```

## Plan

`plan` says how each resource reaches the target with IaC: what redeploys, which data stores to fill, what is blocked and what needs a decision. [More in the user guide](docs/user-guide.md#plan).

```bash
esc-preflight plan template.yaml --from eu-central-1 --out plan.json
```

## Compare

`compare` lists what one Region offers and another does not, with roadmap states, and needs no IaC. [More in the user guide](docs/user-guide.md#compare).

```bash
esc-preflight compare --from eu-central-1 --to eusc-de-east-1
```

## Agent skill

[`skills/esc-preflight/`](skills/esc-preflight/SKILL.md) lets a coding agent take your IaC to a target Region: it scans, applies fixes in your source, asks before each proposal, records flags in `PREFLIGHT-GAPS.md` and rescans. It never deploys or commits. Review `git diff` before you commit.

Copy the folder into your project, or into the same folder under your home directory:

| Harness | Folder |
|---|---|
| Claude Code | `.claude/skills/esc-preflight/` |
| Kiro | `.kiro/skills/esc-preflight/` |
| Codex, GitHub Copilot, Cursor, Gemini CLI | `.agents/skills/esc-preflight/` |

The skill can also use the [AWS Knowledge MCP server](https://awslabs.github.io/mcp/servers/aws-knowledge-mcp-server) to research flags, for example where a substitute service is available. It needs no AWS account:

```json
{ "mcpServers": { "aws-knowledge-mcp-server": { "url": "https://knowledge-mcp.global.api.aws", "type": "http" } } }
```

The server's answers go into the gap register; the scanner's report alone decides what the agent edits.

## Options

`esc-preflight scan [OPTIONS] [PATH]...`

| Option | Default | Description |
|---|---|---|
| `PATH` | current directory or stdin | Templates, `cdk.out` directories, `terraform show -json` output, or directories to search; `-` reads stdin |
| `--profile <name>` | | AWS profile; turns on live mode |
| `--role-arn <arn>` | | Role to assume; turns on live mode |
| `--live` | | Live mode with the default credential chain |
| `--account <id>` | | Account the input moves to; other accounts' IDs then break |
| `--all` | | Report every resource, not only gaps, and every documented difference of the input's services |
| `--fail-on blocker\|hazard\|disputed` | | Exit 2 on a matching finding; `hazard` includes `portability` literals and dependencies, `disputed` includes guide conflicts |
| `--fix` | | Apply the `fix` changes to CloudFormation and AWS SAM templates in place |
| `--diff` | | Print the `fix` changes as a unified diff and write nothing |
| `--fix-to <dir>` | | Write the templates with the `fix` changes to a new directory; the originals stay |
| `--accept <file>` | | Finding ids in this file do not count for `--fail-on` |
| `--format json\|sarif` | `json` | Report format |
| `--data-out <file>` | | Save the fetched public data |
| `--data <file>` | | Run from saved data instead of the network |
| `--out <file>` | stdout when redirected | Report file |
| `--pretty` | | Indent the JSON report |
| `--to <region>` | `eusc-de-east-1` | The Region to move to |
| `--from <region>` | | The Region the workload runs in today, for a template that does not say it |
| `--timeout <seconds>` | `60` | Per-request timeout |
| `-q`, `--quiet` | | No summary and no progress line |

`esc-preflight plan` takes one input and the scan options except `--fail-on`, `--all`, `--fix`, `--diff`, `--fix-to`, `--accept` and `--format`. `esc-preflight compare --from <region>` requires `--from` and takes `--to`, the live mode options, `--properties`, `--data-out`, `--data`, `--out`, `--pretty`, `--timeout` and `-q`.


Exit codes: `0` report produced, `1` invalid input, an input that could not be read or fixed, no input scanned, or with `--fail-on` an input that still needs producing, `2` `--fail-on` matched (`scan`), `3` a data source failed, `4` live-mode authentication failed.

CI example:

```bash
esc-preflight scan . --fail-on blocker -q --out esc-report.json
```

For how to read the report, what live mode checks, and `plan` and `compare` in detail, see the [user guide](docs/user-guide.md).

## Network access

Every run fetches current data over HTTPS and follows no redirects; `--data-out` saves it and `--data` runs from the saved file instead. Allow these hosts:

| Host | Data |
|---|---|
| `prod.capabilities.builder.aws.com` | Products with roadmap states, CloudFormation resource types and config values for every Region of the run (the data behind [AWS Capabilities by Region](https://builder.aws.com/build/capabilities)) |
| `knowledge-mcp.global.api.aws` | API availability, the not-expanding state of products, and products the capabilities API does not list ([AWS Knowledge MCP server](https://awslabs.github.io/mcp/servers/aws-knowledge-mcp-server)); everything when the capabilities API fails |
| `docs.aws.eu` | ESC User Guide, ESC targets only |
| `docs.amazonaws.cn` | AWS China User Guide, AWS China targets for `scan` and `compare`: its differences, and its Region availability where the AWS SDK endpoint data agrees or does not list the service |
| `docs.aws.amazon.com/govcloud-us/` | AWS GovCloud (US) User Guide, GovCloud targets only |
| `schema.cloudformation.<region>.amazonaws.com` (`.amazonaws.com.cn` in China) | The Region's CloudFormation resource schemas, for property checks in public mode, and the resource types of AWS China; not for ESC |
| `raw.githubusercontent.com` | AWS SDK endpoint data (botocore `endpoints.json`) for AWS China targets; Terraform provider type maps for Terraform input |
| `registry.terraform.io` | Terraform provider versions, Terraform input only |
| AWS endpoints in the target Region | Live mode only; services with one endpoint per partition, such as IAM, Route 53, CloudFront and Organizations, at that endpoint |

Public sources are not always up to date, and they can disagree. Where you have read access to an account in the target Region, use live mode: it reads the target itself and overrides public data.

## Related AWS resources

*esc-preflight* checks your IaC. These public AWS resources cover what it does not:

* [Capability Insights for AWS](https://docs.aws.amazon.com/solutions/capability-insights-for-aws/) ([source](https://github.com/aws/capability-insights-for-aws)): a Regional availability dashboard you deploy in your own account, including Region-scoped IAM policies and SCPs.
* [Service Quotas Replicator for AWS](https://github.com/aws-samples/sample-service-quotas-replicator-for-aws): compares service quotas between accounts and Regions.
* [Workload Discovery on AWS](https://aws.amazon.com/solutions/implementations/workload-discovery-on-aws/): maps the resources a workload runs today, including those not in IaC.
* [CloudFormation IaC generator](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html) and [AWS Resource Explorer](https://docs.aws.amazon.com/resource-explorer/latest/userguide/welcome.html): find resources that are not in IaC yet and generate templates for them, which *esc-preflight* can then scan.
* [Considerations for migrating workloads between AWS Regions](https://aws.amazon.com/blogs/mt/considerations-for-migrating-workloads-between-aws-regions/): what to plan beyond the IaC within a partition.

## Development

Tests, data maintenance and limitations: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Notice

This is sample code, for non-production usage. You should work with your security and legal teams to meet your organizational security, regulatory and compliance requirements before deployment. Third-party attributions are in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the LICENSE file.
