# 🛫 Preflight CLI for AWS European Sovereign Cloud

Preflight CLI checks AWS CloudFormation, AWS Serverless Application Model (AWS SAM), AWS Cloud Development Kit (AWS CDK) and Terraform code for the AWS European Sovereign Cloud (ESC) or any other Region or partition, reports what breaks there and why, and applies the fixes that are safe. A scan covers every input in a repository and reports:

* resource types, services and API operations the target does not offer, with their roadmap state (planned for a quarter, being planned, not expanding)
* features the user guides of [ESC](https://docs.aws.eu/esc/latest/userguide/services.html), [AWS China](https://docs.amazonaws.cn/en_us/aws/latest/userguide/services.html) and [AWS GovCloud (US)](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-services.html) document as not available, or as working differently
* instance types, engine versions, Lambda runtimes and resource properties the target does not offer
* hardcoded Regions, zones, partitions, DNS suffixes, accounts and resource IDs, such as `arn:aws:`, `amazonaws.com` or `eu-central-1`
* with read access to an account in the target: Region opt-in, quotas, service control policies and public AWS Systems Manager parameters

It runs locally, edits files only when you ask it to, and makes no AI model calls.

![Preflight CLI scanning a CDK app, then its summary](docs/scan.gif)

## What Is It Good For?

* Find out whether the infrastructure as code (IaC) behind your landing zone and workloads deploys in ESC, before you build anything there.
* Fix hardcoded partitions, Regions and DNS suffixes in your templates, TypeScript CDK source and Terraform source with one command, and review the result as a diff.
* Turn an account built without IaC into CloudFormation templates and a CDK app, one stack per workload, with `discover` (preview) and the CloudFormation IaC generator.
* Give your coding agent a deterministic check through the [agent skill](#agent-skill), instead of trial and error.
* Fail a continuous integration (CI) pipeline on what the target does not offer, and show the findings in code scanning.
* Analyze and remediate many repositories with [AWS Transform](docs/aws-transform.md).

## Get Started

Install it with [Rust](https://www.rust-lang.org/tools/install) 1.99 or later:

```bash
cargo install --locked --git https://github.com/aws-samples/sample-esc-preflight --tag 0.5.0
```

To upgrade, run the same command with the new tag. `cargo uninstall preflight-cli` removes it.

Then, in your project:

```bash
preflight-cli scan                                    # what breaks in ESC, and why
preflight-cli scan --from eu-central-1 --diff         # the safe fixes, as a diff
preflight-cli scan --from eu-central-1 --fix          # apply them, also in the source of a cdk.out or a plan
preflight-cli scan --to eu-west-1                     # another target Region
preflight-cli scan . --fail-on blocker -q --out esc-report.json   # fail a pipeline on what ESC does not offer
```

`scan` finds the templates, CDK `cdk.out` directories and Terraform plans in the current directory. For a CDK app without `cdk.out` or a Terraform configuration without a plan, it prints the command that produces one. The summary goes to stderr, and the JSON report to `--out <file>`, or to stdout when stdout is redirected.

For resources without IaC, `discover --from <region> --out <dir>` writes templates and a CDK app from the account and scans them. `plan` says how each resource reaches the target, and `compare --from <region>` lists what one Region offers and another does not. Every command, option and exit code is in the [CLI reference](docs/reference.md).

## Agent Skill

[`skills/preflight-cli/`](skills/preflight-cli/SKILL.md) lets a coding agent take your IaC to a target Region: it scans, applies the fixes in your source, asks before each proposal, records the decisions left to you in `PREFLIGHT-GAPS.md` and scans again. It never deploys or commits. Copy the folder into your project or home directory:

| Harness | Folder |
|---|---|
| Claude Code | `.claude/skills/preflight-cli/` |
| Kiro | `.kiro/skills/preflight-cli/` |
| Codex, GitHub Copilot, Cursor, Gemini CLI | `.agents/skills/preflight-cli/` |

## Documentation

* [User guide](docs/user-guide.md): scan, read the report, fix, accept gaps, gate CI, plan, compare and troubleshoot
* [Analyze and remediate repositories with AWS Transform](docs/aws-transform.md): the AWS Transform transformation definitions
* [How fixing works](docs/fix-flow.md): the flow of `--fix`, `--diff` and `--fix-to`, with a diagram
* [CLI reference](docs/reference.md): every command and option, exit codes, network access and permissions
* [Developer guide](docs/developer-guide.md): build, test and add rules

## Notice

This is sample code, for non-production usage. You should work with your security and legal teams to meet your organizational security, regulatory and compliance requirements before deployment. Third-party attributions are in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
