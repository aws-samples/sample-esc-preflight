# esc-preflight User Guide

This guide explains how to scan many inputs at once, act on the report, apply the safe changes with `--fix`, accept the gaps you decided on, run from saved data, and prepare a move with `plan` and `compare`. The [README](../README.md) covers installation and the basic commands.

## Scanning Many Inputs

`scan` takes any number of paths and searches directories for CloudFormation and AWS SAM templates, CDK `cdk.out` directories and `terraform show -json` output. It skips hidden folders such as `.git` and `.terraform`, and `node_modules`, `build`, `dist`, `target`, `vendor` and `__pycache__`; a template inside a found `cdk.out` is not a second input:

```bash
esc-preflight scan infra/ services/ --out report.json
```

The public data is fetched once for all inputs, and each input is checked on its own. The report lists every input under `inputs`, with its status and verdict:

| Status | Meaning |
|---|---|
| `scanned` | Checked; `verdict` is `ready`, `ready_after_changes` or `blocked` |
| `needs_input` | A CDK app or Terraform configuration without a synthesized or planned input; `command` produces it, run in `path`. The scan never runs it. The Terraform command writes the plan to a temporary directory outside the project, because a plan holds sensitive values unencrypted, and prints the file to add to the scan paths. With `--fail-on`, an input that needs producing exits 1 |
| `error` | The input could not be read; `error` says why. The other inputs are still scanned, and the run exits 1 at the end. A search that stops at its bounds (5,000 inputs or 200,000 directory entries) adds an `error` entry too |

Findings and required changes name their input by its index in `inputs`. Each target of a required change has an `id`, `PF-` and 8 hex digits, which stays the same across runs while the target Region, the input path under the scanned path, the resource, the cause and the property paths stay, also when you scan from another directory or another checkout. With several scanned paths, the input path starts with the scanned directory under the directory they are all in. With one input, the summary has the detailed layout; with several, it has one line per input that needs something.

## Reading the Scan Report

Every finding that needs action becomes a required change. Its tier says who decides:

| Tier | Meaning | Example |
|---|---|---|
| `fix` | Apply as stated; nothing changes where you deploy today | `arn:aws:` becomes the partition |
| `propose` | Apply after review; the change states its precondition and consequence | the deployment account instead of a literal account ID |
| `flag` | Your decision | an unavailable service, a documented deviation, a dependency |

Each change names the resources and properties it applies to, the replacement in the language of your input, and the source that decided it, such as the user guide of the target's partition or live mode. For an unavailable service, the report can name a known mitigation, such as another AWS service, with the AWS page that describes it.

Hardcoded values either break in the target, because they name another Region, partition or account, or only tie the input to one Region. Pass `--from <region>` for a template that does not state its Region: literals of that Region then become fixes.

Some findings only need attention:

- **Disputed**: the type exists in the target, but the service is only planned there. Test before relying on it.
- **Caveat**: the feature works with a documented difference. Read the quoted sentence.
- **Guide conflict**: the partition's user guide and the availability data disagree. Ask your AWS team to confirm.

None of these blocks deployment. In CI, `--fail-on` takes one category: `blocker` fails the build on what cannot deploy, `hazard` on hardcoded values and dependencies, and `disputed` on disputed findings, guide conflicts and resources the scan cannot assess. The JSON report follows the schemas in [`schema/`](../schema); for automation, read its codes and counts, not its text.

## Live Mode

Public sources are not always current, and they can disagree. Live mode reads your account in the target Region with read-only calls and overrides them:

```bash
esc-preflight scan --profile <profile>
```

Live mode also checks Availability Zones, Bedrock models, RDS instance classes and resource properties, and it runs account checks: whether the Region is enabled, whether the input fits the account's quotas, whether service control policies deny the Region or a service, and whether the public SSM parameters the input resolves exist.

The role needs [`iam/esc-preflight-readonly.json`](../iam/esc-preflight-readonly.json) plus read access to the services in your input. Service control policies can only be read from the management account or a delegated administrator; a check the role cannot read is skipped with a warning.

## Fixing Templates

`--fix` applies the `fix` changes to CloudFormation and AWS SAM templates in place, then reports on the edited files; `--diff` prints the same edits as a unified diff to stdout and writes nothing. Commit or stash first: git is the undo, and the diff or the pull request is the review.

```bash
esc-preflight scan infra/ --from eu-central-1 --diff
esc-preflight scan infra/ --from eu-central-1 --fix
```

What it does:

- It applies only the `fix` tier. A hardcoded value becomes an `Fn::Sub` with `${AWS::Partition}`, `${AWS::Region}`, `${AWS::URLSuffix}` or `${AWS::AccountId}`; a value that is only the Region becomes `Ref: AWS::Region`, and the Region in `Fn::GetAZs` becomes an empty string, which means the Region of the stack. Comments, key order, indentation and layout outside the edited values stay.
- With `--from <region>`, a Region literal of that Region is a `fix`, so `--fix` replaces it without another option.
- `propose` and `flag` changes stay. The report's `required_changes` lists them for the agent skill, which asks before each proposal.
- CDK and Terraform inputs are generated, so their fixes go into the source; the agent skill does that. `--fix` leaves them alone.
- With `--diff`, the JSON report goes to `--out` only; the diff applies with `git apply`.
- Without version control, use `--fix-to <dir>`: it writes every CloudFormation and AWS SAM template, edited or as it is, under a new or empty directory by its path under the scanned path, leaves the originals unchanged, and reports on the copies. A later scan of a directory that contains `<dir>` finds the copies too.

```bash
esc-preflight scan template.yaml --from eu-central-1 --fix-to esc/
```

A template that cannot be read or written is listed in its input's `not_fixed` and makes the run exit 1; the other templates are still fixed. Standard input is never edited.

What it does not edit, with the reason in the input's `not_fixed` list:

| Not edited | Why |
|---|---|
| A change without a replacement | The owner decides the replacement |
| A block scalar or a value over several lines | A splice would change the layout around it |
| A value that is not at its path in the file | It is generated or merged, for example by `Fn::ForEach` |
| A value in a short-form function that takes it as it is, such as `!Length`, or text around the Region in `Fn::GetAZs` | `Fn::Sub` cannot stand there |
| An edit that would leave the template unreadable | The other edits are still made |
| A template with a macro `Transform` other than AWS SAM and `AWS::LanguageExtensions` | The macro changes the template after the edit |
| A path that is a link | Fix the file it points to |

A value under `Ref`, `Fn::GetAtt`, `Fn::FindInMap`, a `Condition` name, or in the delimiter of `Fn::Join` or `Fn::Split` is marked `owner_decides`: these take a name, an attribute or a literal string, so no edit in the template works, and a person decides. The scan ignores the `Description` of a resource and of the AWS SAM `Globals`, which is free text.

The edits add no resource type, property or service, so the scan of the edited files reads the data fetched for the originals.

## Accepting Gaps

Some gaps stay on purpose, such as a service you replace later. `--accept <file>` reads finding ids from a text file. A plain list of ids is read whole. A Markdown file, such as the gap register `PREFLIGHT-GAPS.md` of the agent skill, counts only the ids in sections whose heading starts with "Accepted", so open decisions elsewhere in it are not accepted. A `#` line makes a file Markdown, so keep comments out of a plain list:

```bash
esc-preflight scan --accept PREFLIGHT-GAPS.md --fail-on blocker
```

Accepted targets stay in the report with `accepted: true` and no longer count for `outcome`, the input's `verdict` and `--fail-on`. A finding id covers one target Region, so an accepted gap for one Region is not accepted for another. Disputed findings have no id, so `--fail-on disputed` still sees them. Ids in the file that the scan no longer has, such as fixed gaps, are listed in an `accepted-not-found` warning.

## Saved Data

Every run fetches the current public data by default. `--data-out <file>` saves every public response the run fetched, with its URL and time; `--data <file>` runs again from that file, without network access and with the same data:

```bash
esc-preflight scan infra/ services/ --data-out esc-data.json
esc-preflight scan infra/ services/ --data esc-data.json --fail-on blocker
```

A snapshot answers the scan that wrote it again: the same inputs, target and options. The report names the snapshot in `sources.data_snapshot`, and `sources.fetched_at` is when it was written. Scan a whole wave of inputs in one run to give them one snapshot. A run that needs data the snapshot does not hold, or another target, stops with an error. Live mode still reads the account. `plan` and `compare` take both options too.

## SARIF

`--format sarif` writes the report as SARIF 2.1.0 for code-scanning tools such as GitHub and GitLab code scanning:

```bash
esc-preflight scan --format sarif --out esc-preflight.sarif
```

There is one rule per cause type and one result per target of a required change, at its file and line where the input has them. Blocking causes are errors, other `fix` and `propose` changes warnings, other flags notes. The finding id is the fingerprint, and accepted findings are suppressed. Inputs that need input or could not be read are results of their own.

The CLI never calls a model. The agent skill is the only place a model runs.

## Plan

`plan` runs the scan, then says how each resource reaches the target. It follows a move done with IaC:

1. Deploy the stacks in the target. Data stores that restore from a copy, such as a DynamoDB table imported from an S3 export within a partition, deploy from it.
2. Fill the data stores the stacks created, such as a bucket through S3 Replication.
3. Switch traffic: drain the source queues, and re-encrypt data under the new KMS keys.
4. Retire the source.

```bash
esc-preflight plan template.yaml --from eu-central-1 --out plan.json
```

The summary lists the data to fill, what to handle at the switch, what a scan blocker stops, and what needs a decision, then the steps in order. A resource with no known way is not impossible to move; no documented mechanism covers it yet. Each mechanism rests on a quoted sentence of the AWS documentation, linked in the JSON.

For a move into AWS GovCloud (US), the plan also names the services whose GovCloud guide page lists data that can leave the GovCloud Regions, so export-controlled data stays out of those fields.

`plan` changes nothing and takes one input and the scan options except `--fail-on`, `--all`, `--fix`, `--diff`, `--fix-to`, `--accept` and `--format`.

## Compare

`compare` lists what one Region offers and another does not, with the roadmap state in the target. It needs no IaC, so use it to choose a Region or to check a service before you write code:

```bash
esc-preflight compare --from eu-central-1 --to eusc-de-east-1
```

It covers products and features, CloudFormation resource types, config values such as instance types and engine versions, and resource properties. Products and types that are not expanding to the target, or not available there, are marked red: neither is on its roadmap, so they need an alternative.

ESC publishes no CloudFormation schemas, so for ESC, properties are compared only with `--properties` and an account, such as `--profile <profile> --properties`. This reads the schemas from your account and takes several minutes.

## See Also

- [AWS European Sovereign Cloud User Guide](https://docs.aws.eu/esc/latest/userguide/services.html), [AWS China User Guide](https://docs.amazonaws.cn/en_us/aws/latest/userguide/services.html) and [AWS GovCloud (US) User Guide](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-services.html): the documented service differences
- [AWS Capabilities by Region](https://builder.aws.com/build/capabilities): the public availability data
- [Development](DEVELOPMENT.md): rules, data and tests
- [Mass migrations with AWS Transform](aws-transform.md): the transformation definitions for continuous modernization
