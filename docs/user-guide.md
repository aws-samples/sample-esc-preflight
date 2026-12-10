# esc-preflight User Guide

This guide explains how to act on a scan report, what live mode adds, how `rewrite` applies the safe changes to a template, and how the `plan` and `compare` commands help you prepare a move. The [README](../README.md) covers installation and the basic commands.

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

## Rewrite

`rewrite` writes a new version of one CloudFormation or AWS SAM template with the `fix` changes of the scan applied, scans the new version and reports what is left. Use it for a single template, such as an AWS Solutions template or a Service Catalog product. For CDK or Terraform source, use the agent skill, which edits the source.

```bash
esc-preflight rewrite template.yaml --from eu-central-1 --out template.esc.yaml
```

What it does:

- It applies only the `fix` tier; there is no option for another. The input is never modified: `--out` and `--report` must be other files than the input and each other, also through links, and an existing `--out` needs `--force`.
- A hardcoded value becomes an `Fn::Sub` with `${AWS::Partition}`, `${AWS::Region}`, `${AWS::URLSuffix}` or `${AWS::AccountId}`; a value that is only the Region becomes `Ref: AWS::Region`, and the Region in `Fn::GetAZs` becomes an empty string, which means the Region of the stack. Comments, key order and layout outside the edited values stay. An AWS SAM template is rewritten the same way.
- The template is read on its own, also when it sits next to a `cdk.out` manifest, so the scan of the new file finds what the rewrite left.
- With `--from <region>`, a Region literal of that Region is a `fix`, so `rewrite` replaces it without another option.
- `propose` and `flag` changes stay in the new template. The summary and the report's `required_changes` list them for the agent skill, which asks before each proposal.

What it skips, with the reason in the summary and in the report's `skipped` list:

| Skipped | Why |
|---|---|
| A change without a replacement | The owner decides the replacement |
| A block scalar or a value over several lines | A splice would change the layout around it |
| A value that is not at its path in the file | It is generated or merged, for example by `Fn::ForEach` |
| A value in a short-form function that takes it as it is, such as `!Length`, or text around the Region in `Fn::GetAZs` | `Fn::Sub` cannot stand there |
| An edit that would leave the template unreadable | The other edits are still made |

The scan ignores the `Description` of a resource and of the AWS SAM `Globals`, which is free text, so `rewrite` never edits one.

A value under `Ref`, `Fn::GetAtt`, `Fn::FindInMap`, a `Condition` name, or in the delimiter of `Fn::Join` or `Fn::Split`, is not skipped but flagged: these take a name, an attribute or a literal string, so no edit in the template works. It is listed under "Left for you" and in the report's `flagged` list, counts in `needs_decision`, and the agent skill records it for the owner. A literal in the `CodeUri` of an AWS SAM function is a flag in the scan already, since AWS SAM cannot read an intrinsic function there, so it appears in `required_changes`.

Why `rewrite` flags these instead of editing them: a Region, partition or `amazonaws.com` string in such a place is an identifier or a separator. Changing it would break a reference or the list the delimiter builds. The skill never edits for a flag, so a person decides.

`rewrite` rejects input that is not one template file: a directory, `cdk.out`, a Terraform plan and standard input, and a template with a macro `Transform` other than AWS SAM and `AWS::LanguageExtensions`, because a macro changes the template after the edit.

The JSON report follows [`schema/rewrite.schema.json`](../schema/rewrite.schema.json). It goes to `--report <file>`, or to stdout when stdout is redirected. `applied`, `skipped` and `flagged` hold one entry per decision, with its resources and places: the `path`, the text found, and the replacement or the reason. `outcome` and `required_changes` come from the scan of the new version, so `--fail-on` exits 2 on what the new version still has. The two scans read the public sources once.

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

`plan` changes nothing and takes the scan options except `--fail-on` and `--all`.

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
