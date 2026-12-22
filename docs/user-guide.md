# Preflight CLI User Guide

Preflight CLI reads your infrastructure as code (IaC), checks it against what the target Region offers, by default the AWS European Sovereign Cloud (ESC), and tells you what breaks there, why, and what to change. This guide walks through the tasks: scan a repository, discover an account without IaC, read the report, fix templates, accept the gaps you decided on, gate continuous integration (CI), check your target account, plan a move, compare Regions and troubleshoot. The [CLI reference](reference.md) lists every option.

![How Preflight CLI works](how-it-works.png)

## Scan a Repository

Run `scan` in your project, or name the files and directories to check:

```bash
preflight-cli scan
preflight-cli scan infra/ services/ --out report.json
```

`scan` finds AWS CloudFormation and AWS Serverless Application Model (AWS SAM) templates, AWS Cloud Development Kit (AWS CDK) `cdk.out` directories and `terraform show -json` output. It downloads the public availability data once, then checks each input separately. The [CLI reference](reference.md#scan) lists the directories it skips and the limits of the search.

Preflight CLI does not read CDK or Terraform source. It reads the CloudFormation templates that `cdk synth` writes and the JSON of a Terraform plan. Produce them for the target Region first:

| Source | Produce the input |
|---|---|
| CDK app | `AWS_REGION=eusc-de-east-1 npx cdk synth`, then scan `cdk.out` |
| Terraform | In the configuration's directory: `d=$(mktemp -d) && terraform init && terraform plan -out "$d/tfplan" && terraform show -json "$d/tfplan" > "$d/<name>.json" && echo "$d/<name>.json"`, with the provider set to the target Region, then scan the printed file. `terraform show -json "$d/tfplan" \| preflight-cli scan -` works too |

A plan made against existing state, such as in CI after the first apply, also holds every value the provider computed for the resources it keeps. The scan reads those values as the plan's environment, not as typed. Each resource the plan keeps counts in the account its identity or its own ARN names, any other resource in the account most of the kept resources of its provider name, and otherwise in the account of the plan's `aws_caller_identity` data source, or without one the account most of the state's resources name; an `arn` the configuration sets names another resource, not this one's account. Where a rule tests whether an attribute is set, one the configuration does not set counts as unset, as in a first apply; a rule that compares a value still reads the provider's default. Single-valued zones, instance types and engine versions of the resources the plan keeps are checked where the configuration sets them. In live mode, the resources the plan keeps in the scanned account and Region count as used for the quotas, not as needed, and an update needs only what it adds, such as more reserved concurrency. Literals typed in the configuration, and accounts typed into root variables, are reported as for a first apply. An account that reaches a resource only through a `locals` value counts as the planning account when the state's resources name it too.

A plan holds sensitive values unencrypted, so keep it outside the project and delete it afterwards. The command the scan prints fills in `<name>` with the configuration's path under the scanned directory, `-` for `/` and `root` for the directory itself, so the finding ids of each configuration stay the same in every run. For a CDK app or Terraform configuration that has no input yet, the scan prints the command that produces it and runs nothing.

For a target other than ESC, add `--to <region>`. For a template that does not say which Region it was written for, add `--from <region>` with the Region it runs in today: hardcoded values of that Region are then fixed to use the Region the stack deploys in.

## Discover an Account Without IaC

Resources created in the console, or whose code is lost, have no template to scan. `discover`, in preview, writes IaC from the account itself. Run it with credentials for the account the workload runs in today:

```bash
preflight-cli discover --from eu-central-1 --profile <profile> --out discovered
preflight-cli discover --from eu-central-1 --profile <profile> --tag app=orders --fix --out orders
```

It reads the templates of the deployed stacks, has the [CloudFormation IaC generator](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html) model the resources no stack manages, and groups them into workloads by how they refer to one another: a function, its role, its log group and the API in front of it form one workload, and a VPC that several workloads use goes to a `shared` template. It then writes one CloudFormation template per workload, a TypeScript CDK app with one stack per workload, and scans the templates for the target Region. `--fix` applies the safe fixes before the CDK app is written, so the CDK code is ready for the target. `--tag app=orders` limits the run to one workload and the resources it uses, and `--group-by awsApplication` groups by a tag you already keep.

The summary also lists what the templates leave out: resources of types the IaC generator cannot model or that the role could not read, from AWS Resource Explorer, and the DNS record sets of hosted zones. A resource scan takes about 10 minutes per 1,000 resources, and `discover` reuses a scan of the last day. The [CLI reference](reference.md#discover) lists how resources are grouped, what is left out and the permissions.

The templates describe the resources as they are, with their names and settings, so they are the starting point for the IaC of the target, not a finished deployment. Review them before you commit or deploy them: write-only values such as passwords and Lambda code are parameters or missing, and `discovery.json` lists them; the CDK app reads a parameter without a default from the context. Other values, such as environment variables, are written as read.

## Read the Report

The summary on stderr is for people. The JSON report, written to `--out <file>` or to stdout when stdout is redirected, is for scripts and agents. A scan of a template with an AWS AppSync API and an AWS Lambda function looks like this:

```text
| x Not ready for eusc-de-east-1   2 blockers - 1 fix ready - 1 to review                          |
...
+- Required changes                                                     2 flag - 1 propose - 1 fix |
|   x flag     AWS AppSync not expanding -> remove or replace AWS AppSync                          |
|              `- Api  AWS::AppSync::GraphQLApi                                                    |
|                known mitigation: Run the GraphQL API on AWS Lambda behind Amazon API Gateway     |
|   x flag     lambda xray               -> remove or replace the feature                          |
|              `- Fn  AWS::Lambda::Function                                                        |
|   * propose  hardcoded `111122223333`  -> `${AWS::AccountId}`                                    |
|              `- Fn                                                                               |
|   * fix      hardcoded `arn:aws:`      -> `arn:${AWS::Partition}:`                               |
|              `- Fn                                                                               |
```

The report holds one verdict per resource in `findings`, and what to change in `required_changes`. Each required change has a tier, and its `targets` are the resources it applies to:

```json
{
  "tier": "fix",
  "cause": { "type": "hazard", "ids": ["arn-partition"] },
  "impact": "breaks",
  "change": "Build the ARN from the partition instead of the literal.",
  "targets": [{
    "input": 0, "id": "PF-c5afbe20", "logical_id": "Fn",
    "places": [{ "path": "Properties.Role", "find": "arn:aws:", "replace": "arn:${AWS::Partition}:", "line": 13 }],
    "location": { "file": "template.yaml", "line": 8 }
  }]
}
```

The tier says who decides:

| Tier | Meaning | Example |
|---|---|---|
| `fix` | Apply as stated; nothing changes where you deploy today | `arn:aws:` becomes the partition |
| `propose` | Apply after review; the change states its precondition and consequence | the deployment account instead of a literal account ID |
| `flag` | Your decision | an unavailable service, a documented deviation, a dependency |

Each change names the resources and properties it applies to, the file and line, the replacement in the language of your input, and the source of its rule: the target partition's user guide, the public data or live mode. For an unavailable service, the report can name a known mitigation with the AWS page that describes it. Each target has a finding id, `PF-` and 8 hex digits, which stays the same across runs that find the input at the same path under the same scanned path.

Some findings only need attention and block nothing:

- **Disputed**: the type exists in the target, but the service is only planned there. Test before relying on it.
- **Caveat**: the feature works with a documented difference. Read the quoted sentence.
- **Guide conflict**: the partition's user guide and the availability data disagree. Ask your AWS team to confirm.

## Fix Templates

`--fix` applies the `fix` changes to CloudFormation and AWS SAM templates in place and reports on the edited files. `--diff` shows the same edits as a diff and writes nothing. Commit first, so you can undo the edits with git and review them as a diff.

```bash
preflight-cli scan --from eu-central-1 --diff
preflight-cli scan --from eu-central-1 --fix
```

A hardcoded value becomes an `Fn::Sub` with `${AWS::Partition}`, `${AWS::Region}`, `${AWS::URLSuffix}` or `${AWS::AccountId}`. A value that is only the Region becomes `Ref: AWS::Region`, and the Region in `Fn::GetAZs` becomes an empty string, which means the Region of the stack. Comments, key order and layout stay as they are. Without version control, `--fix-to <dir>` writes the templates with the edits into a new or empty directory and leaves the originals unchanged.

`--fix` does not edit CDK or Terraform source, and it does not apply `propose` and `flag` changes. You apply those, or the [agent skill](#use-the-agent-skill) does. Edits the CLI cannot make are listed in the input's `not_fixed`, with the reason:

| Not edited | Why |
|---|---|
| A change without a replacement | The owner decides the replacement |
| A block scalar or a value over several lines | A splice would change the layout around it |
| A value that is not at its path in the file | It is generated or merged, for example by `Fn::ForEach` |
| A value in a short-form function that takes it as it is, such as `!Length`, or text around the Region in `Fn::GetAZs` | `Fn::Sub` cannot stand there |
| A template with a macro `Transform` other than AWS SAM and `AWS::LanguageExtensions` | The macro changes the template after the edit |
| A value under `Ref`, `Fn::GetAtt`, `Fn::FindInMap`, a `Condition` name, a `Fn::Join` or `Fn::Split` delimiter, or an AWS SAM `CodeUri` (`owner_decides`) | These take a name or a literal string, so no edit works; a person decides |
| A path that is a symbolic link | Fix the file it points to |
| An edit that would leave the template unreadable | The other edits are still made |
| Standard input | Scan the file instead |

## Accept Gaps

Some gaps stay on purpose, such as a service you replace later. Record them in `PREFLIGHT-GAPS.md`, the gap register the agent skill writes, and move the entries you accept under a heading that starts with "Accepted". `--accept` reads the finding ids from there:

```bash
preflight-cli scan . --accept PREFLIGHT-GAPS.md --fail-on blocker
```

Accepted findings stay in the report, marked `accepted`, and no longer count for the verdict or `--fail-on`. Ids under other headings, such as open decisions, are not accepted. A plain text file with one id per line works too, as long as no line starts with `# `. Disputed findings have no id, so they cannot be accepted. Ids the scan no longer finds, such as fixed gaps, are listed in a warning so you can remove them.

## Gate CI and Code Scanning

`--fail-on` exits 2 when a finding of the kinds you name exists that is not accepted:

- `blocker`: the target does not offer a resource type, service, value or property the code uses, or its user guide documents a deviation.
- `hazard`: a hardcoded value, including those that break in the target, such as `arn:aws:` in ESC, and environment literals and dependencies.
- `disputed`: findings to verify.

`--fail-on blocker,hazard` fails while a blocker, a hardcoded value, an environment literal or a dependency is neither fixed nor accepted.

In CI, stdout is usually captured, so name the path and write the report to a file:

```bash
preflight-cli scan . --accept PREFLIGHT-GAPS.md --fail-on blocker,hazard -q --out esc-report.json
preflight-cli scan . --accept PREFLIGHT-GAPS.md --fail-on blocker,hazard --format sarif --out preflight-cli.sarif
```

The second command writes Static Analysis Results Interchange Format (SARIF), which GitHub and GitLab code scanning show at each finding's file and line. Produce the CDK and Terraform inputs in the job before the scan, with the commands in [Scan a Repository](#scan-a-repository), and pass the produced files: with `--fail-on`, an input that still needs producing fails the run with exit 1.

## Run Offline or Repeat a Run

To get the same results in every run, or to run without network access, save the public data once with `--data-out <file>` and pass it to later runs with `--data <file>`. A saved file answers the same inputs, target and options again, and stops with an error for a request it does not hold.

## Check Your Target Account

Public sources are not always current, and they can disagree. With a read-only profile for an account in the target, live mode reads the target itself, and its answers replace the public data:

```bash
preflight-cli scan --profile <profile>
```

It also checks Availability Zones, Amazon Bedrock models, Amazon RDS instance classes and resource properties, and the account: whether the Region is enabled, whether the input fits the quotas, whether service control policies (SCPs) deny the Region or a service, and whether the public AWS Systems Manager parameters the input resolves exist. The [CLI reference](reference.md#live-mode-permissions) lists the permissions.

## Plan a Move

`plan` runs the scan, then says how each resource reaches the target with IaC: deploy the stacks, fill the data stores they created, switch traffic, retire the source.

```bash
preflight-cli plan template.yaml --from eu-central-1 --out plan.json
```

The summary lists the data to fill, what to handle at the switch, what a scan blocker stops and what needs a decision. Each mechanism rests on a quoted sentence of the AWS documentation. A resource marked "no known way" may still be movable; no documented mechanism covers it yet. For a move into AWS GovCloud (US), the plan also names the services whose data can leave the GovCloud Regions. `plan` takes one input and changes nothing.

## Compare Regions

`compare` lists what one Region offers and another does not, with the roadmap state in the target. It needs no IaC, so use it to choose a Region or to check a service before you write code:

```bash
preflight-cli compare --from eu-central-1
```

It covers products, CloudFormation resource types, config values such as instance types and engine versions, and resource properties. ESC publishes no CloudFormation schemas, so for ESC, properties are compared only with `--profile <profile> --properties`, which reads them from your account and takes several minutes.

## Use the Agent Skill

The [agent skill](../skills/preflight-cli/SKILL.md) lets a coding agent take your IaC to the target: it scans, applies the fixes in your source, also in CDK and Terraform, asks before each proposal, records the decisions left to you in `PREFLIGHT-GAPS.md` and scans again. It never deploys or commits. Copy `skills/preflight-cli/` into your project or home directory, under `.claude/skills/`, `.kiro/skills/` or `.agents/skills/`, depending on your agent.

The skill can also use the [AWS Knowledge Model Context Protocol (MCP) server](https://awslabs.github.io/mcp/servers/aws-knowledge-mcp-server) to research flags, for example where a substitute service is available. It needs no AWS account:

```json
{ "mcpServers": { "aws-knowledge-mcp-server": { "url": "https://knowledge-mcp.global.api.aws", "type": "http" } } }
```

The server's answers go into the gap register; the scanner's report alone decides what the agent edits.

## Troubleshoot

| Symptom | Cause and what to do |
|---|---|
| Exit 3, "data source failure" | A host is blocked or slow. Allow the hosts in [Network Access](reference.md#network-access), set `HTTPS_PROXY` if you use a proxy, or raise `--timeout` |
| Exit 4 | Live mode could not authenticate: the profile does not exist, or its credentials expired. Check with `aws sts get-caller-identity --profile <profile>` |
| An input has `status` `needs_input` | A CDK app or Terraform configuration has no input yet. Run the `command` the report gives, then scan the produced input |
| Exit 1 with `--data` | The saved data does not hold a request this run makes. Save it again with `--data-out` for these inputs and options |
| A warning that live checks were skipped | The role cannot read something, such as service control policies outside the management account. The warning names each skipped check |

## Limits

- Only what the input declares is checked, not settings made outside it.
- The `Description` of a resource and of the AWS SAM `Globals` is free text and is not checked.
- Custom resources backed by your own code, and nested stacks in a single template, are not assessed. Scanning `cdk.out` or the processed template covers more.
- Terraform `aws_*` resources are checked per service, not per type, and their properties are not checked. The `awscc` provider and live mode give type-level answers.
- AWS SAM resources are checked as their base type; resources AWS SAM generates from event sources are not.
- In live mode, a service whose host name does not resolve is "not offered" only in ESC; elsewhere the result is `unverified`.
- Live quota checks cover VPCs, internet gateways, Elastic IPs and Lambda reserved concurrency.
- `plan` covers the most frequent resource types; others need a decision.
- AWS China publishes no product, roadmap or config value data, so those checks need live mode there.

These limits are also good places to contribute; see the [developer guide](developer-guide.md).

## See Also

- [CLI reference](reference.md): every command, option and exit code
- [Analyze and remediate repositories with AWS Transform](aws-transform.md): the transformation definitions
- [Developer guide](developer-guide.md): build, test and add rules
- AWS resources that cover what Preflight CLI does not:
  - [Capability Insights for AWS](https://docs.aws.amazon.com/solutions/capability-insights-for-aws/): a Regional availability dashboard you deploy in your own account
  - [Service Quotas Replicator for AWS](https://github.com/aws-samples/sample-service-quotas-replicator-for-aws): compares service quotas between accounts and Regions
  - [CloudFormation IaC generator](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html): generates templates for resources not in IaC yet, which Preflight CLI can then scan
  - [Considerations for migrating workloads between AWS Regions](https://aws.amazon.com/blogs/mt/considerations-for-migrating-workloads-between-aws-regions/): what to plan beyond the IaC
- The documented service differences: the [ESC](https://docs.aws.eu/esc/latest/userguide/services.html), [AWS China](https://docs.amazonaws.cn/en_us/aws/latest/userguide/services.html) and [AWS GovCloud (US)](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-services.html) user guides
