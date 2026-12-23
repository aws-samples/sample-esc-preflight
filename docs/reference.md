# CLI Reference

Every command, option and exit code of Preflight CLI, the report formats, and what a run reads and needs. Preflight CLI checks infrastructure as code (IaC): AWS CloudFormation and AWS Serverless Application Model (AWS SAM) templates, AWS Cloud Development Kit (AWS CDK) cloud assemblies and Terraform plans. For how to use them together, see the [user guide](user-guide.md). `preflight-cli <command> --help` prints the options with examples.

## Commands

| Command | What it does |
|---|---|
| `preflight-cli scan [PATHS]...` | Checks templates, CDK cloud assemblies and Terraform plans for the target, and fixes templates, CDK source and Terraform source with `--fix` |
| `preflight-cli plan [PATH]` | Runs the scan on one input, then says how each resource reaches the target, in waves |
| `preflight-cli compare --from <FROM>` | Lists what one Region offers and another does not; needs no IaC |
| `preflight-cli discover --from <FROM> --out <DIR>` | Writes the IaC of an AWS account: the templates of its stacks, and for the resources no stack manages, one CloudFormation template and CDK stack per workload; then scans them |
| `preflight-cli --version` | Prints the version |

The target is the Region you move to, `--to`, by default `eusc-de-east-1`, the Region of the AWS European Sovereign Cloud (ESC) in Germany. Its partition decides which user guide and which literals apply.

## scan

`preflight-cli scan [OPTIONS] [PATHS]...`

Each path is a template (JSON or YAML), a CDK `cdk.out` directory, `terraform show -json` output, or a directory to search for them; `-` reads stdin. Without a path, `scan` reads stdin when stdin is not a terminal and not empty, and the current directory otherwise. In scripts and CI jobs, name the path, for example `.`.

A directory search skips hidden directories and `node_modules`, `build`, `dist`, `target`, `vendor` and `__pycache__`. It stops at 25 levels of directories, and after 5,000 inputs or 200,000 directory entries with an input error. A file found in a directory that cannot be read, is larger than 20 MB or does not look like a template is skipped without a message; name the file to see why.

**Target**

| Option | Default | Description |
|---|---|---|
| `--to <TO>` | `eusc-de-east-1` | The Region to move to |
| `--from <FROM>` | | The Region the workload runs in today. A literal of this Region in a template that does not name its Region then means the deployment's own Region, and its fix is the deployment Region |
| `--account <ACCOUNT>` | | The account the input moves to, 12 digits. Literals of other accounts then break |

`--from` and `--to` must be known Regions and must differ.

**Live mode** (read-only checks in your account in the target)

| Option | Default | Description |
|---|---|---|
| `--profile <PROFILE>` | | AWS profile; turns on live mode |
| `--role-arn <ROLE_ARN>` | | Role to assume, on top of the profile or the default credentials; turns on live mode |
| `--live` | | Live mode with the default credential chain |

**Fixes**

| Option | Default | Description |
|---|---|---|
| `--fix` | | Apply the `fix` changes in place: to CloudFormation and AWS SAM template files, then report on the edited templates, and to the source of a CDK app or Terraform configuration whose cloud assembly or plan is scanned, which leaves the input stale |
| `--diff` | | Print the `fix` changes as a unified diff, and write nothing; the report then goes to `--out` only |
| `--fix-to <DIR>` | | Write every CloudFormation and AWS SAM template file, edited or as it is, into a new or empty directory, by its path under the scanned path, and a copy of the CDK app or Terraform configuration directory of each cloud assembly or plan, edited (for Terraform with the local modules, paths and link targets the configuration names under a scanned path, laid out as in the original; hidden directories other than `.git` and `.terraform` are copied, state, plan and secret files (`*.tfstate`, `*.tfplan`, `*.auto.tfvars`, `.env`, `*.pem`, plan JSON) are not, only regular files are, at most 512 MiB in all, and a link stays a relative link when its target is in the copy; any other link is left out and named in `not_fixed`; see the user guide); the originals stay unchanged |
| `--source <DIR>` | | With `--fix`, `--diff` or `--fix-to`: the directory of the Terraform root module or the CDK app a plan or cloud assembly was made from, when the scan does not find it |

`--fix`, `--diff` and `--fix-to` exclude one another. They edit template files and the source of CDK apps (TypeScript, also when `cdk.json` runs the compiled output of a `.ts` entry that `tsconfig.json` maps back) and Terraform configurations, never a cloud assembly, a plan or stdin. A CDK app is the directory with `cdk.json` next to `cdk.out`; a Terraform configuration is paired with its plan by the plan's file name (`<path with - for />.json`, or `root`) or by the plan's directory, else `--source` names it. After a source edit the entry of the input is of the input as scanned: `fixed` counts the values edited in source, `written` is the copied directory, and `regenerate` is the command that makes the input again, to scan it again. The CLI runs neither `cdk synth`, `terraform plan` nor `npm`. `--diff` prints one diff for all inputs, and `git apply` takes it from one directory: the directory the scan ran in when every edited file is under it, else the deepest directory that holds all edited files. The diff names every path relative to that directory with `a/` and `b/`, never with `..`, quoted as Git quotes a path with a space or a special character, and the run prints the directory on stderr (`Apply the diff with git apply from <dir>`; `--quiet` hides that line, as it hides the other stderr text) and writes it as `apply_from`, an absolute path, in the entry of each input that has a diff, so a program that reads the JSON report needs neither. A file that two inputs edit (a Terraform module that is also a configuration of its own) is in the diff once, and its edits count once in `fixed`. A file that two inputs would edit in different ways is edited for the first only, and the other is in `not_fixed` with `the file is edited differently for another input`. When a file needs more than a limited search to find the smallest diff (a few million numbers), its middle part is one hunk that deletes and inserts the lines between the common start and end; it applies the same and is larger. A later scan of a directory that contains the `--fix-to` directory also finds the copies.

**Gating**

| Option | Default | Description |
|---|---|---|
| `--fail-on <FAIL_ON>` | | Exit 2 when a finding of one of these kinds exists that is not accepted; several kinds are separated by commas, such as `blocker,hazard` |
| `--accept <FILE>` | | Accept the finding ids this file names. Accepted findings stay in the report, marked accepted, and do not count for `--fail-on` |

The kinds of `--fail-on`:

- `blocker`: a resource type, service, operation, value or property the target does not offer, a deviation its user guide documents, or a failed account check.
- `hazard`: a hardcoded value, whether it breaks in the target, such as `arn:aws:` in ESC, or only ties the code to one Region; an environment literal; a documented dependency.
- `disputed`: a disputed or cannot-assess finding, or a guide conflict.

`--accept` reads the ids, `PF-` and 8 lowercase hex digits. In a Markdown file, only ids under a heading that starts with "Accepted", in any case, count, down to the next heading of the same or a higher level. A file without Markdown headings is read whole, so one `# ` comment line turns a plain list into Markdown. Disputed findings have no id and cannot be accepted. A target is accepted when its `id` or its `legacy_id` is listed. An id the scan no longer finds gives the warning `accepted-not-found`. A missing file exits 1.

**Output**

| Option | Default | Description |
|---|---|---|
| `--out <OUT>` | stdout when it is redirected or piped | Write the report here. With stdout on a terminal and no `--out`, no report is written |
| `--format <FORMAT>` | `json` | `json` (schema 3) or `sarif` (Static Analysis Results Interchange Format, SARIF 2.1.0) |
| `--pretty` | | Indent the JSON |
| `--all` | | Report every resource, not only those that need action, and every documented difference of the input's services |
| `-q`, `--quiet` | | No summary, progress line or input errors on stderr; the report still has them |

**Data**

| Option | Default | Description |
|---|---|---|
| `--data-out <FILE>` | | Save every public response the run fetches |
| `--data <FILE>` | | Read the public data from a file `--data-out` wrote, instead of the network; live mode still reads the account |
| `--timeout <TIMEOUT>` | `60` | Per-request timeout in seconds, 1 to 3600 |

`--data-out` and `--data` exclude one another.

## plan

`preflight-cli plan [OPTIONS] [PATH]`

`PATH` is one input: a template, a CDK `cdk.out` directory, `terraform show -json` output, or a directory. In a directory, `plan` takes its `cdk.out`, else the one template or plan at its top level; it does not search subdirectories, and several templates there are an error. Without a path, it reads stdin as `scan` does.

| Option | Default | Description |
|---|---|---|
| `--to <TO>` | `eusc-de-east-1` | The Region to move to |
| `--from <FROM>` | | The Region the workload runs in today; it decides the partition limits of the move, and Region literals are read as for `scan` |
| `--account <ACCOUNT>` | | The account the input moves to, 12 digits |
| `--profile <PROFILE>`, `--role-arn <ROLE_ARN>`, `--live` | | Live mode, as for `scan` |
| `--out <OUT>` | stdout when it is redirected or piped | Write the plan JSON here |
| `--pretty` | | Indent the JSON |
| `-q`, `--quiet` | | No summary or progress line on stderr |
| `--data-out <FILE>`, `--data <FILE>`, `--timeout <TIMEOUT>` | | As for `scan` |

## compare

`preflight-cli compare --from <FROM> [OPTIONS]`

| Option | Default | Description |
|---|---|---|
| `--from <FROM>` | required | The Region the workload runs in today |
| `--to <TO>` | `eusc-de-east-1` | The Region to compare it with |
| `--profile <PROFILE>` | | AWS profile for the `--to` Region: its CloudFormation registry replaces the public data; turns on live mode |
| `--role-arn <ROLE_ARN>` | | Role to assume in the `--to` Region; turns on live mode |
| `--live` | | Read the `--to` Region's registry with the default credential chain |
| `--properties` | | Also read the `--to` Region's resource schemas to compare properties; needs live mode and takes several minutes |
| `--out <OUT>`, `--pretty`, `-q`, `--quiet` | | As for `plan` |
| `--data-out <FILE>`, `--data <FILE>`, `--timeout <TIMEOUT>` | | As for `scan` |

## discover

`preflight-cli discover --from <FROM> --out <DIR> [OPTIONS]`

`discover` is in preview: review its templates before you deploy them. It reads the account in the `--from` Region with the credentials given, the account the workload runs in today, and writes into `<DIR>`:

| Path | Content |
|---|---|
| `stacks/` | The template of every deployed stack, by stack name |
| `workloads/` | One CloudFormation template per workload, for the resources no stack manages, which the [CloudFormation IaC generator](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html) models |
| `cdk/` | A TypeScript AWS CDK app with one stack per workload template |
| `preflight-report.json` | The scan of `stacks/` and `workloads/` for `--to` |
| `discovery.json` | What was read, grouped and left out, following [`schema/discovery.schema.json`](../schema/discovery.schema.json); after an error, also what was written until then, with `error` |

| Option | Default | Description |
|---|---|---|
| `--from <FROM>` | required | The Region to read |
| `--out <DIR>` | required | A new or empty directory |
| `--to <TO>` | `eusc-de-east-1` | The Region to move to, for the scan |
| `--profile <PROFILE>` | default credential chain | AWS profile for the account to read |
| `--role-arn <ROLE_ARN>` | | Role to assume in the account, on top of the profile or the default credentials |
| `--tag <KEY[=VALUE]>` | | Only stacks that carry this tag or manage a resource with it, resources with it, and the resources the IaC generator relates to them directly, such as the role of a tagged function |
| `--group-by <KEY>` | | Workloads whose first resources have the same value of this tag form one workload, such as `awsApplication` |
| `--fix` | | Apply the scan's `fix` changes to the written templates before the CDK app is written from them; not with `--no-scan` |
| `--no-cdk` | | Write no CDK app |
| `--no-scan` | | Do not scan the written templates |
| `--wait <WAIT>` | `60` | Minutes to wait for the resource scan and for each generated template, 1 to 1440 |
| `--timeout <TIMEOUT>` | `60` | Per-request timeout in seconds, 1 to 3600 |
| `-q`, `--quiet` | | No summaries or progress line on stderr |

**Resource scan and templates.** A full scan of the account in the Region takes about 10 minutes per 1,000 resources. `discover` reuses a completed full scan of the last 24 hours, because an account can start 10 scans a day, or 1 for more than 10,000 resources, and one at a time; CloudFormation keeps a scan for 30 days. The IaC generator then models the resources no stack manages, other than the stacks themselves, filtered by `--tag`, and the resources it relates to them, 100 per generated template and four templates at a time. `discover` reads each generated template, named `preflight-cli-<time>-<n>`, and deletes it from CloudFormation; one it could not delete is listed under `not_generated` in `discovery.json`, to delete in the IaC generator of the CloudFormation console. A generated template fails as a whole where one of its resources was deleted after the scan; `discover` generates its resources again in halves, down to single resources, and `not_generated` names each resource whose template still fails: a deleted one, or one that names a deleted one. The IaC generator covers only the resource types the Cloud Control API supports in the Region; the [resource type support](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/resource-import-supported-resources.html) table lists them.

**What is left out.** Resources AWS provides or creates itself, because no template creates them and the service creates them again in the target: service-linked and IAM Identity Center roles, by their reserved name prefixes; service defaults such as the `default` event bus, `default` parameter groups, `CodeDeployDefault` configurations, the ElastiCache `default` users, the X-Ray `Default` group and sampling rule, the Athena `primary` workgroup, the EventBridge Scheduler `default` group, the `FARGATE` capacity providers, the S3 Storage Lens default dashboard and the primary billing view; Config and EventBridge rules AWS Control Tower and EC2 Auto Scaling create; AWS AppConfig extensions named `AWS.`; SSM documents and RAM permissions Amazon owns, and SSM documents other accounts share; AWS managed KMS keys and their `aws/` aliases, a setting outside policies that names such a key taking the alias instead, or left out where it takes an ARN, so the service uses its own key in the target; CloudFront's managed cache, origin request and response headers policies, named `Managed-`; network interfaces a service manages, such as those of EFS mount targets and Lambda functions, attachments to no instance, and Elastic IP associations to such an interface or to one the templates do not hold; the association of a VPC's primary CIDR block, which EC2 makes with the VPC; and log streams, which hold data. A resource a kept one refers to stays in the template where it is a literal name. The scan does not always list Lambda layer versions, CloudFront functions or origin access identities; a note names each layer of the account that a function uses, each CloudFront function a distribution associates, and each origin access identity a policy names, that the templates do not hold, to create in the target before the template that uses it deploys. A volume whose device an instance's block device mappings name is left out with its attachment, because the mapping creates it at launch with the same settings, and every mapping loses its snapshot, which the image supplies; the scan flags the image and snapshot IDs that stay, whose copies in the target the templates must name. `discovery.json` lists everything left out under `aws_managed`. The scan also lists an Aurora or RDS database, with its parameter and subnet groups, as an Amazon Neptune and Amazon DocumentDB resource, because these services share an API; `discover` keeps the type that matches the engine or parameter group family the RDS API reports, and lists the others under `duplicates`. The default security group of a VPC, which EC2 creates with the VPC, is the VPC's `DefaultSecurityGroup` attribute in the templates that hold the VPC, and is left out where they do not, with a note for the rules that keep its ID; its rules other than the ones EC2 adds become rules of their own, and a note names a default group whose EC2 rules were removed, including the IPv6 allow-all egress rule of an IPv6 VPC, since EC2 adds them in the target. A `Ref` the IaC generator wrote to a resource that went to another template becomes an import where that template deploys first, else the resource's literal ID.

**Cleaning.** The IaC generator writes some settings as read that CloudFormation does not accept, and `discover` removes them: empty objects and empty tag lists, outside JSON documents such as policies; a security group's name where its ID is set, since a rule takes one of them; the zone ID of a subnet or volume where its zone is set, and of an instance in a subnet; the throughput of an instance's block device mapping, which its volume sets; an instance's address, subnet and security groups next to network interfaces, which take them instead; an Elastic IP association's address where its allocation ID is set; a role's `MaxSigninSessionDuration` of 3600, the default not every partition accepts; the standard attributes of a Cognito user pool's schema that are not required, which Cognito creates itself, and `UnusedAccountValidityDays` where `TemporaryPasswordValidityDays` is set; the certificate settings of a CloudFront distribution on the default certificate, which takes no other; and an empty `DestinationResourceArn` or Quick Setup `Name`. SSM document content written as a JSON string becomes the object it holds, and the root resource of an API Gateway REST API, which API Gateway creates with the API, becomes the API's `RootResourceId`. A security group's inline rules that name a security group become `SecurityGroupIngress` and `SecurityGroupEgress` resources, so a group that allows itself, or two that allow each other, form no cycle. A group's egress rules that name a group stay inline where it has no other egress rule, since a group without inline egress rules gets EC2's allow-all rule; two groups that allow each other only in such rules keep one literal ID.

**Other Regions.** The scan of a Region also lists the account's S3 buckets and global resources, such as IAM roles and CloudFront distributions, wherever they are deployed. `discover` leaves out the buckets of other Regions, and the global resources that a stack in another enabled Region manages; `discovery.json` lists them under `resource_scan.other_regions`. A Region where the role is denied, such as by a service control policy, is skipped with a note; so is a Region whose stacks cannot be read, whose global resources then stay in.

**Workloads.** A resource refers to another when one of its property values is the other's identifier, or an ARN that ends with it. A resource whose identifier names another, such as a bucket policy, an API stage, a Lambda permission or a log group `/aws/lambda/<function>`, belongs to it, and resources that refer to each other, such as a role and its managed policies, stay together. A workload is a resource nothing refers to and everything it refers to. A resource that more than one workload refers to goes to the `shared` template. A single resource with no references, or with references only to shared resources, goes to `standalone-<service>`. With `--group-by`, the workloads whose first resources, those nothing refers to, have the same tag value form one workload. A workload over the quotas of a template, 500 resources less one for the CDK metadata, 200 outputs, 200 parameters less one for the CDK bootstrap version, or about 600 KB, is split into `<workload>-1`, `<workload>-2` and so on, with the resources referred to first, so each piece imports only from the pieces before it.

**References.** Within a template, a literal ID that AWS generated, such as `vpc-0a1b2c3d`, becomes a `Ref`, or for an Elastic IP its `AllocationId`, and a literal name or ARN gets a `DependsOn` where no `Ref` or `Fn::GetAtt` of the same resource orders it already, unless it would close a cycle. A generated ID that refers to a resource of the `shared` template or of an earlier piece becomes an `Fn::ImportValue` of an export that template adds, named `discovered-<logical id>`, or `discovered-<logical id>-<attribute>` for an attribute such as `RootResourceId`. The IDs of API Gateway APIs and resources, of Amazon Cognito user pools, app clients and identity pools, and of CloudFront distributions, origin access controls and origin access identities are recognized by their resource type; IDs of other shapes stay literal. A bucket's Regional domain name, `<bucket>.s3.<region>.amazonaws.com`, becomes the bucket's `RegionalDomainName`. A generated ID inside an ARN, such as a distribution's in a bucket policy's `AWS:SourceArn`, becomes a variable of an `Fn::Sub` that takes the resource's ID, its `Ref` or for an Elastic IP its `AllocationId`, or the import of it, and the canonical user of an origin access identity that a policy names as a principal takes the identity's `Ref`. A `Ref` or `Fn::GetAtt` the IaC generator wrote to a resource of another template becomes an import of its ID or attribute in the same way. Where that template does not deploy first, a `Ref` becomes the resource's literal ID and an `Arn` its ARN; any other attribute, and an ID inside an ARN, stays as it is with a note to set it once that template has deployed. So does an ID inside an ARN whose reference would close a cycle within its template. The source account's ID becomes `${AWS::AccountId}` in every template, so ARNs and policies name the account the template deploys to. An Availability Zone of the source Region, such as `eu-west-1b`, becomes the zone at the same place in the list of [`Fn::GetAZs`](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/intrinsic-function-reference-getavailabilityzones.html) in the Region the template deploys to, which holds only the zones with a default subnet where any has one and whose order is not guaranteed; a place past the end of the list fails the deployment, so set the zone where a resource needs a given one. The S3 domain name of a bucket the templates do not hold takes `${AWS::Region}` and `${AWS::URLSuffix}`. Deploy the templates imported from first; the CDK app adds the dependencies. A template over 51,200 bytes deploys from an S3 bucket, as `cdk deploy` does for the CDK app.

**CDK app.** Each stack is named after its workload, such as `SharedStack` for `shared`; a workload's name comes from the identifier, `Name` tag or name of its first resource, not from the IaC generator's logical IDs, which can change from one run to the next. A stack consists of L1 constructs, converted with [cdk-from-cfn](https://github.com/cdklabs/cdk-from-cfn). A property newer than the converter's resource specification, or one with nested settings newer than it, is set with `addPropertyOverride`, and empty objects and empty tag lists are left out, so `cdk synth` writes the same resources as the workload template. A stack prop without a default, such as a write-only value, is read from the CDK context as `<workload>.<prop>`; `discovery.json` names them under `cdk.stacks[].context`. A write-only parameter that defaults to empty stays a CloudFormation parameter of the stack, given at deployment, such as `cdk deploy --parameters <stack>:<parameter>=<value>`. The app needs `npm install` before `cdk synth`. Templates of deployed stacks are not converted; their IaC exists.

**What the templates leave out.** `discover` compares the resource scan with the default view of [AWS Resource Explorer](https://docs.aws.amazon.com/resource-explorer/latest/userguide/welcome.html) in the Region, or, where that call fails, with the Resource Groups Tagging API, which lists only resources that have or had a tag. With `--tag`, it asks the Tagging API first, which lists exactly the tagged resources, and Resource Explorer second, which can filter by tag only where its view includes tags. `discovery.json` lists what no scanned resource matches under `coverage.not_covered`, by resource type, which includes resources the role could not read, and the DNS record sets of the hosted zones selected, which the IaC generator does not model.

**Writes and permissions.** Besides List, Describe and Get calls, `discover` calls `StartResourceScan`, `CreateGeneratedTemplate` and `DeleteGeneratedTemplate`, which create and delete CloudFormation's own records of the scan and the templates and change no resource. [`iam/preflight-cli-discover.json`](../iam/preflight-cli-discover.json) lists the permissions `discover` itself needs. The IaC generator also needs read access to the services in the account, such as the AWS managed `ReadOnlyAccess` policy; resources the role cannot read are left out of the scan without an error.

**Write-only values.** Properties such as passwords and the code of a Lambda function cannot be read: they become template parameters or are left out, and `discovery.json` lists them under `write_only` with the IaC generator's warning type. Where several parameters stand for settings of which one is used, such as a Lambda function's code from S3, a container image or inline, each defaults to empty and its setting is left out unless given, so you give only the ones you use. Every other value is written as read, such as the environment variables of a Lambda function, so review the templates before you commit them. Data in databases and buckets is not part of any template; `plan` says how it moves.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Report produced |
| `1` | Invalid arguments or input; no input scanned; an input that could not be read or fixed; a missing `--accept` file; with `--fail-on`, an input that still needs producing |
| `2` | `scan`: a `--fail-on` finding exists; this wins over `1` |
| `3` | A data source failed, for example a host the network blocks |
| `4` | Live-mode or `discover` authentication failed, including a profile that does not exist |

## Reports

- **discover.** `discovery.json` follows [`schema/discovery.schema.json`](../schema/discovery.schema.json) with its own `schema_version`, 1. `notes` lists steps that fell back or were skipped, such as stacks selected by their own tag only because the Tagging API failed.
- **JSON.** `scan`, `plan` and `compare` write compact JSON that follows the schemas in [`schema/`](../schema) (`schema_version` 3). Keys whose value is null or an empty list are left out. A new `schema_version` means a field was removed or renamed or changed its meaning. For automation, read codes and counts, not prose. With `--fix`, `--diff` or `--fix-to`, each entry of `inputs` has `fixed` (the number of edits), `not_fixed` (edits not made, with `reason` and `owner_decides`) and `fixed_places` (each place the edits resolve, once: `id`, `logical_id`, `path`, `find`, and `edits` as `file` and 1-based `line`)), and, for a source fix, `also_edited` (literals the identical-copies rule edited that no place of the report accounts for: `file`, `line` and `find`).
- **Findings and required changes.** `findings` holds one verdict per resource; `required_changes` holds what to change, each with its tier and the resources it applies to, its `targets`. `inputs` lists every input with its `status`: `scanned`, `needs_input` (with the `command` that produces it) or `error`.
- **Finding ids.** Each target of a required change has an `id`, `PF-` and 8 hex digits. It stays the same while the target Region, the input's path under the most specific scanned path that contains it, the resource, the cause and the property paths stay the same. Another scanned path that does not contain the input does not change it, unless two inputs under different scanned paths have the same path under them; both paths then start with their scanned directory. A scanned path inside another one changes the ids of the inputs under it. The property paths in the hash end before their first intrinsic function key (`Ref`, `Fn::Join`, `Fn::Sub`, `Fn::Select`, `Fn::Split`, `Fn::If`, `Fn::Base64`, `Fn::GetAtt`, `Fn::GetAZs`, `Fn::FindInMap`, `Fn::ImportValue`, `Fn::Cidr`, `Fn::Length`, `Fn::ToJsonString`, `Fn::Transform`), so a fix that wraps a value in a function does not change the id of a finding it leaves open. `legacy_id` is the id of the earlier formula, which hashed the whole paths. A target has it only where it differs from `id`.
- **SARIF.** One rule per cause type and one result per target, at its file and line where the input has them. Blocking causes are `error`, other `fix` and `propose` changes `warning`, other flags `note`. The finding id is the `partialFingerprints` value, and accepted findings are suppressed. Inputs that need producing or could not be read are results of their own.
- **Saved data.** A `--data-out` file holds every public response with its URL and time. A run from it with `--data` answers the same inputs, target and options again, and stops with an error for a request it does not hold.

## Live Mode Permissions

Use a read-only role in an account in the target. It needs [`iam/preflight-cli-readonly.json`](../iam/preflight-cli-readonly.json) plus read access to the services in your input, such as the AWS managed `ReadOnlyAccess` policy. The policy allows `iam:ListAttachedRolePolicies` on every role, so the scanner can see whether its own role has `ReadOnlyAccess`. To narrow it, set its `Resource` to the Amazon Resource Name (ARN) of the scanning role; that narrows the role only if no other policy attached to it, such as `ReadOnlyAccess`, grants `iam:List*`.

Service control policies can only be read from the management account or a delegated administrator; a check the role cannot read is skipped with a warning. Where a service's host name does not resolve, live mode reports the service as not offered only in ESC, where every service has a host of the Region; elsewhere, and for the few ESC services on other hosts, the result is `unverified`.

## Network Access

Every run fetches current data over HTTPS and follows no redirects. Allow these hosts:

| Host | Data |
|---|---|
| `prod.capabilities.builder.aws.com` | Products with roadmap states, CloudFormation resource types and config values per Region (the data behind [AWS Capabilities by Region](https://builder.aws.com/build/capabilities)) |
| `knowledge-mcp.global.api.aws` | API availability, the "not expanding" roadmap state, and products the capabilities API does not list; all of these when the capabilities API fails |
| `docs.aws.eu` | ESC User Guide; ESC targets only |
| `docs.amazonaws.cn` | AWS China User Guide: differences and Region availability; AWS China targets of `scan` and `compare` only |
| `docs.aws.amazon.com/govcloud-us/` | AWS GovCloud (US) User Guide; GovCloud targets only |
| `schema.cloudformation.<region>.amazonaws.com` (`.amazonaws.com.cn` in China) | The Region's CloudFormation resource schemas: property checks in public mode, and for AWS China also the list of resource types. Not used for ESC |
| `raw.githubusercontent.com` | AWS software development kit (SDK) endpoint data for AWS China targets; Terraform provider type maps for Terraform input |
| `registry.terraform.io` | Terraform provider versions; Terraform input only |
| AWS endpoints in the target Region | Live mode only; services with one endpoint per partition, such as IAM and Route 53, at that endpoint |

Public sources are not always up to date, and they can disagree. Live mode reads the target itself, and its answers replace theirs.

## Environment

| Variable | Effect |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy for the public data |
| `NO_COLOR` | No colors in the summary |
| `COLORTERM=truecolor` | 24-bit colors in the summary |
| `AWS_PROFILE` and the other AWS SDK credential variables | Credentials for live mode, as the AWS SDK reads them |

## See Also

- [User guide](user-guide.md): how to use the commands together
- [Analyze and remediate repositories with AWS Transform](aws-transform.md): the transformation definitions
