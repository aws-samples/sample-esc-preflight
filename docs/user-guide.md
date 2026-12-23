# Preflight CLI User Guide

Preflight CLI reads your infrastructure as code (IaC), checks it against what the target Region offers, by default the AWS European Sovereign Cloud (ESC), and tells you what breaks there, why, and what to change. This guide walks through the tasks: scan a repository, discover an account without IaC, read the report, fix templates, accept the gaps you decided on, gate continuous integration (CI), check your target account, plan a move, compare Regions and troubleshoot. The [CLI reference](reference.md) lists every option.

![How Preflight CLI works](how-it-works.png)

## Scan a Repository

Run `scan` in your project, or name the files and directories to check:

```bash
preflight-cli scan
preflight-cli scan infra/ services/ --out report.json
```

`scan` finds AWS CloudFormation and AWS Serverless Application Model (AWS SAM) templates, AWS Cloud Development Kit (AWS CDK) `cdk.out` directories and `terraform show -json` output. A stack of a `cdk.out` whose template has no `Resources` is skipped and the other stacks are scanned. It downloads the public availability data once, then checks each input separately. The [CLI reference](reference.md#scan) lists the directories it skips and the limits of the search.

Preflight CLI does not read CDK or Terraform source. It reads the CloudFormation templates that `cdk synth` writes and the JSON of a Terraform plan. Produce them for the target Region first:

| Source | Produce the input |
|---|---|
| CDK app | `AWS_REGION=eusc-de-east-1 npx cdk synth`, then scan `cdk.out` |
| Terraform | In the configuration's directory: `d=$(mktemp -d) && terraform init && terraform plan -out "$d/tfplan" && terraform show -json "$d/tfplan" > "$d/<name>.json" && echo "$d/<name>.json"`, with the provider set to the target Region, then scan the printed file. `terraform show -json "$d/tfplan" \| preflight-cli scan -` works too |

A plan made against existing state, such as in CI after the first apply, also holds every value the provider computed for the resources it keeps. The scan reads those values as the plan's environment, not as typed. Each resource the plan keeps counts in the account its identity or its own ARN names, any other resource in the account most of the kept resources of its provider name, and otherwise in the account of the plan's `aws_caller_identity` data source, or without one the account most of the state's resources name; an `arn` the configuration sets names another resource, not this one's account. Where a rule tests whether an attribute is set, one the configuration does not set counts as unset, as in a first apply; a rule that compares a value still reads the provider's default. Single-valued zones, instance types and engine versions of the resources the plan keeps are checked where the configuration sets them. In live mode, the resources the plan keeps in the scanned account and Region count as used for the quotas, not as needed, and an update needs only what it adds, such as more reserved concurrency. Literals typed in the configuration, and accounts typed into root variables, are reported as for a first apply. An account that reaches a resource only through a `locals` value counts as the planning account when the state's resources name it too.

A plan made in another partition resolves `data.aws_partition` to that partition, so after a Terraform fix the plan, scanned again, holds `arn:aws:` where the source now says `arn:${data.aws_partition.current.partition}:`. The scan does not count such a value as typed by hand when it knows the plan's partition: from the Region of the aws provider (a constant or `var.*` in the plan, or the Region each resource carries, which `hashicorp/aws` 6.0 and later write), or from an `aws_partition` data source the plan read. A provider Region set from `local.*` with `hashicorp/aws` below 6.0 gives neither until the fix adds the data source, which the plan made after the fix reads. A value that the configuration types as a constant stays a finding in every plan. This reading also applies to a plain `scan` without `--fix`. In the same way a stack of a cloud assembly whose template has no `Resources` (every construct is behind a flag that is off) is skipped and does not stop the scan of the other stacks.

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

## Fix Code

`--fix` applies the `fix` changes in place and reports on the edited files. `--diff` shows the same edits as one diff for all inputs and writes nothing; apply it with `git apply` from the directory the run prints on stderr (unless `--quiet` is given) and writes as `apply_from` in the entry of each input of the JSON report, which is the directory you ran the scan in unless an edited file lies outside it. With `--quiet`, take the directory from `apply_from`. Commit first, so you can undo the edits with git and review them as a diff. It edits CloudFormation and AWS SAM templates, the TypeScript source of a CDK app whose `cdk.out` you scan, and the `.tf` files of a Terraform configuration whose plan you scan.

```bash
preflight-cli scan --from eu-central-1 --diff
preflight-cli scan --from eu-central-1 --fix
```

A hardcoded value in a template becomes an `Fn::Sub` with `${AWS::Partition}`, `${AWS::Region}`, `${AWS::URLSuffix}` or `${AWS::AccountId}`. A value that is only the Region becomes `Ref: AWS::Region`, and the Region in `Fn::GetAZs` becomes an empty string, which means the Region of the stack. Comments, key order and layout stay as they are. Without version control, `--fix-to <dir>` writes the templates with the edits into a new or empty directory and leaves the originals unchanged.

A cloud assembly and a plan are generated, so their edits go to the source they came from. The CLI never runs `cdk synth`, `terraform plan` or `npm`, and never edits `cdk.out` or a plan. After a source fix the summary and the report are still of the input as scanned: make the input again with the command the summary prints (the input's `regenerate` field in the JSON), and scan it again. Every `fix` change that was not made is still in the new report, with its finding id.

- **CDK:** the app is the directory with `cdk.json`, next to `cdk.out`; `--source <dir>` names it when it is elsewhere. Only TypeScript apps are edited. An app is TypeScript when the command in `cdk.json` runs a `.ts` file (`ts-node`, `tsx`), or when it runs compiled output (`node dist/bin/app.js`) and `tsconfig.json` is next to `cdk.json`: the entry is mapped back through `outDir`, `rootDir`, `include`, a relative `extends` and `main` of `package.json` to a `.ts` file that exists. Nothing is run. A JavaScript app or any other language is refused. The literal the report names is searched in the app's `.ts` files, without `node_modules`, `cdk.out`, `build`, `dist`, hidden directories, `test*` directories, `*.test.ts`, `*.spec.ts` and `*.d.ts`. It is edited when the string it sits in (of a resource property, or of an output's `Value`) is in the source as often as the report names constructs that have it, so a service principal such as `'lambda.amazonaws.com'` does not count for a place in another string. When the counts differ, which happens when a helper function or a constant feeds several constructs, every literal that can produce the string is edited, if each place that maps to them needs the identical replacement, each literal can be edited, and no place needs another replacement at the same spot. Literals in an obvious non-resource context are left out of this rule: an argument of `console.*`, a logger, `assert*`, `expect` or `new ...Error`, the value of a property named `description`, `comment`, `message` or `title`, and a file or directory whose name has `test`, `spec`, `mock`, `fixture`, `stub` or `e2e` in it. When the source then has more such literals than the report has places, a template literal that the string fits counts as a place, and of the plain literals that are the string itself the first as many as places are left, by file and position, are the places; each further plain literal is edited too but is listed in `also_edited` (file, line and text) and in the summary line, not in `fixed_places`. Which of several identical literals is the place is not known, so the order decides. A string that a token splits (`Fn::Join`) is matched by its first piece against the start of a template literal, and the rest of the literal's fixed text must follow in the `Fn::Join` in order. A piece that no literal can make in this way, such as a security group ARN the library builds next to a network interface ARN of your code, is `not found in source`, and a literal that makes none of the reported strings is not edited. A place counts as fixed only when all literals that can produce it are edited. A template literal with `${...}` in the source holds a different string than the one the template shows, so it is matched by its fixed text: the string must start with the first fixed part, end with the last and have the others between, in order, with anything where a `${...}` is. The text to replace must be in the fixed text as often as in the string, and an escape in the fixed text means no match. The string becomes a template literal with `Aws.PARTITION`, `Aws.REGION` and the like, an existing `${` is escaped as `\${`, and `Aws` or `Stack` is added to the `aws-cdk-lib` import when it is missing.
- **Terraform:** the configuration is the directory a plan is named after. The plan is named after the directory's path under the scanned directory (`root.json` for the directory itself, `envs-prod.json` for `envs/prod`, as the command printed for a configuration without a plan says), and a plan written into its configuration directory is paired with it too. `--source <dir>` names the root module when the scan cannot pair them. An attribute is edited when the plan's configuration says it is a plain literal and the literal is in that attribute of the resource exactly once, in the root module or a local module; the attribute is the one the plan's path names, with the nested blocks in it by name and by their place among the blocks of that name (`rule[1].name` is the `name` of the second `rule` block, not of the first, and not `tags.name`). A local module outside the configuration directory, such as `../shared/net`, is edited when it lies under one of the scanned paths or under `--source`: in place by `--fix`, as part of the diff by `--diff`, and in the copy by `--fix-to`, which holds it (see below). Scan its directory too, or the scan path must hold it. A module that lies under no scanned path is not edited by any of the three, with the reason `module is outside the configuration directory`; the paths are compared as canonical paths, so it holds for a scan of `.` or without a path too, and for a module directory that is a link to a directory outside the scanned paths; a module from a registry or a Git repository, also one that a local module calls, is `module source is not local`. The three modes make the same edits and give the same reasons. A `.tf` file that is a link is read, and edited, at the file the link names, provided that file lies under a scanned path or `--source`; the edit never goes through the link or to a file outside them. A link to any other file stops the module with `a .tf file is a link to a file outside the scanned paths`, and a link to nothing is ignored, as Terraform ignores it. A string template such as `"arn:aws:s3:::${var.bucket}/*"` is edited too when the literal is in its fixed text, outside every `${...}`, exactly once; the replacement is spliced into that text, and a `$${` escape stays as it is. The data sources the replacement reads (`aws_partition`, `aws_region`, `aws_caller_identity`) go once per module into `esc_data.tf`, unless the module has them. The first line of the file the CLI writes is a comment that marks it; a later run appends only the data sources that are missing, so a second run changes nothing. An `esc_data.tf` without that first line is yours and is never edited: the edits that need a data source it lacks are not made. With `hashicorp/aws` below 6.0 in `.terraform.lock.hcl`, the Region is `data.aws_region.current.name`.
- `--fix-to <dir>` copies the app or configuration directory, and for Terraform what it needs to build and lies under a scanned path or `--source`, and edits the copy. That is every local module (`source = "../../modules/x"`, also those a module calls), every path a `.tf` string names that exists (`archive_file` `source_dir`, `file()`, `templatefile()` and the like, with `${path.module}`, `${path.root}` or a relative path; with `${...}` in it, the directory before it), and the target of every link. Each keeps its place relative to the others, so `terraform init`, `validate` and `plan` run in the copy. The copy is laid out under `<dir>/<name>` from the deepest directory that holds all of them, and `written` is the configuration directory in it (`<dir>/<name>` itself when it needs nothing else). Nothing else of the repository is copied. A path that lies under no scanned path is not copied; a module there is `module is outside the configuration directory`. The copy has no `node_modules`, `.terraform`, `.git`, `build`, `dist`, `cdk.out` and `target` directories, and no file that holds state or secrets: `*.tfstate`, `*.tfstate.backup`, `tfplan` and `*.tfplan`, `*.auto.tfvars` and `*.auto.tfvars.json` (a `terraform.tfvars` or another `*.tfvars` file is copied, so check it for secrets before you share the copy), `.env` and `.env.*` (but not `.env.example`, `.env.sample` and `.env.template`), `*.pem`, the plan file the scan reads, and any other `.json` file that is a Terraform plan (it names `terraform_version` and `planned_values`, `resource_changes` or `configuration` at its start). Only whole names or name endings count, so `my-tfplan` and a directory called `x.tfstate` are copied. Only regular files are copied: a FIFO, a socket or a device, and a link that names one, is left out and named in `not_fixed` with `not a regular file`. The files of a copy hold at most 512 MiB together; past that the run stops with an error that says `the copy would hold more than 512 MiB` and removes what it had copied. Other hidden directories, such as `.github` or `.config`, are copied, because the project may need them to build; they are skipped only when the CLI looks for source to edit. A link whose target is in the copy stays a relative link. A link whose target is not in the copy, or is in a directory the copy skips, is left out, and a link to nothing too; each is named in `not_fixed` with its path from the configuration directory and the reason `link points outside the copy` or `link points to nothing`.

Each input also lists in `fixed_places` every place the CLI believes its edits resolve, once each: the finding `id` from the report before the fix, `logical_id`, `path`, `find`, and `edits`, the file and line of each edit that covers it (the template, or the `.ts` or `.tf` file as the scan names it). `fixed` counts edits, and one edit can resolve several places, so `fixed_places` can be longer. To check a source fix, make the input again, scan it, and look up each `fixed_places` entry by `logical_id`, `path` and `find` among the places of the new report: a place that is still there was not resolved.

`--fix` does not apply `propose` and `flag` changes. You apply those, or the [agent skill](#use-the-agent-skill) does. Edits the CLI cannot make are listed in the input's `not_fixed`, with the reason:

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

In CDK and Terraform source, the reasons are short and stay the same:

| Reason | Meaning |
|---|---|
| `value comes from a variable or local` (`owner_decides`) | Terraform: the attribute is read from a variable or a local, which the CLI does not edit |
| `module source is not local` (`owner_decides`) | Terraform: a registry or Git module is not edited |
| `not found in source` (`owner_decides`) | CDK: the string is not in the app's TypeScript, for example it comes from `cdk.json`, the library or a value in a template literal (`${config.region}`) |
| `string written by the CDK library, see enablePartitionLiterals` (`owner_decides`) | CDK: like `not found in source` for an `arn:` string, when `cdk.json` sets `@aws-cdk/core:enablePartitionLiterals` to true, so the library writes `arn:aws:` itself. Set the flag to `false`, synthesize again and check `cdk diff` |
| `a cdk-nag suppression holds the old text` (`owner_decides`) | CDK: a hint, not an edit. A string with `Resource::` in it (a cdk-nag `appliesTo` entry or `regex`) holds the text an edit replaced with the service after it (`arn:aws:s3:`), so it no longer matches after the edit and the next `cdk synth` with cdk-nag may fail. The entry has `logical_id` `*`, `path` names the file and line, and `find` the text. Update the suppression by hand; the CLI does not edit it |
| `value is not a plain literal` | Terraform: the attribute is a function call, template or reference, and the literal is not in the fixed text of a string in the resource |
| `literal is inside an interpolation` | Terraform: the literal is in a `${...}` of a template, where text cannot stand in its place |
| `esc_data.tf exists without the data source` | Terraform: the module has an `esc_data.tf` the CLI did not write (also a link to nothing, or a directory, with that name), and the edit needs a data source that no file of the module has |
| `literal overlaps an escape`, `replacement joins an escape` | Terraform: the edit would touch or form a `$${` or `%%{` escape |
| `source location not unique` | CDK: the string is in the source more or less often than constructs have it, and the literals could not be told from other text well enough to edit all copies |
| `places of one literal need different replacements` | CDK: two places that map to the same literal need different replacements, so no edit is made |
| `literal is in several files and not all can be edited` | CDK: the literals that can produce the place are in several files, and one of them cannot be edited, so none is |
| `value used in a condition or key` | CDK: the string is after `===`, `!==`, `==`, `!=` or `case`, an object key, inside an index, in a type (after `:` of a type annotation, in `type X =`, after `as` or `satisfies`, in type arguments `<...>`), the initializer of an `enum` member, or before `as const` (also in an array or object literal that `as const` follows), where a token cannot stand or the type would change |
| `literal not found in the resource block`, `literal found more than once in the resource block` | Terraform: the literal is not in that attribute of the resource exactly once |
| `link points outside the copy`, `link points to nothing`, `not a regular file` | `--fix-to`: a link of the copied directory that the copy cannot keep, so it is not in the copy; the entry names the link by its path from the copied directory and has no resource |
| `a data source the replacement reads uses a provider alias` | Terraform: the module has the data source the replacement reads (`aws_partition`, `aws_region`, `aws_caller_identity`) with a `provider =` argument, so it reads another provider's partition or Region; the CLI does not reuse it and does not add a second one with the same name |
| `heredoc`, `dynamic block`, `provider alias`, `value read from a file`, `literal is a block label` | Terraform: a construct the CLI does not edit |
| `the module has an override or .tf.json file`, `a .tf file of the module cannot be read`, `module is outside the configuration directory`, `a .tf file is a link to a file outside the scanned paths` | Terraform: the module cannot be edited safely. An override or `.tf.json` file, or a file that cannot be read, stops the module. A module outside the configuration directory is edited only under a scanned path or `--source`, by all three modes alike; a module elsewhere gives this one reason. A `.tf` file that links to a file outside every scanned path and `--source` stops the module |
| `only TypeScript apps are edited` (the app is not TypeScript, or its compiled entry maps to no `.ts` file), `literal is in a file without CDK code`, `a source file cannot be read`, `a source file is not UTF-8`, `a name the replacement needs is already used`, `aws-cdk-lib is not a dependency`, `literal has an escape a template cannot take` | CDK: the file or the app is not one the CLI edits. Only the imports at the top level of a file count as imports of the library, not `import type { Aws }`, `{ type Aws }` or a `require` inside a function; a name that is only imported as a type is a name already used |
| `a .tf file nests too deeply`, `a .tf file is too large` | Terraform: a `.tf` file of the module has strings in interpolations or blocks in blocks more than 64 levels deep, or is larger than 8 MiB, so the module is not read and none of its files is edited |
| `too many source files`, `a source file is too large` | CDK: the app has more than 20,000 `.ts` files, or a `.ts` file that holds the text to edit is larger than 8 MiB (or those files together hold more than 256 MiB), so a count of its literals could not be trusted and nothing is edited. A `.ts` file nested more than 64 template levels deep that holds the text gets `a source file cannot be read` |
| `a source file is not UTF-8` | CDK: a `.ts` file that holds the text is not valid UTF-8 (for example Latin-1). It is never rewritten, because an edit would replace the bytes it cannot read. A `.tf` file that is not UTF-8 gives `a .tf file of the module cannot be read` |
| `a source file that may hold it is not read` | CDK: the literal is in the source fewer times than the report has places (one constant for several constructs), and a file the search does not read holds the same text: a link, test code (`test*` and `__tests__` directories, `*.test.ts`, `*.spec.ts`) or a `.mts`, `.cts` or `.tsx` file. It is not known which places the edit would fix, so nothing is edited |
| `cannot write <path>: <error>; nothing was changed`, `cannot write <path>: <error>; these files could not be put back and hold the new text: <paths>` | Either: a file could not be written, so the files written before it were put back, and the second form names those that could not be. The reason has no other text before it |
| `cannot write <path>: the file changed since it was read; nothing was changed` | Either: the file was saved by another program after the scan read it, or a file to be created exists now. Nothing is written; scan again |
| `the file is edited differently for another input` | `--diff`: two inputs would edit the same file in different ways (a module that is also a configuration of its own, planned with other values), so the diff holds the first input's edits and this input's edits in that file are not made |
| `edits overlap`, `the edited file does not parse` | Either: two edits with different replacements touch the same text, or the result would not read as source; the file is left as it was. Places that need the same edit of one literal are one edit: `fixed` counts the edit once and no entry is made for the other places |
| `the owner decides the replacement` | Either: the change has no replacement in the language of the input, so a person writes it |
| `resource not found in the source` | Terraform: the plan's resource is not exactly one `resource` or `data` block of the module's `.tf` files: it is not there, it is there more than once, or its address is not of the form `type.name` |
| `the value is an output, not a resource` | Terraform: the place is the value of an `output` (`Outputs/<name>`), which is an expression and not an attribute of a resource, so no resource block holds it |
| `no data source is known for the replacement` | Terraform: the replacement reads a data source of a type other than `aws_partition`, `aws_region`, `aws_caller_identity` and `aws_availability_zones`, which the CLI does not know how to add |
| `cdk.json has no app command` | CDK: `cdk.json` has no `app`, so the CLI cannot tell whether the app is TypeScript |
| `the replacement is not a template expression` | CDK: the edit has no text to find, or its replacement has no `${...}`, so it cannot be spliced into a template literal |
| `more than one configuration directory matches the plan; name it with --source` | Terraform: two directories that need a plan have the plan's name |
| `<dir> has no .tf file; name the root module's directory with --source`, `<dir> has no cdk.json; name the app's directory with --source` | The directory given with `--source`, or the one next to the input, is not a Terraform configuration or a CDK app |
| `no Terraform configuration found for the plan; name its directory with --source`, `no CDK app found next to the cloud assembly; name its directory with --source` | The scan could not find the source of the input |

When two edits would change the same text, one is made and the other is `edits overlap` (or `places of one literal need different replacements` when they replace the same text differently). The choice does not depend on the order of the report. In Terraform the edit that starts first in the file wins; at the same start the shorter one, and then the one whose replacement text sorts first. In CDK source the edits of one string go together, and the string whose text, then the text to replace, then the replacement sorts first wins.

## Accept Gaps

Some gaps stay on purpose, such as a service you replace later. Record them in `PREFLIGHT-GAPS.md`, the gap register the agent skill writes, and move the entries you accept under a heading that starts with "Accepted". `--accept` reads the finding ids from there:

```bash
preflight-cli scan . --accept PREFLIGHT-GAPS.md --fail-on blocker
```

Accepted findings stay in the report, marked `accepted`, and no longer count for the verdict or `--fail-on`. Ids under other headings, such as open decisions, are not accepted. A plain text file with one id per line works too, as long as no line starts with `# `. Disputed findings have no id, so they cannot be accepted. Ids the scan no longer finds, such as fixed gaps, are listed in a warning so you can remove them. A finding keeps its id when a fix changes a value next to it, such as turning the string that holds an account ID into an `Fn::Join` or `Fn::Sub` while it still holds the account ID. A register written with an earlier id of a finding keeps working: the report names that id as `legacy_id`, and `--accept` matches either.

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

## Known Issues

Limits of `--fix`, `--diff` and `--fix-to`. Each entry gives the symptom, what it means for the result and what to do.

- **A Terraform value from a variable or a local is not edited.** Symptom: `not_fixed` with `value comes from a variable or local` and `owner_decides`. Effect: a variable default or a local that holds `arn:aws:` stays, and the finding stays open. Workaround: change the default or the local in your code, or write the value in the resource.
- **A registry or Git Terraform module is not edited.** Symptom: `module source is not local`, also for a registry module that a local module calls. Effect: the literals inside stay open. Workaround: pass the partition from the calling module as an input, or fork the module.
- **A string from the CDK library is not in your source.** Symptom: `not found in source`, or `string written by the CDK library, see enablePartitionLiterals` when `cdk.json` sets the flag to true, often for the policies and default roles that `aws-cdk-lib` writes. Effect: the finding stays open although no line of your app holds the text. Workaround: when the library wrote `arn:aws:` text, set the feature flag `@aws-cdk/core:enablePartitionLiterals` to `false` in the `context` of `cdk.json` (or synthesize the stack without a concrete `env` region), then run `cdk synth` again. With the flag `true` the library writes partition literals such as `arn:aws:` for a stack with a concrete region, and `cdk init` projects set it to `true`; with it `false` or unset the library writes `Ref: AWS::Partition`. The flag changes the synthesized template, so check `cdk diff` before you deploy a stack that is already deployed.
- **A cdk-nag suppression keeps the old text.** Symptom: `a cdk-nag suppression holds the old text` with the file and line. Effect: after the edit, an `appliesTo` string or `regex` such as `Resource::arn:aws:...` no longer matches the synthesized `Resource::arn:<AWS::Partition>:...`, and cdk-nag fails `cdk synth` with `AwsSolutions-IAM5` or a similar rule. Workaround: write the suppression for the new text, for example `Resource::arn:<AWS::Partition>:s3:::bucket/*`, or a `regex` that takes both.
- **Only TypeScript CDK apps are edited.** Symptom: `only TypeScript apps are edited` for Python, Java, .NET and Go apps. Effect: no source edit. Workaround: make the change by hand from the report, or scan the synthesized templates with `--fix`.
- **An identical literal that is not the resource is edited.** Symptom: `also_edited` lists a literal, or `fixed_places` names a literal that is not the resource, such as the same ARN in a `Description` built in a variable, a value stored in SSM or a trust ARN that is deliberately written twice. Effect: the rule for identical copies cannot know what a literal is for, so with more literals of one string than places it edits them all, except those in the contexts above, and a literal it takes for a place can be one of the extra ones. Workaround: review each `also_edited` entry and every file and line of `fixed_places` in the diff, and revert the ones that are not the resource.
- **A Terraform string template can be edited where the plan's value comes from elsewhere.** Symptom: the plan has `references` for an attribute (a template, a function call, a variable) and the fixed text of one string of the resource block holds the literal, so it is edited and its place is in `fixed_places`, while a variable default or another part of the value holds the same text and the rescan still has the place. Effect: the place is counted as resolved by the edit that was made, which only the rescan can confirm. Workaround: scan again after `terraform plan` and compare with `fixed_places`.
- **`--fix` replaces a file, so another name of it keeps the old text.** Symptom: after `--fix`, a file that has a hard link elsewhere holds the new text only under the name you scanned. Effect: the CLI writes each file through a new file in its directory, renamed over it, so a failed or interrupted run never leaves half a file; the new file keeps the mode, and the owner and group where the user may give them, but it is a new file, so a hard link to the old one stays the old text. A directory that takes no new file makes a source fix fail with nothing changed, and a template or report is then written in place with a warning, which is not atomic.
- **A finding that is only partly fixed gets a new id.** Symptom: a finding has several places (for example two `arn:aws:` strings in one IAM policy), the fix resolves some of them, and the rescan shows the same resource with the same cause under another id. Effect: the id is computed from the places that are still open, so it changes when that set shrinks. An `--accept` file or a ticket that names the old id no longer matches the smaller finding, and the finding counts as new. A finding that is fixed in full simply goes away, and the ids of other findings do not change. Workaround: after a fix, take the new id from the report of the rescan and accept the finding again under that id.
- **A string the CDK library wrote can be counted as fixed.** Symptom: after a CDK fix and a new `cdk synth`, the rescan still has a place that is in no `not_fixed` entry. Effect: the library wrote a string that starts like one of your literals, for example `arn:aws:s3:::` before a bucket name, often when `@aws-cdk/core:enablePartitionLiterals` is true. Without running the app the CLI cannot tell it from your literal, so the place is counted with the edit of that literal. Workaround: compare `fixed_places` with the places of the rescan; a place in both comes from the library. Treat it like `string written by the CDK library, see enablePartitionLiterals`.
- **A key named like an intrinsic function shares the id of its parent.** Symptom: in a path of a finding, a key named exactly `Ref` or `Fn::...` (for example a tag with the key `Ref`) is read as an intrinsic function, so the id is computed from the path before it. Effect: two findings of one resource that differ only in such a key have one id. Workaround: none needed for the fix; accept the finding once for both.
- **The plan file name is part of the finding id.** Symptom: the same finding has another id after the plan is saved under another name, for example `plan.json` and `plan.fixto.json`. Effect: an accepted id no longer matches. Workaround: keep the plan file name when you regenerate it.
- **`--fix-to` can copy more than it needs.** Symptom: a path with `${...}` in a `.tf` string copies the whole directory before it, and `source = "../.."` copies the repository root without the skipped names. Effect: a large copy, and an error when it passes 100000 entries. Workaround: name a smaller scan path or use `--diff`.

## See Also

- [How fixing works](fix-flow.md): the flow from input to a new scan, with its components
- [CLI reference](reference.md): every command, option and exit code
- [Analyze and remediate repositories with AWS Transform](aws-transform.md): the transformation definitions
- [Developer guide](developer-guide.md): build, test and add rules
- AWS resources that cover what Preflight CLI does not:
  - [Capability Insights for AWS](https://docs.aws.amazon.com/solutions/capability-insights-for-aws/): a Regional availability dashboard you deploy in your own account
  - [Service Quotas Replicator for AWS](https://github.com/aws-samples/sample-service-quotas-replicator-for-aws): compares service quotas between accounts and Regions
  - [CloudFormation IaC generator](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html): generates templates for resources not in IaC yet, which Preflight CLI can then scan
  - [Considerations for migrating workloads between AWS Regions](https://aws.amazon.com/blogs/mt/considerations-for-migrating-workloads-between-aws-regions/): what to plan beyond the IaC
- The documented service differences: the [ESC](https://docs.aws.eu/esc/latest/userguide/services.html), [AWS China](https://docs.amazonaws.cn/en_us/aws/latest/userguide/services.html) and [AWS GovCloud (US)](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/using-services.html) user guides
