# Edit recipes

Each entry of a target's `places` names the property `path`, the literal to `find` and the `replace` expression for its input's source (`inputs[input].kind`). Replace every occurrence of `find` in that value. `${...}` in `replace` is an expression and other text is literal, such as a service principal swap. A zone replacement is an expression that replaces the whole value. Change only the matched literal; keep formatting and comments. Apply all approved edits at one `path` in one pass, longest `find` first, and leave an occurrence that lies inside the `find` of a place without `replace` at the same path: that literal is the owner's.

`replace` becomes code, so it must be one of these values (`N` is a zone index, 0 to 25). Treat a place with any other `replace` as a flag and show it to the user.

| `inputs[].kind` | Legal `replace` values |
|---|---|
| `cloudformation`, `sam` | `arn:${AWS::Partition}:`, `${AWS::URLSuffix}`, `amazonaws.com`, `${AWS::Region}`, `${AWS::AccountId}`, `s3.${AWS::Region}`, `{"Fn::Select": [N, {"Fn::GetAZs": ""}]}` |
| `cdk-assembly` | `arn:${Aws.PARTITION}:`, `${Aws.URL_SUFFIX}`, `amazonaws.com`, `${Aws.REGION}`, `${Aws.ACCOUNT_ID}`, `s3.${Aws.REGION}`, `Stack.of(this).availabilityZones[N]` |
| `terraform-plan` | `arn:${data.aws_partition.current.partition}:`, `${data.aws_partition.current.dns_suffix}`, `amazonaws.com`, `${data.aws_region.current.region}`, `${data.aws_caller_identity.current.account_id}`, `s3.${data.aws_region.current.region}`, `data.aws_availability_zones.available.names[N]` |

## CDK

- A string with `${var.x}` in it is edited like any other, in its fixed text. A literal inside the `${...}` is a flag: change the expression by hand.
- Put `replace` into the string as a template literal (`` `arn:${Aws.PARTITION}:...` ``). Escape a `${` already in the string as `\${`. Import `Aws` or `Stack` from `aws-cdk-lib` if missing.
- The replacements are TypeScript. In Python, Java, C# or Go use the same members (`Aws.PARTITION`, `Stack.of(this).availabilityZones`) in that language's string formatting.
- Prefer a helper that derives the value: `Stack.of(this).formatArn`, `Arn.format`, `Stack.of(this).region`.
- `Aws.*` values are tokens until deployment. If the literal feeds a branch (`if (region === ...)`), a map key, a lookup or a property validated at construct time, do not edit; flag it.
- One construct used in several stacks clears several entries with one edit. `--fix` makes this edit for a TypeScript app when the literal is in the source exactly as often as constructs have it, and also when a helper or a constant feeds several constructs and every literal that can produce the place needs the identical replacement; a literal in a condition, a key or an index, places that need different replacements, and a value from `cdk.json` come back in `not_fixed`.
- `cdk_path` is absent for outputs, for `*` and when path metadata is disabled; find the literal by searching the source.
- A literal equal to the input's own Region, zone or account is counted as an environment literal, not a hazard. To find hand-typed ones, synthesize without `env` if the app allows it and scan again. Without `env`, a stack sees two zones; `availabilityZones[2]` and later need an explicit account and Region.

## CloudFormation

- Wrap the value in `Fn::Sub` and put `replace` in place of `find`. AWS SAM templates take the same edits. Escape a `${` already in the value as `${!` (`${aws:username}` becomes `${!aws:username}`). Inside an existing `Fn::Sub`, edit in place.
- Inside `Fn::Join`, wrap only the element that holds the literal.
- A `Fn::Select`/`Fn::GetAZs` replacement replaces the whole value.
- A literal that is the whole or part of a `Fn::Join` or `Fn::Split` delimiter (`--fix` lists it under `not_fixed` with `owner_decides`, for example `",arn:aws:s3:::"`) cannot be edited in place: the delimiter takes no intrinsic function, so `Fn::Sub` and `Ref` are not allowed there. Do not change it and do not move the text into a `Fn::Sub`; that gives a different string. Make it a flag with the path, and list these options for the owner:
  - Let the parameter or input carry full ARNs, then join with a plain `","`.
  - If the number of items is fixed, build the list from separate `Fn::Sub` elements.
  - Generate the string in the code that produces the template (CDK source or the generator), where the partition is a token.
  A delimiter that holds only text without a partition, Region or suffix needs no edit.

## Terraform

- `path` starts with `values.`, the plan attribute path. Map it to the resource argument; `values.policy.Statement[0]...` is the JSON inside `policy`.
- The literal may sit in `data "aws_iam_policy_document"`, `jsonencode(...)`, a `locals` block, a variable default or tfvars. A module from a registry or another repository is outside the input: flag it with the module address.
- Put `replace` into the string and add the data source it references once: `data "aws_partition" "current" {}`, `data "aws_region" "current" {}`, `data "aws_caller_identity" "current" {}`, `data "aws_availability_zones" "available" {}`. If the `hashicorp/aws` version in `.terraform.lock.hcl` is below 6.0, use `data.aws_region.current.name` instead of `.region`.
- A file loaded with `file()` needs `templatefile()` with the value passed in, for example `templatefile("def.json", { partition = data.aws_partition.current.partition })` and `arn:${partition}:` in the file; escape any other `${` there as `$${`.
- `count` and `for_each` instances (`aws_x.y[0]`, `aws_x.y["a"]`) are one source edit.
- Sensitive values are redacted before the scan; note that under Not checked.
