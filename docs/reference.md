# CLI Reference

Every command, option and exit code of Preflight CLI, the report formats, and what a run reads and needs. Preflight CLI checks infrastructure as code (IaC): AWS CloudFormation and AWS Serverless Application Model (AWS SAM) templates, AWS Cloud Development Kit (AWS CDK) cloud assemblies and Terraform plans. For how to use them together, see the [user guide](user-guide.md). `preflight-cli <command> --help` prints the options with examples.

## Commands

| Command | What it does |
|---|---|
| `preflight-cli scan [PATHS]...` | Checks templates, CDK cloud assemblies and Terraform plans for the target, and fixes templates with `--fix` |
| `preflight-cli plan [PATH]` | Runs the scan on one input, then says how each resource reaches the target, in waves |
| `preflight-cli compare --from <FROM>` | Lists what one Region offers and another does not; needs no IaC |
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
| `--fix` | | Apply the `fix` changes to CloudFormation and AWS SAM template files in place, then report on the edited templates |
| `--diff` | | Print the `fix` changes as a unified diff, and write nothing; the report then goes to `--out` only |
| `--fix-to <DIR>` | | Write every CloudFormation and AWS SAM template file, edited or as it is, into a new or empty directory, by its path under the scanned path; the originals stay unchanged |

The three options exclude one another. They edit template files only: not CDK cloud assemblies, Terraform plans or stdin. The diff names relative paths with `a/` and `b/`, so `git apply` takes it from the directory the scan ran in; absolute paths stay absolute, for `patch -p0`. A later scan of a directory that contains the `--fix-to` directory also finds the copies.

**Gating**

| Option | Default | Description |
|---|---|---|
| `--fail-on <FAIL_ON>` | | Exit 2 when a finding of one of these kinds exists that is not accepted; several kinds are separated by commas, such as `blocker,hazard` |
| `--accept <FILE>` | | Accept the finding ids this file names. Accepted findings stay in the report, marked accepted, and do not count for `--fail-on` |

The kinds of `--fail-on`:

- `blocker`: a resource type, service, operation, value or property the target does not offer, a deviation its user guide documents, or a failed account check.
- `hazard`: a hardcoded value, whether it breaks in the target, such as `arn:aws:` in ESC, or only ties the code to one Region; an environment literal; a documented dependency.
- `disputed`: a disputed or cannot-assess finding, or a guide conflict.

`--accept` reads the ids, `PF-` and 8 lowercase hex digits. In a Markdown file, only ids under a heading that starts with "Accepted", in any case, count, down to the next heading of the same or a higher level. A file without Markdown headings is read whole, so one `# ` comment line turns a plain list into Markdown. Disputed findings have no id and cannot be accepted. An id the scan no longer finds gives the warning `accepted-not-found`. A missing file exits 1.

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

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Report produced |
| `1` | Invalid arguments or input; no input scanned; an input that could not be read or fixed; a missing `--accept` file; with `--fail-on`, an input that still needs producing |
| `2` | `scan`: a `--fail-on` finding exists; this wins over `1` |
| `3` | A data source failed, for example a host the network blocks |
| `4` | Live-mode authentication failed, including a profile that does not exist |

## Reports

- **JSON.** `scan`, `plan` and `compare` write compact JSON that follows the schemas in [`schema/`](../schema) (`schema_version` 3). Keys whose value is null or an empty list are left out. A new `schema_version` means a field was removed or renamed or changed its meaning. For automation, read codes and counts, not prose.
- **Findings and required changes.** `findings` holds one verdict per resource; `required_changes` holds what to change, each with its tier and the resources it applies to, its `targets`. `inputs` lists every input with its `status`: `scanned`, `needs_input` (with the `command` that produces it) or `error`.
- **Finding ids.** Each target of a required change has an `id`, `PF-` and 8 hex digits. It stays the same while the target Region, the input's path under the most specific scanned path that contains it, the resource, the cause and the property paths stay the same. Another scanned path that does not contain the input does not change it, unless two inputs under different scanned paths have the same path under them; both paths then start with their scanned directory. A scanned path inside another one changes the ids of the inputs under it.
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
