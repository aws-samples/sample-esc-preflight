# Analyze and Remediate Repositories with AWS Transform

A move to a new Region or partition usually spans the landing zone and every workload on it, each in its own repository. Preflight CLI ships two [AWS Transform custom](https://docs.aws.amazon.com/transform/latest/userguide/custom.html) transformation definitions in [`transform/`](../transform), so [AWS Transform continuous modernization](https://docs.aws.amazon.com/transform/latest/userguide/ct-working-with.html) can analyze and remediate your repositories in waves, one group of repositories at a time. Preflight CLI decides every finding and fix; the AWS Transform agent relays the findings and applies the changes in AWS Cloud Development Kit (AWS CDK) and Terraform source.

| Definition | What it does |
|---|---|
| `esc-readiness-analysis` | Scans every input of a repository and reports each open finding with its file, line, severity and finding id. Changes no file |
| `esc-readiness-remediation` | Applies the `fix` changes (`preflight-cli scan --fix` for templates and for the TypeScript CDK and Terraform source it can edit, the agent for the rest), applies the `propose` changes that carry a replacement and need no decision, and records every decision left to the owner by its finding id in `PREFLIGHT-GAPS.md` |

## How It Works

1. **Analyze.** For each repository, the analysis works on a copy. It scans once to find the CDK apps and Terraform configurations that need producing, synthesizes and plans them for the target, and scans again with them. Findings accepted in `PREFLIGHT-GAPS.md` are left out.
2. **Remediate.** Each repository gets the fixes, the applied proposals and a `PREFLIGHT-GAPS.md` with the open decisions, as a pull request, or as a branch for a local source.
3. **Decide.** A flag, such as an unavailable service, needs a person. On the pull request, the owner changes the code, or accepts the gap by moving its entry under the `## Accepted` heading of `PREFLIGHT-GAPS.md`.
4. **Gate.** The continuous integration (CI) job of every later pull request produces the CDK and Terraform inputs where the analysis does, `cdk.out` in the app's directory and `plan.json` next to the configuration, so the paths and with them the finding ids match those of the analysis. The job's checkout is temporary, and the plan, which holds sensitive values, is never committed. The job then runs `preflight-cli scan . --to <target> --accept PREFLIGHT-GAPS.md --fail-on blocker,hazard`. It fails with exit 2 while a blocker or a hardcoded value is neither fixed nor accepted, and with exit 1 while an input is not produced. See [Gate CI and Code Scanning](user-guide.md#gate-ci-and-code-scanning).

Run the next wave once the foundations it depends on, such as the landing zone, are ready.

## Prerequisites

- The [AWS Transform CLI](https://docs.aws.amazon.com/transform/latest/userguide/ct-developer-tools.html) (`atx`), which needs Node.js 22 or later, with access to AWS Transform in a Region of the global partition, and a continuous modernization source with your repositories.
- On the machine that runs the transformations: Preflight CLI, Python 3, Git, and the tools that produce your inputs (the AWS CDK and its Node.js dependencies for CDK apps, Terraform for Terraform configurations).

`atx ct analysis run` and `atx ct remediation create --local` run on your own machine. A remote run, with `atx ct remote analysis` or on AWS Transform-managed infrastructure, needs Preflight CLI and these tools in the image that runs it; otherwise every repository reports the finding "Preflight CLI is not installed".

## Publish the Definitions

`transform/stage.sh` builds each definition with its shared script and, for remediation, the [agent skill](../skills/preflight-cli/SKILL.md) as its reference:

```bash
sh transform/stage.sh
atx custom def publish -n esc-readiness-analysis --sd transform/build/esc-readiness-analysis --category analysis \
  --description "What must change before the infrastructure code deploys in a target Region, decided by preflight-cli"
atx custom def publish -n esc-readiness-remediation --sd transform/build/esc-readiness-remediation --category remediation \
  --description "Applies preflight-cli fixes and records owner decisions in PREFLIGHT-GAPS.md"
```

## Run a Wave

Analyze the repositories of a wave, each named `<source>::<repo>`, the continuous modernization source and the repository:

```bash
atx ct analysis run --type custom --transformation-name esc-readiness-analysis \
  --repo <source>::<repo>,<source>::<repo> --wait
```

Then remediate them:

```bash
atx ct remediation create --transformation-name esc-readiness-remediation \
  --repo <source>::<repo>,<source>::<repo> --local
```

After the owners decide on the pull requests, analyze again to confirm what is left.

## Configuration

The transformations read their options from the environment of the machine that runs them, and from a JSON file that `ESC_CAMPAIGN_CONFIG` names, with one entry per repository, named by its directory. The file's entry for a repository overrides the environment.

| Key | Environment | Meaning |
|---|---|---|
| `target` | `ESC_TARGET` | The Region to move to; default `eusc-de-east-1` |
| `from` | `ESC_FROM` | The Region the workloads run in today; a Terraform plan falls back to it when the plan for the target fails |
| `profile` | `ESC_PROFILE` | A read-only profile in the target, for live mode and as `AWS_PROFILE` for the Terraform plan |
| `fromProfile` | | A profile for the Terraform plan in the `from` Region |
| `prepare` | | A shell command run in the repository copy before inputs are produced |
| `cdkContext` | | Context values for `cdk synth`; a value that starts with `./` becomes that path in the copy |
| `terraformVars` | | Variables for `terraform plan`; `region` is set to the planned Region where the root module declares it |

## Limits

- Remediation is validated with `--local` runs.
- A Terraform configuration that needs credentials or variables it does not get to plan is reported as an input that could not be produced. Remediation lists it under "Not checked" in `PREFLIGHT-GAPS.md`.
- Findings that need a person stay open until the owner changes the code or accepts the gap.
- `--fix` edits CDK source only in TypeScript, and Terraform source only for plain literals in the root module or a local module. Values from variables, locals, registry modules and CDK context stay with the agent or the owner. The edits to CDK and Terraform source are made in the repository from a diff, so the inputs the run produced are not edited.

## See Also

- [User guide](user-guide.md): finding ids, `--fix`, `--accept` and the CI gate
- [CLI reference](reference.md): every option
- [Agent skill](../skills/preflight-cli/SKILL.md): the rules the remediation follows
