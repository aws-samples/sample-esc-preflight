# Mass Migrations with AWS Transform

esc-preflight ships two [AWS Transform custom](https://docs.aws.amazon.com/transform/latest/userguide/custom.html) transformation definitions in [`transform/`](../transform), so a migration of many repositories runs through [AWS Transform continuous modernization](https://docs.aws.amazon.com/transform/latest/userguide/ct-working-with.html): esc-preflight decides every finding and fix, and the AWS Transform agent only relays findings and handles what needs judgement.

| Definition | What it does |
|---|---|
| `esc-readiness-analysis` | Scans every input of a repository and reports each required change as a finding, with its file, line, severity and finding id. Changes no file |
| `esc-readiness-remediation` | Applies the `fix` changes (`esc-preflight scan --fix` for templates, the agent for CDK and Terraform source), applies proposals that carry a replacement in CDK and Terraform source, and records every decision left to the owner by its finding id in `PREFLIGHT-GAPS.md` |

## Prerequisites

- The [AWS Transform CLI](https://docs.aws.amazon.com/transform/latest/userguide/custom-get-started.html) (`atx`) with access to AWS Transform in a Region of the global partition, and a continuous modernization source with your repositories.
- On the machine that runs the transformations: esc-preflight, Python 3, and the tools that produce your inputs (Node.js and the AWS CDK for CDK apps, Terraform for Terraform configurations). The definitions synthesize and plan in a copy of the repository, never in the repository itself.

## Publish the Definitions

`transform/stage.sh` builds each definition with the shared script and, for remediation, the [agent skill](../skills/esc-preflight/SKILL.md) as its reference:

```bash
sh transform/stage.sh
atx custom def publish -n esc-readiness-analysis --sd transform/build/esc-readiness-analysis --category analysis \
  --description "What must change before the infrastructure code deploys in a target Region, decided by esc-preflight"
atx custom def publish -n esc-readiness-remediation --sd transform/build/esc-readiness-remediation --category remediation \
  --description "Applies esc-preflight fixes and records owner decisions in PREFLIGHT-GAPS.md"
```

## Run a Campaign

1. **Analyze** a wave of repositories:

   ```bash
   atx ct analysis run --type custom --transformation-name esc-readiness-analysis --repo <source>::<repo>,<source>::<repo> --wait
   ```

   Each finding names its esc-preflight finding id, so a gap keeps the same id across runs.

2. **Decide.** Flags such as an unavailable service need a person. The owner applies the decision in the repository, or accepts the gap by moving its entry to the `## Accepted` section of `PREFLIGHT-GAPS.md`.

3. **Remediate** the wave; each repository gets a pull request for review:

   ```bash
   atx ct remediation create --transformation-name esc-readiness-remediation --repo <source>::<repo>,<source>::<repo> --local
   ```

4. **Gate** each pull request in CI with `esc-preflight scan . --to <target> --accept PREFLIGHT-GAPS.md --fail-on blocker`.

## Configuration

The script reads its options from the environment of the machine that runs it and from a JSON file that `ESC_CAMPAIGN_CONFIG` names, keyed by repository directory name; the file's entry for a repository overrides the environment:

| Key | Environment | Meaning |
|---|---|---|
| `target` | `ESC_TARGET` | The Region to move to; default `eusc-de-east-1` |
| `from` | `ESC_FROM` | The Region the workloads run in today |
| `profile` | `ESC_PROFILE` | A read-only profile in the target, for live mode |
| `fromProfile` | | A profile for a Terraform plan in the source Region when a plan for the target fails |
| `prepare` | | A shell command run in the repository copy before inputs are produced |
| `cdkContext`, `terraformVars` | | Context values for `cdk synth` and variables for `terraform plan` |

## Limits

- Remediation was validated with `--local` runs. Runs on AWS-managed compute need esc-preflight installed there.
- `--fix` edits CloudFormation and AWS SAM templates; the agent edits CDK and Terraform source by the agent skill's rules.
- A Terraform configuration that needs credentials or variables to plan is reported as an input that could not be produced.

## See Also

- [User guide](user-guide.md): many inputs, finding ids, `--fix`, `--accept`, saved data and SARIF
- [Agent skill](../skills/esc-preflight/SKILL.md): the rules the remediation follows
