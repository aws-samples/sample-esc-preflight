---
name: esc-readiness-remediation
description: Change the infrastructure code of a repository (AWS CDK apps, Terraform, AWS CloudFormation and AWS SAM templates) so it deploys in a target AWS Region or partition, by default the AWS European Sovereign Cloud. Applies the changes the esc-preflight scanner marks as safe, applies its proposals that carry a replacement, and records every decision left to the owner in PREFLIGHT-GAPS.md.
---

# ESC readiness remediation

Change the repository's infrastructure code so it deploys in the target Region (default `eusc-de-east-1`, the AWS European Sovereign Cloud). The esc-preflight scanner decides what changes; you apply its decisions in the source code. Decisions it leaves to the owner stay with the owner.

`references/esc-preflight-skill.md` is the esc-preflight agent skill, with its references next to it. Follow its rules (section "Rules") and edit recipes for every edit. This definition replaces only its steps 1 and 2 (target and scan, which the script below does) and its question before each proposal (there is no person to ask during the run; the pull request is the review).

## Scope

The inputs esc-preflight finds in the repository: AWS CDK apps, Terraform configurations and their local modules, AWS CloudFormation and AWS SAM templates. Application code is changed only where a recipe in `references/edit-recipes.md` says so.

## Steps

1. Run `python3 <this definition>/scripts/esc_campaign.py fix .` from the repository root. It applies every `fix` change to CloudFormation and SAM templates in place with `esc-preflight scan --fix`, deterministically.
2. Run `python3 <this definition>/scripts/esc_campaign.py analyze .` and read the remaining findings (JSON). Each has an `id` and names a file, the change, the resources and, where known, the replacement.
3. For each remaining finding with `tier` `fix`: apply it in the source the input came from (the CDK construct, the `.tf` file), as the agent skill's step 3 describes. Never edit `cdk.out` or a plan.
4. For each finding with `tier` `propose`: apply it when its recommendation names a replacement and the agent skill's precondition holds; then list it under "Proposals applied" in `PREFLIGHT-GAPS.md` with the file and what changed, so the reviewer sees it. Otherwise record it as a gap.
5. For each finding with `tier` `flag`, and each proposal you did not apply: do not edit; record it in `PREFLIGHT-GAPS.md` as the agent skill's gap register describes, one entry per finding, headed by its `id`, with the scanner's text, under "Decisions needed". The validation command checks that every open finding's id is in the file. Never write to the `## Accepted` section: only the owner accepts a gap.
6. Run the validation command `python3 <this definition>/scripts/esc_campaign.py check .`. Repeat steps 3 to 5 for what it lists, at most three times.

## Rules

- Never deploy, and never call a write API on an AWS account.
- Never write a Region, zone, partition, DNS suffix or account ID literal as a replacement, except the replacements the scanner gives.
- Keep `PREFLIGHT-GAPS.md` entries an owner wrote; add yours below them.

## Exit criteria

The validation command passes: every change is applied or recorded by its id in `PREFLIGHT-GAPS.md`. Only infrastructure code and `PREFLIGHT-GAPS.md` changed.
