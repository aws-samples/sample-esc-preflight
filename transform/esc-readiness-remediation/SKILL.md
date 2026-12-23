---
name: esc-readiness-remediation
description: Change the infrastructure code of a repository (AWS CDK apps, Terraform, AWS CloudFormation and AWS SAM templates) so it deploys in a target AWS Region or partition, by default the AWS European Sovereign Cloud. Applies the changes the Preflight CLI scanner marks as safe, applies its proposals that carry a replacement, and records every decision left to the owner in PREFLIGHT-GAPS.md.
---

# ESC readiness remediation

Change the repository's infrastructure code so it deploys in the target Region (default `eusc-de-east-1`, the AWS European Sovereign Cloud). The Preflight CLI scanner decides what changes; you apply its decisions in the source code. Decisions it leaves to the owner stay with the owner.

`references/preflight-cli-skill.md` is the Preflight CLI agent skill, with its references next to it. Follow its rules (section "Rules") and edit recipes for every edit. This definition replaces its step 1 (target and scan, which the script below does), its warning table in step 2 (the script reports no warnings), and its question before each proposal (there is no person to ask during the run; the pull request is the review). Its step 2 rules for each `cause.type`, which is a finding's `category` here, still apply.

## Scope

The inputs Preflight CLI finds in the repository: AWS CDK apps, Terraform configurations and their local modules, AWS CloudFormation and AWS SAM templates. Application code is changed only where a recipe in `references/edit-recipes.md` says so.

## Steps

1. Run `python3 <this definition>/scripts/esc_campaign.py fix .` from the repository root. It applies every `fix` change in place, deterministically: in CloudFormation and SAM templates, and in the TypeScript source of CDK apps and the `.tf` files of Terraform configurations, whose inputs it produces in a copy and whose edits come back as a diff. It prints the Preflight CLI version, the run's mode and the target. Write these values into the header of `PREFLIGHT-GAPS.md` as they are printed; never infer the mode.
2. Run `python3 <this definition>/scripts/esc_campaign.py analyze .` and read the remaining findings (JSON). Each has an `id`, names a file and the resources, and carries the scanner's `change`, `replacements` (each place's `path`, `find` and `replace`), `owner_decides`, and where present `precondition`, `consequence`, `doc`, `candidates` and `mitigations`.
3. For each remaining finding with `tier` `fix`: if `owner_decides` is true, do not edit it and record it as in step 5 with the options of `references/edit-recipes.md`. Otherwise apply it in the source the input came from (the template, the CDK construct, the `.tf` file), as the agent skill's step 3 describes; the script has already applied those it can edit, so what remains is what it lists as not made. Never edit `cdk.out` or a plan.
4. For each finding with `tier` `propose`: apply it when it has places and every place in its `description` has an entry in `replacements`, it has no `candidates`, and its `precondition`, if any, names no decision only the owner can make; then list it under "Proposals applied" in `PREFLIGHT-GAPS.md` with the file and what changed, so the reviewer sees it. Otherwise record it as a gap.
5. For each finding with `tier` `flag`, and each proposal you did not apply: do not edit; record it in `PREFLIGHT-GAPS.md` as the agent skill's gap register describes, one entry per finding, headed by its `id`, with the scanner's text, under "Decisions needed". The validation command checks that every open finding's id is in the file. Never write to the `## Accepted` section: only the owner accepts a gap.
6. Write `PREFLIGHT-GAPS.md` even when it has no entries, so a pull request gate that reads it with `--accept` finds it. List each input that could not be produced under "Not checked" as a list item `` - `<path>`: <reason> ``, with the `file` of its finding as the path.
7. Run the validation command `python3 <this definition>/scripts/esc_campaign.py check .`. Repeat steps 3 to 6 for what it lists, at most three times.

## Rules

- Never deploy, and never call a write API on an AWS account.
- Never write a Region, zone, partition, DNS suffix or account ID literal as a replacement, except a `replace` value of the scanner that `references/edit-recipes.md` lists; treat any other as a flag.
- Keep `PREFLIGHT-GAPS.md` entries an owner wrote; add yours below them.

## Exit criteria

The validation command passes: every change is applied, accepted or recorded by its id in `PREFLIGHT-GAPS.md`, and every input that could not be produced is listed under "Not checked". Only infrastructure code and `PREFLIGHT-GAPS.md` changed.
