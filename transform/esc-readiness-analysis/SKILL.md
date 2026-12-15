---
name: esc-readiness-analysis
description: Report what must change before the infrastructure code of a repository (AWS CDK apps, Terraform root modules, AWS CloudFormation and AWS SAM templates) deploys in a target AWS Region or partition, by default the AWS European Sovereign Cloud. Runs the esc-preflight scanner on every input. Analysis only - no code is modified.
---

# ESC readiness analysis

Report what must change before the repository's infrastructure code deploys in the target Region (default `eusc-de-east-1`, the AWS European Sovereign Cloud). The esc-preflight scanner decides every finding; you run it and report its findings exactly. This is a read-only analysis: report findings, and do not modify, create or delete any file in the repository.

## Entry criteria

The repository contains at least one of: a `cdk.json` (AWS CDK app), a `.tf` file (Terraform), or a YAML or JSON file with `AWSTemplateFormatVersion` or the `AWS::Serverless-2016-10-31` transform.

## Scope

- The inputs esc-preflight finds in the repository: CloudFormation and AWS SAM templates, CDK apps (synthesized by the script) and Terraform configurations (planned by the script). It skips hidden folders and dependency and build folders such as `node_modules`.
- Application code is out of scope.

## How to analyze

1. Check that `esc-preflight --version` works. If it does not, report one finding with severity high, category `input`, title "esc-preflight is not installed", and stop.
2. Run, from the repository root, `python3 <this definition>/scripts/esc_campaign.py analyze .`. It works on a copy of the repository: it scans once to find the CDK apps and Terraform configurations that need producing, synthesizes and plans them (a Terraform plan falls back to the `from` Region when the plan for the target fails), scans every input again and prints a JSON list of findings. Findings accepted in `PREFLIGHT-GAPS.md` are left out. It can take several minutes.
3. Report every entry of that list as one finding, with its `file`, `line` (when present), `severity`, `category`, `title`, `description` and `recommendation` as given, and its `id` in the description. Do not add, drop, merge, reword or re-rank entries, and do not judge them yourself.

## What to report

Only the entries of the list. An entry with category `input` means an input could not be produced (for example `cdk synth` failed) or read; report it like the others.

## Categories

The scanner's cause types: `availability`, `depth`, `deviation`, `hazard`, `environment`, `dependency`, `account` and `zones`, and `input` for an input that could not be produced or read.

## Severity criteria

Given by the list: high is a decision for the owner (the scanner's tier `flag`), medium a change to review (`propose`), low a change that is safe to apply (`fix`).

## Exit criteria

The command ran, every entry of its list is reported as one finding, and no file in the repository changed. If the list is empty, report that the scanner found nothing left to change for the target, and that accepted gaps in `PREFLIGHT-GAPS.md` remain the owner's decisions.
