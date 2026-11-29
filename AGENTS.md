# AGENTS.md

`esc-preflight` is a Rust CLI that checks CloudFormation and AWS SAM templates, CDK cloud assemblies and Terraform plans for the AWS European Sovereign Cloud or any other target Region (`scan`), plans the move (`plan`) and compares two Regions (`compare`) and writes a copy of a template with the fixes applied (`rewrite`). User docs: `README.md` (overview) and `docs/user-guide.md` (report, live mode, `plan`, `compare`); keep the README short and put details in the guide. Contributor docs: `docs/DEVELOPMENT.md`.

## Commands

```bash
cargo test                                  # offline; must pass before any commit
cargo clippy --all-targets -- -D warnings
cargo fmt
UPDATE_GOLDEN=1 cargo test                  # after an intended report change; review the diff
```

## Pipeline

`reader` → `type_mapper` → `matcher` (availability) + `deviation` (documented differences and dependencies) + `extractor` (hardcoded values) + `depth` (offered values and properties) + `account` (live account checks) → `remediation` (fix, propose, flag) → `report` → `summary` (terminal) and `output` (JSON). `plan` reads the report and the mechanism rules; `compare` reads two Regions' public data.

| Path | Role |
|---|---|
| `src/reader.rs`, `src/reader/` | Parse templates, `cdk.out` and Terraform plan JSON into `src/model.rs` |
| `src/provider/` | Fetch public data (Builder Center capabilities API, AWS Knowledge MCP, the ESC, AWS China and AWS GovCloud (US) User Guides, CloudFormation schemas, Terraform provider data), read bundled partition facts, and run live-mode calls |
| `src/remediation.rs` | Tier and edit for every required change |
| `src/plan.rs`, `src/compare.rs` | The `plan` and `compare` commands |
| `src/rewrite.rs` | The `rewrite` command: applies the `fix` edits to a copy of a CloudFormation or AWS SAM template |
| `data/rules.json` | Rules database, see `docs/DEVELOPMENT.md` |
| `skills/esc-preflight/SKILL.md` | Skill that applies the report to a user's code |
| `tests/fixtures/` | Test inputs and golden reports |

## Rules

- Tests are offline. Network tests are `#[ignore]`d and run with `cargo test -- --ignored`.
- Outbound hosts are an allowlist enforced by `tests/guards.rs`; adding a host means changing that test on purpose.
- Live mode is read-only: only List, Describe and Get calls (`probes_are_read_calls`).
- The CLI never modifies its input and never calls a model; `rewrite` writes a new template to --out.
- Keep dependencies and flags minimal; prefer deleting code to adding it.
- Every new or changed deviation or dependency rule with conditions needs a firing case and a near miss in `tests/fixtures/rule-cases.json`.
- Every rule quotes its AWS source; `cargo test -- --ignored` checks the quotes.
