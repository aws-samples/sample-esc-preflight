# AGENTS.md

`preflight-cli` is a Rust CLI that checks CloudFormation and AWS SAM templates, CDK cloud assemblies and Terraform plans for the AWS European Sovereign Cloud or any other target Region (`scan`), fixes templates (`scan --fix`), plans the move (`plan`), compares two Regions (`compare`) and writes the IaC of an account built without it (`discover`).

Docs: `README.md` (highlights and getting started; keep it short), `docs/user-guide.md` (tasks), `docs/reference.md` (every command and option), `docs/aws-transform.md` (AWS Transform transformation definitions) and `docs/developer-guide.md` (code map, design rules, data, rules, tests, releases). Read the developer guide before changing code, and follow its design rules.

## Commands

```bash
cargo test                                  # offline; must pass before any commit
cargo clippy --all-targets -- -D warnings
cargo fmt --check
UPDATE_GOLDEN=1 cargo test                  # after an intended report change; review the diff
cargo test -- --ignored --skip live_esc     # network tests, after changing data/ and before a release
```

## Rules

- Tests are offline; network tests are `#[ignore]`d.
- Every option has a row in its command's tables in `docs/reference.md`; a test fails otherwise.
- Keep dependencies and options minimal; prefer deleting code to adding it.
- Every new or changed deviation or dependency rule with conditions needs a firing case and a near miss in `tests/fixtures/rule-cases.json`.
- Every rule quotes its AWS source; the network tests check the quotes.
