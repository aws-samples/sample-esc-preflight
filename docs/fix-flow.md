# How Fixing Works

This page follows one run of `scan --fix`, `--diff` or `--fix-to` from the input to the new scan. The options are in the [CLI reference](reference.md), the tasks in the [user guide](user-guide.md#fix-code).

```mermaid
flowchart TD
    U([User]) -->|scan paths, --fix, --diff or --fix-to| CLI[CLI]
    IN1[/Template: CloudFormation or AWS SAM/] --> D
    IN2[/cdk.out cloud assembly/] --> D
    IN3[/terraform show -json plan/] --> D
    CLI --> D[discover.rs: find inputs, pair plans with configurations]
    D --> F[Fetch: knowledge data, offline or live]
    F --> A[assess_inputs: report with required changes and finding ids]
    A --> K{Kind of input}
    K -->|template| T[fix_input: fix/template.rs]
    K -->|plan| TF[fix_source: fix/terraform.rs]
    K -->|cloud assembly| CD[fix_source: fix/cdk.rs]
    TF --> M[Source mapping: resource, attribute, literal]
    CD --> M
    M --> TK[Tokenizer: fix/hcl.rs or fix/ts.rs]
    T --> E[Edits]
    TK --> E
    E --> DF[Line diff]
    DF --> W{Delivery}
    W -->|--diff| P[Diff on stdout, nothing written]
    W -->|--fix| R1[Writer: replace_file in place]
    W -->|--fix-to| CP[Copy: fix/copy.rs]
    CP --> R2[Writer: replace_file in the copy]
    P --> REP
    R1 --> REP
    R2 --> REP
    REP[Report: fixed, not_fixed, fixed_places, written, regenerate] --> U
    REP -->|not_fixed| SK[Agent skill preflight-cli: decides what is left]
    SK --> U
    U -->|cdk synth, from regenerate| IN2
    U -->|terraform plan, from regenerate| IN3
    U -->|scan again| CLI
```

| Component | What it does |
|---|---|
| Inputs | A template, a `cdk.out` cloud assembly, or the JSON of `terraform show -json`. A plan and an assembly are generated from source, so the edit goes to the source and the input is made again afterwards. |
| `src/discover.rs` | Finds the inputs under the scanned paths, names the plan a Terraform configuration needs, and pairs a plan with its directory (by the plan name, or `--source`). |
| Fetch | Loads the knowledge data the assessment needs, from the cache, offline or live. |
| `assess_inputs` (`src/cli.rs`) | Reads each input, assesses it and builds the report with the required changes. Each change has the edits (`find`, `replace`) and a tier. |
| `fix_input` and `fix_source` | `fix_input` handles templates. `fix_source` handles plans and assemblies: it finds the source directory and calls the Terraform or CDK fixer. |
| `src/fix/template.rs`, `terraform.rs`, `cdk.rs` | Make the edits in the text of a template, a `.tf` file or a TypeScript file. An edit that is not safe is not made and gets a short reason. |
| Source mapping | Finds the one place in the source that holds the literal the report names: a resource block and attribute for Terraform, a string leaf of the synthesized template for CDK. |
| Tokenizer (`hcl.rs`, `ts.rs`) | Tells strings, comments and templates from code, so only the literal is replaced and escapes stay as they are. |
| Line diff (`src/fix/mod.rs`) | Builds one unified diff for all inputs that `git apply` takes from the directory it prints: relative paths, one section per file, a bounded search. |
| Writer (`replace_file`) | Writes all files of an input or none; a failed write restores the earlier ones. |
| `--diff` | Prints the diff and writes nothing. |
| `--fix` | Writes the edits in place. |
| `--fix-to` copy (`src/fix/copy.rs`) | Copies the configuration or app, for Terraform with the local modules, paths and link targets it needs under a scanned path, and edits the copy. The originals stay. |
| Report | `fixed` counts the edits, `not_fixed` lists what was left with its reason, `fixed_places` lists each place the edits resolve with the file and line of its edit, `written` is the copy, `regenerate` is the command that makes the input again, and with `--diff` `apply_from` is the directory `git apply` takes the diff from. |
| Finding ids | `PF-` and 8 hex digits, from the input path under its scan root, the plan file name and the place. An edit that wraps a value in an intrinsic function keeps the id; `legacy_id` carries the old id where it differed. |
| User | Reviews the diff, runs `regenerate` (`cdk synth` or `terraform plan`), and scans again. The CLI runs neither. |
| Agent skill `preflight-cli` | Reads `not_fixed` and `owner_decides`, and works out with the user what is left: a variable default, a registry module, a library string. |
