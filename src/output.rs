//! The JSON that `scan`, `plan` and `compare` write (schema version 3).
//!
//! The in-memory results (`Report`, `Plan`, `Comparison`) stay flat, because the
//! terminal summaries read them; this module shapes them for agents and CI. Every
//! output has the same `run` and `sources` blocks, groups repeated decisions, and
//! leaves out keys that are null or empty lists.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::compare::{CompareWarningCode, Comparison};
use crate::deviation::Documented;
use crate::matcher::{Evidence, Finding, Listed, Roadmap, Verdict};
use crate::model::{DecidedBy, DeployEnv, InputKind, OutOfScope};
use crate::plan::{Mechanism, Plan, PlanSummary, PlanWarningCode};
use crate::provider::knowledge::State;
use crate::provider::live::LiveProvenance;
use crate::provider::schema::SchemaSource;
use crate::remediation::{Cause, CauseType, RequiredChange, Tier};
use crate::report::{Outcome, Report, Summary, TerraformProvenance, Warning, WarningCode};
use crate::rules::{DataDecision, Layer, MovePath};

/// Version of the JSON shape, the same for all four commands. Adding a key or an
/// enum value keeps it; removing or renaming one, or changing what one means,
/// increments it.
pub const SCHEMA_VERSION: u32 = 3;

/// Compact JSON by default, indented with `pretty`. Null values and empty lists are
/// left out.
pub fn to_json(v: &impl Serialize, pretty: bool) -> String {
    let mut s = if pretty {
        serde_json::to_string_pretty(v)
    } else {
        serde_json::to_string(v)
    }
    .expect("serializes");
    s.push('\n');
    s
}

/// Live mode read the target account; public mode used public data only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Public,
    Live,
}

/// What ran, on what, against what.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Run {
    pub tool_version: String,
    pub mode: Mode,
    /// What produced the input; picks the `replace` expression. Plan; a scan names it
    /// per input (`inputs[].kind`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_kind: Option<InputKind>,
    /// The Region the workload runs in today. Plan and compare; for plan, null when
    /// neither the input nor `--from` names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_region: Option<String>,
    pub target_region: String,
    /// The account the input moves to, when `--account` is given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_account: Option<String>,
    /// The move goes to another partition. Plan; null when the source is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crosses_partition: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct InputEnvironment {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Property values written for this environment by synthesis or planning.
    pub literal_places: usize,
    /// Distinct zones of the environment the input uses.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones_used: Vec<String>,
}

/// Where the data came from, and when.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Sources {
    /// When the public data was fetched; `live.fetched_at` is when the account was read.
    pub fetched_at: String,
    /// The public availability data; null when none covers the target, so live mode
    /// decides alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public: Option<PublicSources>,
    /// The user guide's table of contents, when the target's partition has one (ESC,
    /// AWS China, AWS GovCloud (US)).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_guide_url: Option<String>,
    /// botocore release of the bundled partition data. Scan and plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terraform: Option<TerraformProvenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveSources>,
    /// The target's CloudFormation resource schemas the property checks read. Scan and
    /// plan; null when none were read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schemas: Option<SchemaSources>,
    /// The `--data` snapshot that answered the run instead of the network; `fetched_at`
    /// is then when the snapshot was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_snapshot: Option<String>,
    /// The schemas whose properties were compared. Compare; null when properties were
    /// not compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compared_schemas: Option<ComparedSchemas>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PublicSources {
    /// Where services and APIs came from: the AWS Knowledge MCP server, or the AWS SDK
    /// endpoint data for China.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_url: Option<String>,
    /// Where the CloudFormation types and config values came from: the Builder Center
    /// capabilities API, the Knowledge MCP server when the API failed, or a China
    /// Region's schema bundle.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub types_urls: Vec<String>,
    /// Where product and roadmap states came from: the capabilities API, with the
    /// Knowledge MCP server for the not-expanding state. Null for China, which
    /// publishes none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub products_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LiveSources {
    pub account_id: String,
    /// When the account was read. Scan and plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched_at: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub depth_probes: Vec<crate::depth::DepthKind>,
    /// The caller's role has ReadOnlyAccess (or AdministratorAccess) attached, so an
    /// AccessDenied from a service means the service is not offered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only_access: Option<bool>,
}

impl From<&LiveProvenance> for LiveSources {
    fn from(l: &LiveProvenance) -> Self {
        Self {
            account_id: l.account_id.clone(),
            fetched_at: Some(l.fetched_at.clone()),
            depth_probes: l.depth_probes.clone(),
            read_only_access: l.read_only_access,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SchemaSources {
    pub source: SchemaSource,
    /// The bundle read, for `bundle`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Resource types whose schema was read.
    pub types: usize,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ComparedSchemas {
    /// Types whose schema both Regions gave.
    pub types: usize,
    pub from: SchemaRef,
    pub to: SchemaRef,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SchemaRef {
    pub source: SchemaSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

// ---------------------------------------------------------------- scan

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Scan {
    #[cfg_attr(test, schemars(extend("const" = 3)))]
    pub schema_version: u32,
    pub run: Run,
    /// Null when no input was scanned, so nothing was fetched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Sources>,
    /// Across every input.
    pub summary: Summary,
    /// What `--fail-on` reads: across every input, without the changes `--accept`
    /// accepts.
    pub outcome: Outcome,
    /// What was found under the scanned paths, in path order; other entries refer to
    /// an input by its index here.
    pub inputs: Vec<InputOut>,
    /// Resources that need action or verification; with `--all`, also available
    /// resources whose depth checks or sources say something.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ScanFinding>,
    /// Features that work with a documented difference, and guide restrictions the
    /// public data contradicts (`conflict`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub caveats: Vec<Caveat>,
    /// With `--all`: every difference the partition's user guide documents for the services in
    /// the input.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub documented_differences: Vec<Documented>,
    /// The actions, grouped: one entry per decision, with the resources it applies to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_changes: Vec<ChangeGroup>,
    /// Terraform resources of providers other than aws and awscc.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub out_of_scope: Vec<OutOfScopeOut>,
    /// Live mode's checks of the target account, for all inputs together.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<crate::account::AccountChecks>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<InputWarning>,
}

/// One input found under the scanned paths.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct InputOut {
    /// As found: under a scanned path, or the path itself.
    pub path: String,
    /// What produced it; for `needs_input`, the kind its input will be. Picks the
    /// `replace` expressions of its targets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<InputKind>,
    pub status: InputStatus,
    /// For `needs_input`: the command that produces the input, run in `path`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// For `error`: why the input could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// For `scanned`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<InputVerdict>,
    /// Required changes by tier, as `summary` counts them.
    pub fixes: usize,
    pub proposals: usize,
    pub flags: usize,
    /// Where the input was synthesized (CDK) or planned (Terraform).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<InputEnvironment>,
    /// With `--all`: the available resources, logical ids by resource type.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub available: BTreeMap<String, Vec<String>>,
    /// With `--fix` or `--diff`, for a CloudFormation or AWS SAM template: the values
    /// edited. The rest of the entry, and the findings, are of the edited template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<usize>,
    /// With `--fix` or `--diff`: `fix` edits that were not made, and why. They stay
    /// in `required_changes`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_fixed: Vec<NotFixed>,
    /// With `--fix`, `--diff` or `--fix-to`: every place the edits resolve, each once,
    /// so a rescan can be checked against it. `fixed` counts edits, and one edit can
    /// resolve several places.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fixed_places: Vec<FixedPlace>,
    /// With a source fix: literals that were edited because they hold the same string
    /// as places the report names, but that no place accounts for (the report names
    /// fewer places than the source has literals). They are not in `fixed_places`, and
    /// may be text that only looks like the resource; review each.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also_edited: Vec<AlsoEdited>,
    /// With `--fix-to`: the copy of the template, edited or as it was; for a plan or
    /// cloud assembly fixed in its source, the copy of the source directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written: Option<String>,
    /// For a plan or cloud assembly fixed in its source: the command that produces the
    /// input again. The entry is of the input as scanned, so scan the new one again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regenerate: Option<String>,
    /// With `--diff`: the directory `git apply` takes the diff from, as an absolute
    /// path. Every input of one run names the same directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apply_from: Option<String>,
}

/// A place of a `fix` change that the edits resolve.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct FixedPlace {
    /// The id of the finding the place belongs to, as the report of the input before
    /// the fix names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub logical_id: String,
    /// The place's `path`, as in `required_changes[].targets[].places[]`.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub find: Option<String>,
    /// Where each edit that resolves the place is: a template, or a source file of a CDK
    /// app or Terraform configuration, named as the scan names it.
    pub edits: Vec<EditLine>,
}

/// A literal the identical-copies rule edited that no place of the report accounts for:
/// the report names fewer places than the source has literals of the same string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct AlsoEdited {
    pub file: String,
    pub line: usize,
    /// The text of the literal.
    pub find: String,
}

/// A file and a 1-based line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct EditLine {
    pub file: String,
    pub line: usize,
}

/// A `fix` edit `--fix` did not make.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct NotFixed {
    /// The logical id, `Outputs/<name>`, `Globals/<section>`, or `*` for the template.
    pub logical_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub find: Option<String>,
    pub reason: String,
    /// The value cannot be edited in the template at all, so the owner decides.
    pub owner_decides: bool,
}

/// What `--fix` or `--diff` did to one template.
#[derive(Debug, Default)]
pub struct Fixed {
    pub applied: usize,
    pub not_fixed: Vec<NotFixed>,
    /// The places the edits resolve.
    pub places: Vec<FixedPlace>,
    /// The unified diff of the edits; empty when nothing changed. `--diff` fills it from
    /// `files` once every input is fixed (`fix::settle`).
    pub diff: String,
    /// With `--diff`: the files as the edits leave them.
    pub files: Vec<crate::fix::FileChange>,
    /// With `--diff`: how many of `applied` are in each file, by the path the scan sees.
    pub edits_in: BTreeMap<std::path::PathBuf, usize>,
    /// With `--diff`: the directory `git apply` takes the diff from.
    pub diff_from: Option<String>,
    /// Literals edited beyond the places the report names.
    pub also_edited: Vec<AlsoEdited>,
    /// With `--fix-to`: where the copy went.
    pub written: Option<String>,
    /// The template could not be read or written; `not_fixed` says why.
    pub failed: bool,
    /// The edits were made in the source of the input, so the input is stale: the
    /// command that produces it again.
    pub regenerate: Option<String>,
}

impl Fixed {
    /// Nothing was edited, for `reason`.
    pub fn none(reason: String, failed: bool) -> Self {
        Self {
            not_fixed: vec![NotFixed {
                logical_id: "*".into(),
                path: None,
                find: None,
                reason,
                owner_decides: false,
            }],
            failed,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InputStatus {
    Scanned,
    /// A CDK app or Terraform configuration without a synthesized or planned input.
    NeedsInput,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InputVerdict {
    /// No required change.
    Ready,
    /// Required changes, none of which blocks.
    ReadyAfterChanges,
    Blocked,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct OutOfScopeOut {
    pub input: usize,
    #[serde(flatten)]
    pub resource: OutOfScope,
}

/// A warning, and the input it is about; absent when it is about every input.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct InputWarning {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<usize>,
    #[serde(flatten)]
    pub warning: Warning<WarningCode>,
}

/// An input and what scanning it gave.
pub struct InputScan {
    pub path: String,
    /// The path under the scanned path it was found in (its file name for a scanned
    /// file), which finding ids hash, so they do not depend on the working directory.
    pub id_path: String,
    pub kind: Option<InputKind>,
    pub scanned: Scanned,
    pub fixed: Option<Fixed>,
}

pub enum Scanned {
    Report {
        report: Box<Report>,
        template: Box<crate::model::Template>,
    },
    NeedsInput {
        command: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ScanFinding {
    pub input: usize,
    pub logical_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk_path: Option<String>,
    pub resource_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub verdict: Verdict,
    /// What each source said, where live mode ran or a source disagrees with `verdict`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roadmap: Option<Roadmap>,
    /// Why the verdict is what it is; left out where a required change says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The source that decided whether the resource is offered. Roadmap states always
    /// come from the public availability data.
    pub decided_by: DecidedBy,
    /// Property values checked against what the target offers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub depth: Vec<DepthOut>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DepthOut {
    pub kind: crate::depth::DepthKind,
    /// Property path: `Properties.` first for CloudFormation, `values.` (the plan
    /// attribute path) for Terraform.
    pub path: String,
    /// The value as written, `engine version` for engine checks.
    pub value: String,
    /// Null until a source answered, or when none could.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offered: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::depth::DepthSource>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Caveat {
    pub input: usize,
    pub logical_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk_path: Option<String>,
    pub resource_type: String,
    pub rule: String,
    /// The documented difference, as the guide or the AWS page states it.
    pub documented: String,
    pub source: String,
    pub decided_by: DecidedBy,
    /// The feature the public data lists as available although the guide says it is
    /// not: a guide conflict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<String>,
}

/// One decision and the resources it applies to.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ChangeGroup {
    pub tier: Tier,
    pub cause: Cause,
    /// For hardcoded literals: `breaks` when any literal of the change does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<crate::extractor::Impact>,
    pub decided_by: DecidedBy,
    pub change: String,
    /// What must hold for a proposed change to be right.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precondition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consequence: Option<String>,
    /// The documented sentence a deviation or dependency rests on, and its page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub documented: Option<DocumentedSentence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// Values the target offers, for the owner to choose from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    /// Known ways around the gap, each from an AWS page.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mitigations: Vec<crate::mitigations::Mitigation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DocumentedSentence {
    pub text: String,
    pub url: String,
}

/// A resource a change applies to, and where in it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Target {
    /// Scan: the index of the input in `inputs`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<usize>,
    /// Scan: a stable id of this decision for this resource, the same in every run
    /// while the input path, the resource and the cause stay. `--accept` reads it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Scan: the id the finding had before property paths were cut at an intrinsic
    /// function, present only where it differs from `id`. `--accept` reads it too, so a
    /// register written earlier keeps working.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_id: Option<String>,
    /// Scan: `--accept` names `id`, so the change does not count for `--fail-on`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub accepted: bool,
    /// The logical id, Terraform address, `Outputs/<name>`, `Globals/<section>`,
    /// `Parameters/<name>`, or `*` for the whole input.
    pub logical_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk_path: Option<String>,
    /// The resource type, for changes that are not about a hardcoded literal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    /// The product's state in the target, for a resource that is not available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roadmap: Option<Roadmap>,
    /// Why the change exists, where `places` and the group do not say it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<Place>,
    /// Where the resource is in the input, so a finding can point at it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

/// A template file and line, or for Terraform the module the resource is in.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Location {
    /// The template, as read: the scanned file, or a stack template of a cloud assembly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The 1-based line of the resource's key in `file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Terraform: the module address (`module.a.module.b`); absent for the root module.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Terraform: the module's `source` as written, such as a local path or a git URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_source: Option<String>,
}

/// One value to change: `find` in the value at `path`, replaced by `replace`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Place {
    /// Property path: `Properties.` first for CloudFormation, `values.` (the plan
    /// attribute path) for Terraform.
    pub path: String,
    /// The literal; absent for a property that is set at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub find: Option<String>,
    /// The expression for the input's kind (`inputs[].kind`, or `run.input_kind`); absent where the
    /// owner decides or chooses among `candidates`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replace: Option<String>,
    /// The whole value `find` sits in, cut at 200 characters, to locate it in source;
    /// for proposals and flags.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub within: Option<String>,
    /// The 1-based line of the value in the target's `location.file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// One input's report, as the JSON of a scan of that input alone.
#[cfg(test)]
pub fn scan(r: &Report) -> Scan {
    let p = &r.data_provenance;
    let input = InputScan {
        path: p.input.clone(),
        id_path: p.input.clone(),
        kind: Some(p.input_kind),
        scanned: Scanned::Report {
            report: Box::new(r.clone()),
            template: Box::default(),
        },
        fixed: None,
    };
    let run = Run {
        tool_version: p.tool_version.clone(),
        mode: mode(p.live.is_some()),
        input_kind: None,
        source_region: p.source_region.clone(),
        target_region: p.target_region.clone(),
        target_account: p.target_account.clone(),
        crosses_partition: None,
    };
    scan_inputs(std::slice::from_ref(&input), run)
}

/// The JSON of a scan: every input, and the findings and changes of those scanned,
/// each naming its input. `run` says what ran; the sources come from the first
/// scanned input, as one fetch served them all.
pub fn scan_inputs(inputs: &[InputScan], run: Run) -> Scan {
    let mut out = Scan {
        schema_version: SCHEMA_VERSION,
        run,
        sources: None,
        summary: Summary::default(),
        outcome: Outcome::default(),
        inputs: Vec::new(),
        findings: Vec::new(),
        caveats: Vec::new(),
        documented_differences: Vec::new(),
        required_changes: Vec::new(),
        out_of_scope: Vec::new(),
        account: None,
        warnings: Vec::new(),
    };
    let mut warnings: Vec<(usize, Warning<WarningCode>)> = Vec::new();
    let mut scanned = 0;
    for (i, input) in inputs.iter().enumerate() {
        let mut entry = InputOut {
            path: input.path.clone(),
            kind: input.kind,
            status: InputStatus::Scanned,
            command: None,
            error: None,
            verdict: None,
            fixes: 0,
            proposals: 0,
            flags: 0,
            environments: Vec::new(),
            available: BTreeMap::new(),
            fixed: input.fixed.as_ref().map(|f| f.applied),
            not_fixed: input
                .fixed
                .as_ref()
                .map(|f| f.not_fixed.clone())
                .unwrap_or_default(),
            fixed_places: input
                .fixed
                .as_ref()
                .map(|f| f.places.clone())
                .unwrap_or_default(),
            also_edited: input
                .fixed
                .as_ref()
                .map(|f| f.also_edited.clone())
                .unwrap_or_default(),
            written: input.fixed.as_ref().and_then(|f| f.written.clone()),
            regenerate: input.fixed.as_ref().and_then(|f| f.regenerate.clone()),
            apply_from: input.fixed.as_ref().and_then(|f| f.diff_from.clone()),
        };
        let (r, template) = match &input.scanned {
            Scanned::Report { report, template } => (report.as_ref(), template.as_ref()),
            Scanned::NeedsInput { command } => {
                entry.status = InputStatus::NeedsInput;
                entry.command = Some(command.clone());
                out.inputs.push(entry);
                continue;
            }
            Scanned::Error { message } => {
                entry.status = InputStatus::Error;
                entry.error = Some(message.clone());
                out.inputs.push(entry);
                continue;
            }
        };
        scanned += 1;
        let p = &r.data_provenance;
        if out.sources.is_none() {
            out.sources = Some(sources(r));
            out.account = r.account.clone().map(|mut a| {
                a.ssm_parameters.clear();
                a
            });
        }
        if let (Some(all), Some(a)) = (out.account.as_mut(), &r.account) {
            // The account is one; each input brings the public SSM parameters it uses,
            // named with the input when there are several.
            for p in &a.ssm_parameters {
                let used: Vec<String> = p
                    .used_by
                    .iter()
                    .map(|u| {
                        if inputs.len() > 1 {
                            format!("{}: {u}", input.path)
                        } else {
                            u.clone()
                        }
                    })
                    .collect();
                match all.ssm_parameters.iter_mut().find(|x| x.name == p.name) {
                    Some(x) => x.used_by.extend(used),
                    None => all.ssm_parameters.push(crate::account::SsmParameterCheck {
                        used_by: used,
                        ..p.clone()
                    }),
                }
            }
        }
        let (findings, available) = findings(r, i);
        entry.available = available;
        entry.environments = environments(r);
        entry.fixes = r.summary.fixes;
        entry.proposals = r.summary.proposals;
        entry.flags = r.summary.flags;
        entry.verdict = Some(if r.outcome.blocker {
            InputVerdict::Blocked
        } else if r.summary.fixes + r.summary.proposals + r.summary.flags > 0 {
            InputVerdict::ReadyAfterChanges
        } else {
            InputVerdict::Ready
        });
        out.inputs.push(entry);
        out.findings.extend(findings);
        out.caveats
            .extend(r.deviations.iter().filter(|d| !d.blocks()).map(|d| Caveat {
                input: i,
                logical_id: d.logical_id.clone(),
                cdk_path: cdk_path(r, &d.logical_id),
                resource_type: d.resource_type.clone(),
                rule: d.rule.clone(),
                documented: d.documented.clone(),
                source: d.source.clone(),
                decided_by: d.decided_by,
                conflict: d.conflict.clone(),
            }));
        for d in &r.documented_differences {
            if !out.documented_differences.contains(d) {
                out.documented_differences.push(d.clone());
            }
        }
        let mut groups = groups(&r.required_changes, p.input_kind);
        crate::locate::annotate(&mut groups, template);
        for t in groups.iter_mut().flat_map(|g| g.targets.iter_mut()) {
            t.input = Some(i);
        }
        set_ids(&mut groups, &input.id_path, &out.run.target_region);
        merge_groups(&mut out.required_changes, groups);
        out.out_of_scope
            .extend(r.out_of_scope.iter().map(|o| OutOfScopeOut {
                input: i,
                resource: o.clone(),
            }));
        warnings.extend(r.warnings.iter().map(|w| (i, w.clone())));
        add(&mut out.summary, &r.summary);
        out.outcome.blocker |= r.outcome.blocker;
        out.outcome.hazard |= r.outcome.hazard;
        out.outcome.disputed |= r.outcome.disputed;
    }
    if let Some(a) = &out.account {
        out.summary.account_blockers = a.blockers();
    }
    // A warning every scanned input has is about the run, as from the shared fetch.
    for (i, w) in &warnings {
        let everywhere = scanned > 1 && warnings.iter().filter(|(_, x)| x == w).count() == scanned;
        let entry = InputWarning {
            input: (!everywhere).then_some(*i),
            warning: w.clone(),
        };
        if !out.warnings.contains(&entry) {
            out.warnings.push(entry);
        }
    }
    out
}

/// Marks the targets whose id `ids` holds as accepted, and takes them out of the
/// outcome: a blocker or hazard stays only while a change of that class is open.
/// Disputed findings have no id, so they stay. The ids no target has are returned.
pub fn accept(scan: &mut Scan, ids: &std::collections::BTreeSet<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let (mut blocker, mut hazard) = (false, false);
    for g in &mut scan.required_changes {
        for t in &mut g.targets {
            let named: Vec<&String> = [&t.id, &t.legacy_id]
                .into_iter()
                .flatten()
                .filter(|i| ids.contains(*i))
                .collect();
            if !named.is_empty() {
                t.accepted = true;
                seen.extend(named.into_iter().cloned());
                continue;
            }
            if blocks(g.cause.kind) {
                blocker = true;
            } else {
                hazard = true;
            }
        }
    }
    if !seen.is_empty() {
        scan.outcome.blocker &= blocker;
        scan.outcome.hazard &= hazard;
        // An input stays blocked while one of its blocking changes, or an account
        // check, is open.
        let open_block = |i: usize| {
            scan.required_changes.iter().any(|g| {
                blocks(g.cause.kind)
                    && g.targets.iter().any(|t| {
                        !t.accepted
                            && (t.input == Some(i)
                                || (g.cause.kind == CauseType::Account && t.logical_id == "*"))
                    })
            })
        };
        let still: Vec<bool> = (0..scan.inputs.len()).map(open_block).collect();
        for (i, input) in scan.inputs.iter_mut().enumerate() {
            if input.verdict == Some(InputVerdict::Blocked) && !still[i] {
                input.verdict = Some(InputVerdict::ReadyAfterChanges);
            }
        }
    }
    ids.iter().filter(|i| !seen.contains(*i)).cloned().collect()
}

/// Causes that block deployment, as `outcome.blocker` counts them.
fn blocks(kind: CauseType) -> bool {
    matches!(
        kind,
        CauseType::Availability
            | CauseType::Deviation
            | CauseType::Depth
            | CauseType::Account
            | CauseType::Zones
    )
}

/// The finding ids in `text`: `PF-` and 8 lowercase hex digits. In a file with Markdown
/// headings, such as a gap register, only the ids in sections whose heading starts with
/// "Accepted" count, so open decisions listed elsewhere in it are not accepted.
pub fn finding_ids(text: &str) -> std::collections::BTreeSet<String> {
    let re = regex_lite::Regex::new(r"\bPF-[0-9a-f]{8}\b").expect("valid pattern");
    let heading = |l: &str| {
        let t = l.trim_start();
        let n = t.chars().take_while(|c| *c == '#').count();
        (n > 0 && t[n..].starts_with(' '))
            .then(|| (n, t[n..].trim().to_lowercase().starts_with("accepted")))
    };
    // A plain list of ids is read whole; a Markdown file only in its "Accepted" sections.
    if !text.lines().any(|l| heading(l).is_some()) {
        return re.find_iter(text).map(|m| m.as_str().to_string()).collect();
    }
    let mut out = std::collections::BTreeSet::new();
    let mut inside: Option<usize> = None;
    for line in text.lines() {
        if let Some((level, accepted)) = heading(line) {
            if accepted {
                inside = Some(level);
                continue;
            }
            if inside.is_some_and(|l| level <= l) {
                inside = None;
            }
        }
        if inside.is_some() {
            out.extend(re.find_iter(line).map(|m| m.as_str().to_string()));
        }
    }
    out
}

/// The paths finding ids hash, one per input: its path under the most specific of
/// `roots` it is in (its file name for a root that is the file), so an id does not
/// depend on where the scan runs, what the checkout is called or which other paths, not
/// containing the input, the scan names. Only where two inputs under different roots
/// would hash the same path does each start with its root's directory under the
/// directory those roots share.
pub fn id_paths<'a>(inputs: impl IntoIterator<Item = &'a str>, roots: &[String]) -> Vec<String> {
    use std::path::{Path, PathBuf};
    let canon = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
    let roots: Vec<(PathBuf, PathBuf)> = roots
        .iter()
        .filter(|r| r.as_str() != "-")
        .map(|r| {
            let c = canon(r);
            let dir = if c.is_file() {
                c.parent().map(Path::to_path_buf).unwrap_or_default()
            } else {
                c.clone()
            };
            (c, dir)
        })
        .collect();
    // Each input's path under its root, and the root.
    let rel: Vec<(String, Option<usize>)> = inputs
        .into_iter()
        .map(|input| {
            if input == "-" {
                return ("-".to_string(), None);
            }
            let p = canon(input);
            let file = || {
                p.file_name()
                    .map_or_else(|| input.to_string(), |n| n.to_string_lossy().into_owned())
            };
            let best = roots
                .iter()
                .enumerate()
                .filter(|(_, (c, _))| p.starts_with(c))
                .max_by_key(|(_, (c, _))| c.components().count());
            match best {
                Some((i, (c, d))) => {
                    let r = if c == &p {
                        file()
                    } else {
                        p.strip_prefix(d)
                            .map(|r| r.to_string_lossy().into_owned())
                            .unwrap_or_else(|_| file())
                    };
                    (r.replace('\\', "/"), Some(i))
                }
                None => (file(), None),
            }
        })
        .collect();
    // The roots of each path that more than one root's inputs hash.
    let mut by_path: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for (r, i) in &rel {
        if let Some(i) = i {
            by_path.entry(r.as_str()).or_default().insert(*i);
        }
    }
    let names: BTreeMap<&str, BTreeMap<usize, String>> = by_path
        .into_iter()
        .filter(|(_, rs)| rs.len() > 1)
        .map(|(path, rs)| {
            let dirs: Vec<&PathBuf> = rs.iter().map(|i| &roots[*i].1).collect();
            let common = dirs
                .iter()
                .map(|d| d.to_path_buf())
                .reduce(|a, b| {
                    a.ancestors()
                        .find(|x| b.starts_with(x))
                        .map(Path::to_path_buf)
                        .unwrap_or_default()
                })
                .unwrap_or_default();
            let named = rs
                .iter()
                .filter_map(|i| {
                    let n = roots[*i].1.strip_prefix(&common).ok()?;
                    (!n.as_os_str().is_empty())
                        .then(|| (*i, n.to_string_lossy().replace('\\', "/")))
                })
                .collect();
            (path, named)
        })
        .collect();
    rel.iter()
        .map(
            |(r, i)| match i.and_then(|i| names.get(r.as_str())?.get(&i)) {
                Some(n) => format!("{n}/{r}"),
                None => r.clone(),
            },
        )
        .collect()
}

/// Per-input counts summed; the account is one for all inputs, so its blockers are not.
fn add(to: &mut Summary, s: &Summary) {
    let account = to.account_blockers.max(s.account_blockers);
    to.resources += s.resources;
    to.available += s.available;
    to.not_available += s.not_available;
    to.disputed += s.disputed;
    to.cannot_assess += s.cannot_assess;
    to.planned += s.planned;
    to.hazards += s.hazards;
    to.hazards_breaking += s.hazards_breaking;
    to.hazards_portability += s.hazards_portability;
    to.environment_literal_places += s.environment_literal_places;
    to.divergences += s.divergences;
    to.depth_blockers += s.depth_blockers;
    to.deviation_blockers += s.deviation_blockers;
    to.guide_conflicts += s.guide_conflicts;
    to.caveats += s.caveats;
    to.dependencies += s.dependencies;
    to.fixes += s.fixes;
    to.proposals += s.proposals;
    to.flags += s.flags;
    to.account_blockers = account;
}

/// One input's groups into the merged list: a decision several inputs share is one
/// group. Account checks are about the one target account, so they are kept once.
fn merge_groups(into: &mut Vec<ChangeGroup>, groups: Vec<ChangeGroup>) {
    for mut g in groups {
        let targets = std::mem::take(&mut g.targets);
        let i = match into.iter().position(|k| {
            let mut k = k.clone();
            k.targets.clear();
            k == g
        }) {
            Some(i) => i,
            None => {
                into.push(g);
                into.len() - 1
            }
        };
        for t in targets {
            // Region opt-in, quotas and SCPs are about the one account: once. A missing
            // SSM parameter belongs to each input's resource.
            let account = into[i].cause.kind == CauseType::Account && t.logical_id == "*";
            if account && into[i].targets.iter().any(|x| x.logical_id == "*") {
                continue;
            }
            into[i].targets.push(t);
        }
    }
}

/// The keys that start an intrinsic function in a property path.
const INTRINSIC_KEYS: &[&str] = &[
    "Ref",
    "Fn::Join",
    "Fn::Sub",
    "Fn::Select",
    "Fn::Split",
    "Fn::If",
    "Fn::Base64",
    "Fn::GetAtt",
    "Fn::GetAZs",
    "Fn::FindInMap",
    "Fn::ImportValue",
    "Fn::Cidr",
    "Fn::Length",
    "Fn::ToJsonString",
    "Fn::Transform",
];

/// `path` up to, not including, its first segment that is an intrinsic function key:
/// a fix that turns a string into an `Fn::Join` or `Fn::Sub` must not move the finding
/// of a sibling literal in it. A path without one is returned as it is.
fn id_path(path: &str) -> &str {
    let mut at = 0;
    for seg in path.split('.') {
        let key = seg.split('[').next().unwrap_or(seg);
        if INTRINSIC_KEYS.contains(&key) {
            return &path[..at.max(1) - 1];
        }
        at += seg.len() + 1;
    }
    path
}

/// `PF-` and 8 hex digits of a hash of the input path, the resource, the cause and
/// the property paths: the same in every run while those stay. `cut` hashes the paths
/// up to their first intrinsic function key; without it they are hashed whole, as ids
/// were before.
/// Gives every target of `groups` its finding id and, where it differs, its legacy id.
fn set_ids(groups: &mut [ChangeGroup], id_path: &str, target_region: &str) {
    for g in groups {
        let cause = g.cause.clone();
        for t in &mut g.targets {
            let whole_account = cause.kind == CauseType::Account && t.logical_id == "*";
            let path = if whole_account { "" } else { id_path };
            let id = finding_id(path, target_region, &cause, t, true);
            let legacy = finding_id(path, target_region, &cause, t, false);
            t.legacy_id = (legacy != id).then_some(legacy);
            t.id = Some(id);
        }
    }
}

/// The finding id, file and line of every place of `report`, by logical id, path and
/// literal, as the JSON report of the input names them.
pub fn place_index(
    report: &Report,
    template: &crate::model::Template,
    id_path: &str,
) -> PlaceIndex {
    let p = &report.data_provenance;
    let mut groups = groups(&report.required_changes, p.input_kind);
    crate::locate::annotate(&mut groups, template);
    set_ids(&mut groups, id_path, &p.target_region);
    let mut out = PlaceIndex::new();
    for t in groups.iter().flat_map(|g| &g.targets) {
        for pl in &t.places {
            let key = (
                t.logical_id.clone(),
                pl.path.clone(),
                pl.find.clone().unwrap_or_default(),
            );
            out.entry(key).or_insert_with(|| {
                (
                    t.id.clone(),
                    t.location.as_ref().and_then(|l| l.file.clone()),
                    pl.line,
                )
            });
        }
    }
    out
}

/// Id, file and line of a place, by logical id, path and literal.
pub type PlaceIndex = std::collections::BTreeMap<
    (String, String, String),
    (Option<String>, Option<String>, Option<usize>),
>;

impl Fixed {
    /// Names each place by its finding id, and gives a place of a template the line
    /// the template has it on.
    pub fn name_places(&mut self, index: &PlaceIndex) {
        for p in &mut self.places {
            let key = (
                p.logical_id.clone(),
                p.path.clone(),
                p.find.clone().unwrap_or_default(),
            );
            if let Some((id, file, line)) = index.get(&key) {
                p.id.clone_from(id);
                if p.edits.is_empty()
                    && let (Some(file), Some(line)) = (file, line)
                {
                    p.edits.push(EditLine {
                        file: file.clone(),
                        line: *line,
                    });
                }
            }
        }
    }
}

fn finding_id(path: &str, target_region: &str, cause: &Cause, t: &Target, cut: bool) -> String {
    let mut paths: Vec<&str> = t
        .places
        .iter()
        .map(|p| {
            if cut {
                id_path(&p.path)
            } else {
                p.path.as_str()
            }
        })
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let cause = serde_json::to_string(cause).unwrap_or_default();
    let key = [path, target_region, &t.logical_id, &cause, &paths.join(",")].join("\n");
    // FNV-1a, 64 bits, folded to 32.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("PF-{:08x}", (h >> 32) ^ (h & 0xffff_ffff))
}

/// Where one input was synthesized or planned, with the literals written for it.
fn environments(r: &Report) -> Vec<InputEnvironment> {
    let mut envs: Vec<InputEnvironment> = r
        .data_provenance
        .input_environments
        .iter()
        .map(env)
        .collect();
    for e in &r.environment_literals {
        let i = match envs
            .iter()
            .position(|x| x.region == e.env.region && x.account == e.env.account)
        {
            Some(i) => i,
            None => {
                envs.push(env(&e.env));
                envs.len() - 1
            }
        };
        envs[i].literal_places += e.places;
        envs[i].zones_used.extend(e.zones.iter().cloned());
    }
    envs
}

fn env(e: &DeployEnv) -> InputEnvironment {
    InputEnvironment {
        region: e.region.clone(),
        account: e.account.clone(),
        literal_places: 0,
        zones_used: Vec::new(),
    }
}

fn mode(live: bool) -> Mode {
    if live { Mode::Live } else { Mode::Public }
}

fn cdk_path(r: &Report, id: &str) -> Option<String> {
    r.findings
        .iter()
        .find(|f| f.logical_id == id)
        .and_then(|f| f.cdk_path.clone())
}

fn sources(r: &Report) -> Sources {
    let p = &r.data_provenance;
    Sources {
        fetched_at: p.fetched_at.clone(),
        public: p.knowledge.as_ref().map(|k| PublicSources {
            services_url: Some(k.url.clone()),
            types_urls: vec![k.cloudformation_url.clone()],
            products_url: k.products_url.clone(),
        }),
        user_guide_url: p.user_guide.as_ref().map(|g| g.toc_url.clone()),
        partition_data: Some(p.partitions_version.clone()),
        terraform: p.terraform.clone(),
        live: p.live.as_ref().map(LiveSources::from),
        schemas: p.schemas.as_ref().map(|s| SchemaSources {
            source: s.source,
            url: s.url.clone(),
            types: s.types,
        }),
        compared_schemas: None,
        data_snapshot: crate::provider::snapshot::path(),
    }
}

/// A finding that says nothing beyond its type and id: available, no divergence, and
/// no depth value.
fn plain(f: &Finding) -> bool {
    f.verdict == Verdict::Available && !f.divergence && f.depth.is_empty()
}

fn findings(r: &Report, input: usize) -> (Vec<ScanFinding>, BTreeMap<String, Vec<String>>) {
    let mut available: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut out = Vec::new();
    for f in &r.findings {
        if plain(f) {
            available
                .entry(f.resource_type.clone())
                .or_default()
                .push(f.logical_id.clone());
            continue;
        }
        let agrees = |e: &Evidence| {
            e.live.is_none()
                && matches!(
                    (e.public, f.verdict),
                    (Listed::Available, Verdict::Available)
                        | (Listed::NotAvailable, Verdict::NotAvailable)
                        | (Listed::Unknown, Verdict::CannotAssess)
                )
        };
        out.push(ScanFinding {
            input,
            logical_id: f.logical_id.clone(),
            cdk_path: f.cdk_path.clone(),
            resource_type: f.resource_type.clone(),
            service: f.service.clone(),
            verdict: f.verdict,
            evidence: f.evidence.clone().filter(|e| !agrees(e)),
            roadmap: f.roadmap.clone(),
            // A not-available resource has an availability change; the note says
            // nothing else when it is the change's text.
            note: f.note.clone().filter(|n| {
                !r.required_changes.iter().any(|c| {
                    c.cause.kind == CauseType::Availability
                        && c.logical_id == f.logical_id
                        && c.change == *n
                })
            }),
            decided_by: f.decided_by,
            depth: f
                .depth
                .iter()
                .map(|d| DepthOut {
                    kind: d.kind,
                    path: property_path(&f.resource_type, &d.path),
                    value: d.value.clone(),
                    offered: d.offered,
                    source: d.source,
                })
                .collect(),
        });
    }
    (out, available)
}

/// Paths start where hazard paths do: at `Properties.` in a CloudFormation resource,
/// at `values.` (the plan attribute path) in a Terraform resource.
pub(crate) fn property_path(resource_type: &str, path: &str) -> String {
    let root = if resource_type.contains("::") {
        "Properties"
    } else {
        "values"
    };
    if path.starts_with(&format!("{root}.")) {
        path.to_string()
    } else {
        format!("{root}.{path}")
    }
}

/// Changes with the same decision become one group, in the order they first appear.
fn groups(changes: &[RequiredChange], kind: InputKind) -> Vec<ChangeGroup> {
    let mut out: Vec<ChangeGroup> = Vec::new();
    let mut keys: Vec<ChangeGroup> = Vec::new();
    for c in changes {
        let mut g = ChangeGroup {
            tier: c.tier,
            cause: c.cause.clone(),
            impact: c.impact,
            decided_by: c.decided_by,
            change: c.change.clone(),
            precondition: c.precondition.clone(),
            consequence: c.consequence.clone(),
            documented: c.documented.as_ref().map(|(text, url)| DocumentedSentence {
                text: text.clone(),
                url: url.clone(),
            }),
            doc: c.doc.clone(),
            candidates: c.candidates.clone(),
            mitigations: c.mitigations.clone(),
            targets: Vec::new(),
        };
        let mut target = target(c, kind);
        // The header without targets is the grouping key.
        match keys.iter().position(|k| *k == g) {
            // Places of one resource in one decision go under one target.
            Some(i) => match out[i].targets.iter_mut().find(|t| t.same_resource(&target)) {
                Some(t) => t.places.append(&mut target.places),
                None => out[i].targets.push(target),
            },
            None => {
                keys.push(g.clone());
                g.targets.push(target);
                out.push(g);
            }
        }
    }
    out
}

impl Target {
    /// Equal but for the places.
    fn same_resource(&self, o: &Target) -> bool {
        self.logical_id == o.logical_id
            && self.cdk_path == o.cdk_path
            && self.resource_type == o.resource_type
            && self.roadmap == o.roadmap
            && self.reason == o.reason
    }
}

fn target(c: &RequiredChange, kind: InputKind) -> Target {
    // The places and the group say what a literal or documented difference is; the
    // reason says it again in prose.
    // An availability reason names the type and the target, unless it names the
    // service a custom resource calls. A depth reason also names the engine of a
    // version, which the place does not.
    let derivable = match c.cause.kind {
        CauseType::Hazard | CauseType::Deviation | CauseType::Dependency => true,
        CauseType::Availability => c
            .resource_type
            .as_ref()
            .is_some_and(|t| !t.starts_with("Custom::")),
        _ => false,
    };
    let resource = c
        .resource_type
        .as_ref()
        .filter(|_| c.cause.kind != CauseType::Hazard);
    Target {
        input: None,
        id: None,
        legacy_id: None,
        accepted: false,
        logical_id: c.logical_id.clone(),
        cdk_path: c.cdk_path.clone(),
        resource_type: resource.cloned(),
        roadmap: c.roadmap.clone(),
        reason: (!derivable).then(|| c.reason.clone()),
        places: c
            .edits
            .iter()
            .map(|e| Place {
                path: match resource {
                    Some(t) => property_path(t, &e.path),
                    None => e.path.clone(),
                },
                find: (!e.find.is_empty()).then(|| e.find.clone()),
                replace: e.replace.as_ref().map(|r| {
                    match kind {
                        InputKind::CdkAssembly => &r.cdk,
                        InputKind::TerraformPlan => &r.terraform,
                        InputKind::Cloudformation | InputKind::Sam => &r.cloudformation,
                    }
                    .clone()
                }),
                within: e.within.clone().filter(|w| *w != e.find),
                line: None,
            })
            .collect(),
        location: None,
    }
}

// ---------------------------------------------------------------- plan

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PlanOut {
    #[cfg_attr(test, schemars(extend("const" = 3)))]
    pub schema_version: u32,
    pub run: Run,
    /// The sources of the scan the plan ran: `blocked` depends on them.
    pub sources: Sources,
    pub summary: PlanSummary,
    /// The mechanism rules the resources use, by rule id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub mechanisms: BTreeMap<String, Mechanism>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<PlanResource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning<PlanWarningCode>>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PlanResource {
    pub logical_id: String,
    pub resource_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk_path: Option<String>,
    pub path: MovePath,
    /// The mechanism rule, a key of `mechanisms`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The resource moves by the rule's `fallback`, not by its `via`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fallback: bool,
    /// What happens to the resource's data: migrate, recreate, drain or leave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_action: Option<DataDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<Layer>,
    /// 1-based. A resource is in a later wave than everything it references, and
    /// foundation, shared and workload resources start at waves 1, 2 and 3. Null for a
    /// blocked resource, which does not move.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wave: Option<usize>,
    /// Scan findings that block the resource in the target, as cause ids.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub fn plan(p: &Plan, r: &Report) -> PlanOut {
    let prov = &p.data_provenance;
    PlanOut {
        schema_version: SCHEMA_VERSION,
        run: Run {
            tool_version: r.data_provenance.tool_version.clone(),
            mode: mode(r.data_provenance.live.is_some()),
            input_kind: Some(r.data_provenance.input_kind),
            source_region: prov.source_region.clone(),
            target_region: prov.target_region.clone(),
            target_account: r.data_provenance.target_account.clone(),
            crosses_partition: prov.crosses_partition,
        },
        sources: sources(r),
        summary: p.summary.clone(),
        mechanisms: p.mechanisms.clone(),
        resources: p
            .resources
            .iter()
            .map(|e| PlanResource {
                logical_id: e.logical_id.clone(),
                resource_type: e.resource_type.clone(),
                cdk_path: e.cdk_path.clone(),
                path: e.path,
                rule: e.rule.clone(),
                fallback: e.fallback,
                data_action: e.data,
                layer: e.layer,
                wave: (e.path != MovePath::Blocked).then_some(e.wave),
                blocked_by: e.blocked_by.clone(),
                note: e.note.clone(),
            })
            .collect(),
        warnings: p.warnings.clone(),
    }
}

// ---------------------------------------------------------------- compare

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct CompareOut {
    #[cfg_attr(test, schemars(extend("const" = 3)))]
    pub schema_version: u32,
    pub run: Run,
    pub sources: Sources,
    pub summary: crate::compare::CompareSummary,
    /// Products and features available in the source Region and not in the target,
    /// by their state there.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<ProductGroup>,
    /// CloudFormation resource types available in the source Region and not in the
    /// target, by product.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resource_types: Vec<TypeGroup>,
    /// Config values, such as instance types, the source offers and the target does
    /// not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub config_values: Vec<ConfigOut>,
    /// Top-level properties of types both offer that the target's schema lacks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<crate::compare::PropertyGap>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning<CompareWarningCode>>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProductGroup {
    /// The state in the target; null when the target does not list the products.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    /// Quarter of a planned launch in the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct TypeGroup {
    /// The product the types belong to, as the source Region lists it; null for types
    /// without a known product.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The product's state in the target; null when no product is known or the target
    /// does not list it. `available` means the service is there and CloudFormation
    /// lacks the types.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ConfigOut {
    pub resource_type: String,
    pub property: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
}

pub fn compare(c: &Comparison) -> CompareOut {
    let p = &c.data_provenance;
    let mut products: Vec<ProductGroup> = Vec::new();
    for g in &c.products {
        match products
            .iter_mut()
            .find(|x| x.state == g.to_state && x.launch == g.to_launch)
        {
            Some(x) => x.names.push(g.name.clone()),
            None => products.push(ProductGroup {
                state: g.to_state,
                launch: g.to_launch.clone(),
                names: vec![g.name.clone()],
            }),
        }
    }
    // The state is the product's, so one group per product.
    let mut types: BTreeMap<Option<String>, (Option<State>, Vec<String>)> = BTreeMap::new();
    for g in &c.resource_types {
        types
            .entry(g.product.clone())
            .or_insert((g.to_state, Vec::new()))
            .1
            .push(g.resource_type.clone());
    }
    let schema_ref = |s: &crate::provider::schema::SchemaProvenance| SchemaRef {
        source: s.source,
        url: s.url.clone(),
    };
    let mut types_urls: Vec<String> = p.cloudformation_url.iter().cloned().collect();
    types_urls.extend(p.china_bundle_urls.iter().cloned());
    CompareOut {
        schema_version: SCHEMA_VERSION,
        run: Run {
            tool_version: p.tool_version.clone(),
            mode: mode(p.live_account_id.is_some()),
            input_kind: None,
            source_region: Some(c.from.clone()),
            target_region: c.to.clone(),
            target_account: None,
            crosses_partition: None,
        },
        sources: Sources {
            fetched_at: p.fetched_at.clone(),
            public: Some(PublicSources {
                services_url: None,
                types_urls,
                products_url: p.products_url.clone(),
            }),
            user_guide_url: None,
            partition_data: None,
            terraform: None,
            live: p.live_account_id.as_ref().map(|a| LiveSources {
                account_id: a.clone(),
                fetched_at: None,
                depth_probes: Vec::new(),
                read_only_access: None,
            }),
            schemas: None,
            data_snapshot: crate::provider::snapshot::path(),
            compared_schemas: match (&p.from_schemas, &p.to_schemas) {
                (Some(a), Some(b)) => Some(ComparedSchemas {
                    types: p.compared_types,
                    from: schema_ref(a),
                    to: schema_ref(b),
                }),
                _ => None,
            },
        },
        summary: c.summary.clone(),
        products,
        resource_types: types
            .into_iter()
            .map(|(product, (state, types))| TypeGroup {
                product,
                state,
                types,
            })
            .collect(),
        config_values: c
            .config_values
            .iter()
            .map(|g| {
                let (t, prop) = g.key.rsplit_once("::").unwrap_or(("", &g.key));
                ConfigOut {
                    resource_type: t.to_string(),
                    property: prop.to_string(),
                    missing: g.missing.clone(),
                }
            })
            .collect(),
        properties: c.properties.clone(),
        warnings: c.warnings.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compare::{CompareProvenance, CompareSummary, ConfigGap, ProductGap, TypeGap};
    use crate::report::tests::{assert_committed_schema, output_schema, schema_errors};

    fn valid<T: schemars::JsonSchema>(json: &str) {
        let schema = output_schema::<T>();
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        let mut errors = Vec::new();
        schema_errors(&v, &schema, &schema, "", &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// Writes `golden` with `UPDATE_GOLDEN=1`, else compares with it.
    fn golden(file: &str, actual: &str) {
        let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, actual).unwrap();
        }
        let expected =
            std::fs::read_to_string(&path).expect("golden file exists; run with UPDATE_GOLDEN=1");
        assert_eq!(actual, expected, "{file}");
    }

    fn sample_plan() -> (Plan, Report) {
        let input = crate::test_inputs::SAMPLE_TEMPLATE;
        let t = crate::reader::parse_text(input).unwrap();
        let report = crate::report::tests::fixed(input);
        let facts = crate::provider::partition::facts("eusc-de-east-1").unwrap();
        (
            crate::plan::build(&report, &t, &facts, Some("eu-central-1")),
            report,
        )
    }

    fn comparison() -> Comparison {
        let product = |name: &str, state, launch: Option<&str>| ProductGap {
            name: name.into(),
            to_state: state,
            to_launch: launch.map(String::from),
        };
        let types = |t: &str, product: Option<&str>, state| TypeGap {
            resource_type: t.into(),
            product: product.map(String::from),
            to_state: state,
        };
        Comparison {
            from: "eu-central-1".into(),
            to: "eusc-de-east-1".into(),
            data_provenance: CompareProvenance {
                tool_version: "test".into(),
                cloudformation_url: Some(crate::provider::capabilities::URL.into()),
                products_url: Some(crate::provider::capabilities::URL.into()),
                china_bundle_urls: vec![],
                fetched_at: "1970-01-01T00:00:00Z".into(),
                live_account_id: None,
                from_schemas: None,
                to_schemas: None,
                compared_types: 0,
            },
            summary: CompareSummary {
                products: 3,
                resource_types: 3,
                config_values: 2,
                properties: 0,
            },
            products: vec![
                product("Amazon Kendra", Some(State::NotExpanding), None),
                product("Amazon Q Business", Some(State::Planned), Some("2027 Q1")),
                product("AWS IoT Core", Some(State::NotExpanding), None),
            ],
            resource_types: vec![
                types(
                    "AWS::Kendra::Index",
                    Some("Amazon Kendra"),
                    Some(State::NotExpanding),
                ),
                types(
                    "AWS::Kendra::DataSource",
                    Some("Amazon Kendra"),
                    Some(State::NotExpanding),
                ),
                types("AWS::Old::Thing", None, None),
            ],
            config_values: vec![ConfigGap {
                key: "AWS::EC2::Instance::InstanceType".into(),
                missing: vec!["p5.48xlarge".into(), "u-6tb1.112xlarge".into()],
            }],
            properties: vec![],
            warnings: vec![crate::compare::CompareWarning::new(
                CompareWarningCode::PropertiesUnchecked,
                "eusc-de-east-1 publishes no CloudFormation schema bundle.".into(),
                Vec::new(),
            )],
        }
    }

    #[test]
    fn a_launch_quarter_from_upstream_prints_no_escape_in_compare() {
        let mut c = comparison();
        c.products[1].to_launch = Some("2027 Q1\u{1b}]0;x\u{7}".into());
        let t = crate::summary::compare_summary(
            &c,
            crate::tui::Style::default(),
            &crate::tui::Run::default(),
        );
        assert!(t.contains("planned 2027 Q1?]0;x?"), "{t}");
        assert!(!t.contains('\u{1b}') && !t.contains('\u{7}'), "{t}");
    }

    #[test]
    fn committed_schema_matches_the_comparison_types() {
        assert_committed_schema::<CompareOut>("compare.schema.json");
    }

    #[test]
    fn json_is_compact_unless_pretty() {
        let c = compare(&comparison());
        let compact = to_json(&c, false);
        assert_eq!(compact.lines().count(), 1);
        assert!(compact.starts_with(r#"{"schema_version":3,"run":{"#));
        assert!(to_json(&c, true).lines().count() > 10);
    }

    #[test]
    fn compare_groups_by_state_and_product() {
        let json = to_json(&compare(&comparison()), true);
        valid::<CompareOut>(&json);
        golden("compare.golden.json", &json);
        let c = compare(&comparison());
        assert_eq!(
            c.products.len(),
            2,
            "not-expanding, and planned for 2027 Q1"
        );
        assert_eq!(c.products[0].names, ["Amazon Kendra", "AWS IoT Core"]);
        // The product-less group sorts first.
        assert_eq!(c.resource_types[0].product, None);
        assert_eq!(c.resource_types[1].types.len(), 2);
        assert_eq!(
            (
                c.config_values[0].resource_type.as_str(),
                c.config_values[0].property.as_str()
            ),
            ("AWS::EC2::Instance", "InstanceType")
        );
        assert!(c.sources.compared_schemas.is_none());
    }

    #[test]
    fn plan_names_each_mechanism_once_and_blocked_resources_have_no_wave() {
        let (p, r) = sample_plan();
        let out = plan(&p, &r);
        let json = to_json(&out, true);
        valid::<PlanOut>(&json);
        golden("sample-plan.golden.json", &json);
        assert!(!out.mechanisms.is_empty());
        for e in &out.resources {
            if let Some(rule) = &e.rule {
                assert!(out.mechanisms.contains_key(rule), "{rule}");
            }
            assert_eq!(
                e.wave.is_none(),
                e.path == MovePath::Blocked,
                "{}",
                e.logical_id
            );
        }
        assert!(out.resources.iter().any(|e| e.path == MovePath::Blocked));
        assert_eq!(out.run.mode, Mode::Public);
        assert_eq!(out.run.input_kind, Some(InputKind::Cloudformation));
    }

    #[test]
    fn a_fallback_is_named_on_the_rule_and_the_resource() {
        let t = crate::reader::parse_text(r#"{"Resources":{"Vm":{"Type":"AWS::EC2::Instance"}}}"#)
            .unwrap();
        let r = crate::report::tests::empty_report("eusc-de-east-1");
        let facts = crate::provider::partition::facts("eusc-de-east-1").unwrap();
        let out = plan(
            &crate::plan::build(&r, &t, &facts, Some("eu-central-1")),
            &r,
        );
        let e = &out.resources[0];
        assert!(e.fallback && e.path == MovePath::Restore, "{e:?}");
        let m = &out.mechanisms[e.rule.as_ref().unwrap()];
        assert!(m.fallback.as_ref().is_some_and(|f| f.via.contains("AMI")));
        let json = to_json(&out, false);
        valid::<PlanOut>(&json);
        assert!(json.contains(r#""fallback":true"#));
    }

    #[test]
    fn compared_schemas_say_how_many_types_both_gave() {
        use crate::provider::schema::SchemaProvenance;
        let mut c = comparison();
        let side = |url: &str| SchemaProvenance {
            source: SchemaSource::Bundle,
            url: Some(url.into()),
            types: 0,
        };
        c.data_provenance.from_schemas = Some(side("a"));
        c.data_provenance.to_schemas = Some(side("b"));
        c.data_provenance.compared_types = 7;
        c.data_provenance.live_account_id = Some("111122223333".into());
        let out = compare(&c);
        let s = out.sources.compared_schemas.as_ref().unwrap();
        assert_eq!((s.types, s.from.url.as_deref()), (7, Some("a")));
        assert_eq!(out.run.mode, Mode::Live);
        valid::<CompareOut>(&to_json(&out, false));
    }

    fn change(id: &str, find: &str) -> RequiredChange {
        let mut c = RequiredChange::new(
            id,
            Tier::Fix,
            Cause::new(CauseType::Hazard, ["arn-partition".to_string()]),
            format!("hardcoded `{find}`"),
            "Build the ARN from the partition instead of the literal.".into(),
            crate::remediation::brief("", ""),
        );
        c.edits = vec![crate::remediation::Edit {
            path: "Properties.Arn".into(),
            find: find.into(),
            replace: Some(crate::remediation::Replacement {
                cloudformation: "arn:${AWS::Partition}:".into(),
                cdk: "arn:${Aws.PARTITION}:".into(),
                terraform: "arn:${data.aws_partition.current.partition}:".into(),
            }),
            within: None,
        }];
        c
    }

    #[test]
    fn equal_decisions_share_a_group_and_a_resource_shares_a_target() {
        let mut other = change("B", "arn:aws:");
        other.change = "Something else.".into();
        let g = groups(
            &[
                change("A", "arn:aws:"),
                change("B", "arn:aws:"),
                change("A", "arn:aws:"),
                other,
            ],
            InputKind::CdkAssembly,
        );
        assert_eq!(g.len(), 2);
        let ids: Vec<&str> = g[0].targets.iter().map(|t| t.logical_id.as_str()).collect();
        assert_eq!(ids, ["A", "B"]);
        assert_eq!(g[0].targets[0].places.len(), 2);
        let place = &g[0].targets[0].places[0];
        assert_eq!(place.replace.as_deref(), Some("arn:${Aws.PARTITION}:"));
        assert!(g[0].targets[0].reason.is_none(), "places say it");
        let tf = groups(&[change("A", "arn:aws:")], InputKind::TerraformPlan);
        assert_eq!(
            tf[0].targets[0].places[0].replace.as_deref(),
            Some("arn:${data.aws_partition.current.partition}:")
        );
    }

    #[test]
    fn findings_keep_evidence_only_when_it_says_something() {
        let r = crate::report::tests::fixed(crate::test_inputs::SAMPLE_TEMPLATE);
        let out = scan(&r);
        for f in &out.findings {
            if let Some(e) = &f.evidence {
                assert!(
                    e.live.is_some()
                        || !matches!(
                            (e.public, f.verdict),
                            (Listed::Available, Verdict::Available)
                                | (Listed::NotAvailable, Verdict::NotAvailable)
                                | (Listed::Unknown, Verdict::CannotAssess)
                        ),
                    "{}",
                    f.logical_id
                );
            }
        }
        // Unfiltered, as with `--all`: plain findings become the inventory.
        assert!(!out.inputs[0].available.is_empty());
        let mut gaps = r.clone();
        crate::report::gaps_only(&mut gaps);
        let out = scan(&gaps);
        assert!(out.inputs[0].available.is_empty() && out.documented_differences.is_empty());
        assert!(!r.documented_differences.is_empty());
    }

    #[test]
    fn several_inputs_keep_their_findings_apart() {
        let r = crate::report::tests::fixed(crate::test_inputs::SAMPLE_TEMPLATE);
        let input = |path: &str| InputScan {
            path: path.into(),
            id_path: path.into(),
            kind: Some(InputKind::Cloudformation),
            scanned: Scanned::Report {
                report: Box::new(r.clone()),
                template: Box::default(),
            },
            fixed: None,
        };
        let inputs = [
            input("a/template.yaml"),
            InputScan {
                path: "app".into(),
                id_path: "app".into(),
                kind: Some(InputKind::CdkAssembly),
                scanned: Scanned::NeedsInput {
                    command: "npx cdk synth".into(),
                },
                fixed: None,
            },
            input("b/template.yaml"),
        ];
        let run = scan(&r).run;
        let one = scan(&r);
        let out = scan_inputs(&inputs, run);
        let statuses: Vec<_> = out.inputs.iter().map(|i| i.status).collect();
        assert_eq!(
            statuses,
            [
                InputStatus::Scanned,
                InputStatus::NeedsInput,
                InputStatus::Scanned
            ]
        );
        assert_eq!(out.inputs[1].command.as_deref(), Some("npx cdk synth"));
        // The same decisions, each with a target per scanned input.
        assert_eq!(out.required_changes.len(), one.required_changes.len());
        for (g, o) in out.required_changes.iter().zip(&one.required_changes) {
            assert_eq!(g.targets.len(), 2 * o.targets.len(), "{}", g.change);
        }
        let targets: Vec<&Target> = out
            .required_changes
            .iter()
            .flat_map(|g| &g.targets)
            .collect();
        assert!(targets.iter().all(|t| matches!(t.input, Some(0 | 2))));
        // Ids are unique across inputs, and a rescan gives the same ones.
        let mut ids: Vec<&str> = targets.iter().filter_map(|t| t.id.as_deref()).collect();
        assert_eq!(ids.len(), targets.len());
        assert!(ids.iter().all(|i| i.len() == 11 && i.starts_with("PF-")));
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), targets.len());
        let again = scan_inputs(&inputs, scan(&r).run);
        assert_eq!(again.required_changes, out.required_changes);
        assert_eq!(out.summary.fixes, 2 * one.summary.fixes);
        assert_eq!(out.findings.len(), 2 * one.findings.len());
        // A warning both inputs have is about the run.
        assert!(out.warnings.iter().all(|w| w.input.is_none()));
        assert_eq!(out.warnings.len(), one.warnings.len());
    }

    #[test]
    fn accepted_changes_leave_the_outcome_and_unknown_ids_are_returned() {
        let r = crate::report::tests::fixed(crate::test_inputs::SAMPLE_TEMPLATE);
        let base = scan(&r);
        assert!(base.outcome.blocker && base.outcome.hazard);
        let ids_of = |pick: &dyn Fn(CauseType) -> bool| -> std::collections::BTreeSet<String> {
            base.required_changes
                .iter()
                .filter(|g| pick(g.cause.kind))
                .flat_map(|g| g.targets.iter().filter_map(|t| t.id.clone()))
                .collect()
        };
        let hazards = |k| {
            matches!(
                k,
                CauseType::Hazard | CauseType::Environment | CauseType::Dependency
            )
        };
        let mut s = base.clone();
        let mut ids = ids_of(&hazards);
        ids.insert("PF-00000000".into());
        assert_eq!(accept(&mut s, &ids), ["PF-00000000"]);
        assert!(s.outcome.blocker && !s.outcome.hazard);
        assert_eq!(s.outcome.disputed, base.outcome.disputed);
        let marked = s
            .required_changes
            .iter()
            .flat_map(|g| &g.targets)
            .filter(|t| t.accepted)
            .count();
        assert_eq!(marked, ids.len() - 1);
        let mut all = base.clone();
        assert!(accept(&mut all, &ids_of(&|_| true)).is_empty());
        assert!(!all.outcome.blocker && !all.outcome.hazard);
        // Nothing accepted: the outcome is the scan's.
        let mut none = base.clone();
        accept(&mut none, &["PF-12345678".to_string()].into());
        assert_eq!(none.outcome, base.outcome);
    }

    const ARN_LITERAL: &str = "arn:aws:iam::444455556666:role/Remote";

    /// A function whose environment variable holds `value`.
    fn function_with(value: serde_json::Value) -> String {
        serde_json::json!({"Resources": {"Fn": {"Type": "AWS::Lambda::Function", "Properties": {
            "Runtime": "nodejs20.x", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["R", "Arn"]}, "Code": {"ZipFile": "x"},
            "Environment": {"Variables": {"REMOTE_ROLE_ARN": value}}}}}})
        .to_string()
    }

    /// The (id, legacy id, place paths) of the target of `cause` in the template's scan.
    fn target_of(template: &str, cause: &str) -> (String, Option<String>, Vec<String>) {
        let s = scan(&crate::report::tests::fixed(template));
        let t = s
            .required_changes
            .iter()
            .filter(|g| g.cause.ids.join(",") == cause)
            .flat_map(|g| &g.targets)
            .next()
            .unwrap_or_else(|| panic!("no {cause} finding"));
        let paths = t.places.iter().map(|p| p.path.clone()).collect();
        (t.id.clone().unwrap(), t.legacy_id.clone(), paths)
    }

    fn plain_target(paths: &[&str]) -> Target {
        Target {
            input: None,
            id: None,
            legacy_id: None,
            accepted: false,
            logical_id: "Fn".into(),
            cdk_path: None,
            resource_type: None,
            roadmap: None,
            reason: None,
            places: paths
                .iter()
                .map(|p| Place {
                    path: (*p).into(),
                    find: None,
                    replace: None,
                    within: None,
                    line: None,
                })
                .collect(),
            location: None,
        }
    }

    #[test]
    fn id_paths_are_cut_at_the_first_intrinsic_function_key() {
        for (path, want) in [
            ("Properties.A.B", "Properties.A.B"),
            ("Properties.A.Fn::Join[1][2]", "Properties.A"),
            ("Properties.A.Fn::Sub", "Properties.A"),
            ("Properties.A.Fn::If[1].Fn::Join[1][0]", "Properties.A"),
            ("Properties.A[0].Ref", "Properties.A[0]"),
            ("Properties.A.Fn::Select[1].Fn::Split[1]", "Properties.A"),
            ("Fn::Sub", ""),
            // Not intrinsic functions: policy conditions and keys that only look like one.
            (
                "Properties.P.Statement[0].Condition.StringEquals.kms:ViaService",
                "Properties.P.Statement[0].Condition.StringEquals.kms:ViaService",
            ),
            ("Properties.Fn::Other", "Properties.Fn::Other"),
            ("Properties.Reference.Joint", "Properties.Reference.Joint"),
            ("values.tags.Ref_x", "values.tags.Ref_x"),
            // A key named exactly like an intrinsic is cut too, in a plan as well.
            ("values.tags.Ref", "values.tags"),
            ("values.tags.Fn::Join[0]", "values.tags"),
        ] {
            assert_eq!(id_path(path), want, "{path}");
        }
    }

    #[test]
    fn ids_of_paths_without_an_intrinsic_function_are_the_ones_of_before() {
        let hazard = Cause::new(CauseType::Hazard, ["account-id".to_string()]);
        let availability = Cause::new(CauseType::Availability, []);
        let cases = [
            (
                &hazard,
                &["Properties.Environment.Variables.REMOTE_ROLE_ARN"][..],
                "PF-fc73d19a",
            ),
            (
                &hazard,
                &[
                    "Properties.Role",
                    "Properties.Environment.Variables.A",
                    "Properties.Role",
                ],
                "PF-cb5f75dc",
            ),
            (
                &availability,
                &["Properties.Policy.Condition.StringEquals[0].kms:ViaService"],
                "PF-39a664f8",
            ),
        ];
        for (cause, paths, want) in cases {
            let t = plain_target(paths);
            for cut in [false, true] {
                let got = finding_id("app/stack.template.json", "eusc-de-east-1", cause, &t, cut);
                assert_eq!(got, want, "{paths:?} cut={cut}");
            }
        }
    }

    #[test]
    fn an_intrinsic_function_in_a_path_changes_only_the_legacy_id() {
        let hazard = Cause::new(CauseType::Hazard, ["account-id".to_string()]);
        let plain = plain_target(&["Properties.Environment.Variables.REMOTE_ROLE_ARN"]);
        let joined =
            plain_target(&["Properties.Environment.Variables.REMOTE_ROLE_ARN.Fn::Join[1][2]"]);
        let f = |t: &Target, cut| finding_id("a.json", "eusc-de-east-1", &hazard, t, cut);
        assert_eq!(f(&plain, true), f(&joined, true));
        assert_eq!(f(&plain, false), f(&plain, true));
        assert_ne!(f(&plain, false), f(&joined, false));
        assert_eq!(f(&joined, false), "PF-c767a266");
        // Siblings in one value count once.
        let two = plain_target(&["Properties.A.Fn::Join[1][0]", "Properties.A.Fn::Join[1][2]"]);
        assert_eq!(f(&two, true), f(&plain_target(&["Properties.A"]), true));
    }

    #[test]
    fn a_plan_path_that_holds_an_intrinsic_key_has_the_id_of_its_parent() {
        let hazard = Cause::new(CauseType::Hazard, ["account-id".to_string()]);
        let f = |paths: &[&str], cut| {
            finding_id(
                "p.json",
                "eusc-de-east-1",
                &hazard,
                &plain_target(paths),
                cut,
            )
        };
        // The id of a finding whose path holds an intrinsic is the one of the path
        // before it; the id the path had before the cut is the old one.
        assert_eq!(
            f(
                &["values.policy.Statement[0].Resource.Fn::Join[1][0]"],
                true
            ),
            f(&["values.policy.Statement[0].Resource"], true)
        );
        assert_eq!(f(&["values.tags.Ref"], true), f(&["values.tags"], true));
        assert_ne!(
            f(&["values.tags.Ref"], false),
            f(&["values.tags.Ref"], true)
        );
    }

    #[test]
    fn a_fix_in_the_same_string_keeps_the_id_of_the_account_finding() {
        let before = target_of(&function_with(serde_json::json!(ARN_LITERAL)), "account-id");
        assert_eq!(before.1, None);
        let join = serde_json::json!({"Fn::Join": ["", ["arn:", {"Ref": "AWS::Partition"}, ":iam::444455556666:role/Remote"]]});
        let sub =
            serde_json::json!({"Fn::Sub": "arn:${AWS::Partition}:iam::444455556666:role/Remote"});
        for (after_value, suffix) in [(join, ".Fn::Join[1][2]"), (sub, ".Fn::Sub")] {
            let after = target_of(&function_with(after_value), "account-id");
            assert_eq!(
                after.2,
                [format!(
                    "Properties.Environment.Variables.REMOTE_ROLE_ARN{suffix}"
                )]
            );
            assert_eq!(after.0, before.0, "the id stays");
            // Before the cut, this id was the finding's: the path gained a suffix.
            let legacy = after.1.expect("the old id differs, so it is kept");
            assert_ne!(legacy, before.0);
        }
    }

    #[test]
    fn a_cdk_fix_keeps_the_id_of_the_finding_it_did_not_resolve() {
        // The scan of the compiled app before the partition fix and after it, re-synthesized:
        // the string became an Fn::Join and its account id moved to `Fn::Join[1][2]`.
        let before = target_of(
            &function_with(serde_json::json!(ARN_LITERAL)),
            "arn-partition",
        );
        let account = target_of(&function_with(serde_json::json!(ARN_LITERAL)), "account-id");
        let fixed = function_with(serde_json::json!({"Fn::Join": ["", [
            "arn:", {"Ref": "AWS::Partition"}, ":iam::444455556666:role/Remote"]]}));
        let ts = scan(&crate::report::tests::fixed(&fixed));
        assert!(
            ts.required_changes
                .iter()
                .all(|g| g.cause.ids.join(",") != "arn-partition")
        );
        assert_eq!(target_of(&fixed, "account-id").0, account.0);
        assert_ne!(before.0, account.0);
    }

    #[test]
    fn an_old_register_still_accepts_the_finding() {
        let fixed = function_with(
            serde_json::json!({"Fn::Sub": "arn:${AWS::Partition}:iam::444455556666:role/Remote"}),
        );
        let (id, legacy, _) = target_of(&fixed, "account-id");
        let legacy = legacy.unwrap();
        for named in [&legacy, &id] {
            let mut s = scan(&crate::report::tests::fixed(&fixed));
            let ids: std::collections::BTreeSet<String> = [named.clone()].into();
            assert!(accept(&mut s, &ids).is_empty(), "{named} is known");
            let accepted: Vec<_> = s
                .required_changes
                .iter()
                .flat_map(|g| &g.targets)
                .filter(|t| t.accepted)
                .collect();
            assert_eq!(accepted.len(), 1);
            assert_eq!(accepted[0].id.as_deref(), Some(id.as_str()));
        }
        let mut s = scan(&crate::report::tests::fixed(&fixed));
        let ids: std::collections::BTreeSet<String> = ["PF-00000000".to_string()].into();
        assert_eq!(accept(&mut s, &ids), ["PF-00000000"]);
        // A target whose id never changed has no legacy id.
        let plain = target_of(&function_with(serde_json::json!(ARN_LITERAL)), "account-id");
        assert_eq!(plain.1, None);
    }

    #[test]
    fn id_paths_do_not_depend_on_where_the_scan_runs() {
        let base = std::env::temp_dir().join(format!("preflight-cli-ids-{}", std::process::id()));
        for d in ["x/app", "y/app", "repo/a"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        for f in ["x/app/t.yaml", "y/app/t.yaml", "repo/a/t.yaml"] {
            std::fs::write(base.join(f), "").unwrap();
        }
        let s = |p: &str| base.join(p).display().to_string();
        let ids = |inputs: &[&str], roots: &[&str]| {
            let inputs: Vec<String> = inputs.iter().map(|p| s(p)).collect();
            let roots: Vec<String> = roots.iter().map(|p| s(p)).collect();
            id_paths(inputs.iter().map(String::as_str), &roots)
        };
        // A directory root, its file named directly, and a root above it agree.
        assert_eq!(ids(&["repo/a/t.yaml"], &["repo"]), ["a/t.yaml"]);
        assert_eq!(ids(&["repo/a/t.yaml"], &["repo/a/t.yaml"]), ["t.yaml"]);
        assert_eq!(ids(&["repo/a/t.yaml"], &["repo/a"]), ["t.yaml"]);
        // Two roots with the same layout and name stay apart.
        assert_eq!(
            ids(&["x/app/t.yaml", "y/app/t.yaml"], &["x/app", "y/app"]),
            ["x/app/t.yaml", "y/app/t.yaml"]
        );
        // Files side by side, from any checkout name, hash as their names.
        assert_eq!(
            ids(
                &["x/app/t.yaml", "repo/a/t.yaml"],
                &["x/app/t.yaml", "repo/a/t.yaml"]
            ),
            ["x/app/t.yaml", "repo/a/t.yaml"]
        );
        std::fs::write(base.join("repo/a/u.yaml"), "").unwrap();
        assert_eq!(
            ids(
                &["repo/a/t.yaml", "repo/a/u.yaml"],
                &["repo/a/t.yaml", "repo/a/u.yaml"]
            ),
            ["t.yaml", "u.yaml"]
        );
        // Another root, such as a plan written to a temporary directory, leaves the ids
        // of the inputs under the first root as they are.
        std::fs::create_dir_all(base.join("tmp/x1")).unwrap();
        std::fs::write(base.join("tmp/x1/plan.json"), "").unwrap();
        assert_eq!(
            ids(
                &["repo/a/t.yaml", "tmp/x1/plan.json"],
                &["repo", "tmp/x1/plan.json"]
            ),
            ["a/t.yaml", "plan.json"]
        );
        assert_eq!(id_paths(["-"], &["-".to_string()]), ["-"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn accepting_every_blocker_of_an_input_unblocks_its_verdict() {
        let r = crate::report::tests::fixed(crate::test_inputs::SAMPLE_TEMPLATE);
        let mut s = scan(&r);
        assert_eq!(s.inputs[0].verdict, Some(InputVerdict::Blocked));
        let blocking: std::collections::BTreeSet<String> = s
            .required_changes
            .iter()
            .filter(|g| blocks(g.cause.kind))
            .flat_map(|g| g.targets.iter().filter_map(|t| t.id.clone()))
            .collect();
        accept(&mut s, &blocking);
        assert_eq!(s.inputs[0].verdict, Some(InputVerdict::ReadyAfterChanges));
        assert!(!s.outcome.blocker);
    }

    #[test]
    fn finding_ids_are_read_from_any_text() {
        let text = "| PF-0a1b2c3d | accepted |\n- PF-ffffffff: owner decided\nPF-12345 PF-0A1B2C3D xPF-11111111";
        let ids: Vec<String> = finding_ids(text).into_iter().collect();
        assert_eq!(ids, ["PF-0a1b2c3d", "PF-ffffffff"]);
    }

    #[test]
    fn a_gap_register_accepts_only_its_accepted_sections() {
        let text = "# Gaps\n## Decisions needed\n### 1. hazard · PF-11111111\n## Accepted\n### 2. availability · PF-22222222\n#### note PF-33333333\n## Verify\n- PF-44444444\n";
        let ids: Vec<String> = finding_ids(text).into_iter().collect();
        assert_eq!(ids, ["PF-22222222", "PF-33333333"]);
        // Nothing accepted yet, or under another heading: nothing counts.
        assert!(finding_ids("# Gaps\n## Decisions needed\n- PF-11111111\n").is_empty());
        assert!(finding_ids("## Not accepted\n- PF-11111111\n").is_empty());
    }

    #[test]
    fn depth_paths_start_where_hazard_paths_do() {
        assert_eq!(
            property_path("AWS::EC2::Instance", "InstanceType"),
            "Properties.InstanceType"
        );
        assert_eq!(
            property_path("AWS::EC2::Instance", "Properties.X"),
            "Properties.X"
        );
        assert_eq!(
            property_path("aws_instance", "instance_type"),
            "values.instance_type"
        );
        assert_eq!(property_path("aws_instance", "values.ami"), "values.ami");
    }
}
