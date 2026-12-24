//! The parsed input model shared by all stages. Only the readers know the input format.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SourceFormat {
    #[default]
    Cloudformation,
    TerraformPlan,
}

/// What produced the input; decides which replacement expression applies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum InputKind {
    /// A CDK cloud assembly, or a template CDK synthesized: edits go to the CDK source.
    CdkAssembly,
    #[default]
    Cloudformation,
    /// An AWS SAM template.
    Sam,
    TerraformPlan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Cfn,
    /// A resource of the hashicorp/aws provider.
    TfAws,
    /// A resource of the hashicorp/awscc provider (Cloud Control, one CFN type each).
    TfAwscc,
}

/// Where the input was synthesized (CDK) or planned (Terraform). Values written for
/// this environment are not hardcoded by hand; they change when the input is
/// produced for the target instead.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct DeployEnv {
    pub region: Option<String>,
    pub account: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resource {
    /// CFN logical id, or the Terraform resource address.
    pub logical_id: String,
    pub resource_type: String,
    /// CFN `Properties` or Terraform planned values; `Value::Null` when absent.
    pub properties: Value,
    pub origin: Origin,
    pub env: Option<DeployEnv>,
    /// The construct path CDK writes into `Metadata`, so the source can be found.
    pub cdk_path: Option<String>,
    /// An AWS SAM resource as the CloudFormation resource it deploys as: its type and
    /// the properties SAM passes through unchanged.
    pub deployed: Option<Box<(String, Value)>>,
}

impl Resource {
    /// The CloudFormation type that is deployed: the SAM resource's base type, or
    /// the resource's own type.
    pub fn deployed_type(&self) -> &str {
        self.deployed.as_ref().map_or(&self.resource_type, |d| &d.0)
    }

    /// The properties the deployed type receives.
    pub fn deployed_properties(&self) -> &Value {
        self.deployed.as_ref().map_or(&self.properties, |d| &d.1)
    }
}

/// A Terraform resource of a provider other than aws or awscc.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct OutOfScope {
    pub address: String,
    pub resource_type: String,
    pub provider: String,
}

/// The source that decided a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DecidedBy {
    /// The public availability data: the Builder Center capabilities API and the AWS
    /// Knowledge MCP server, or the AWS China sources.
    Public,
    /// A read-only call to the target account.
    Live,
    /// A difference on the user guide of the target's partition.
    Guide,
    /// The target's CloudFormation resource schema.
    Schema,
    /// A rule of the bundled rules database with a quoted AWS source.
    Rule,
    /// The scanner itself, from the input and the bundled partition data.
    Scanner,
}

/// `resource_type` of a CloudFormation output in [`Template::outputs`].
pub const OUTPUT_TYPE: &str = "Output";
/// `resource_type` of an AWS SAM `Globals` section in [`Template::outputs`], keyed
/// `Globals/<section>`.
pub const GLOBALS_TYPE: &str = "Globals";

/// Keyed by logical id; `BTreeMap` keeps iteration order deterministic.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Template {
    pub resources: BTreeMap<String, Resource>,
    /// CloudFormation outputs, keyed `Outputs/<name>`, with the value as `properties`;
    /// also AWS SAM `Globals` sections, keyed `Globals/<section>`. Both are scanned for
    /// hardcoded values only.
    pub outputs: BTreeMap<String, Resource>,
    pub format: SourceFormat,
    pub out_of_scope: Vec<OutOfScope>,
    /// Terraform only: every string written as a constant in the configuration. A
    /// literal found here was typed by hand, even when the plan's environment matches.
    pub constants: std::collections::BTreeSet<String>,
    /// Terraform only: the partition the plan was made in, from an `aws_partition` data
    /// source the plan read. It tells the planning partition's resolved ARNs and hosts
    /// from typed ones when no Region is known (a provider Region from `local.*` and an
    /// aws provider below 6, which writes no Region into resources).
    pub plan_partition: Option<String>,
    /// Transforms that rewrite resources at deployment, from `Transform` and from
    /// `Fn::Transform` in resource properties; SAM and language extensions excluded.
    pub macros: Vec<String>,
    /// CloudFormation parameters of an `AWS::SSM::Parameter::Value<...>` type whose
    /// default is an AWS public parameter (`/aws/service/...`): name to path.
    pub ssm_defaults: BTreeMap<String, String>,
    /// CloudFormation `DependsOn`, and Terraform references, by logical id or address.
    pub depends_on: BTreeMap<String, Vec<String>>,
    /// Terraform: the arguments the configuration sets, by resource address. The plan
    /// also lists computed and unset attributes, which no check should read as set.
    pub configured: BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Terraform: the addresses the plan does not create (no-op or update; delete and
    /// forget leave no planned resource), whose planned values come from the state.
    pub existing: std::collections::BTreeSet<String>,
    /// Terraform: the values the state holds for each address in `existing`, before
    /// the plan's change.
    pub before: BTreeMap<String, Value>,
    /// Terraform: the accounts typed into root variables, by resource address and the
    /// argument whose expression references the variable. Typed by hand, like
    /// `constants`, even when the plan's environment account matches.
    pub variable_accounts: BTreeMap<String, BTreeMap<String, std::collections::BTreeSet<String>>>,
    /// CloudFormation export names to the output that exports them
    /// (`<stack>/Outputs/<name>` in a CDK assembly).
    pub exports: BTreeMap<String, String>,
    /// Read from a CDK cloud assembly.
    pub assembly: bool,
    /// The template declares the AWS SAM transform.
    pub sam: bool,
    /// The file each stack was read from, keyed by the stack's id prefix (`""` for a
    /// single template, `<stack>` or `<stack>/<nested>` in a CDK assembly), so a
    /// finding can name the file and line.
    pub sources: BTreeMap<String, String>,
    /// Terraform: each module call's `source`, keyed by module address
    /// (`module.a`, `module.a.module.b`).
    pub module_sources: BTreeMap<String, String>,
}

impl Template {
    /// The properties a rule reads as not set (`Rule::matches_unset`): for a Terraform
    /// resource the state holds, the attributes with a single value that the
    /// configuration does not set. Its planned values also carry what the provider
    /// computed, such as the name `bucket_prefix` generated, which a first apply leaves
    /// unknown. Provider defaults, which a first apply knows too, still compare as
    /// values, and blocks stay, since the configuration does not list `dynamic` blocks.
    pub fn unset(&self, r: &Resource) -> std::collections::BTreeSet<String> {
        let (true, Some(set), None) = (
            self.existing.contains(&r.logical_id),
            self.configured.get(&r.logical_id),
            r.deployed.as_ref(),
        ) else {
            return Default::default();
        };
        r.properties
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, v)| !set.contains(*k) && !v.is_array() && !v.is_object())
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn kind(&self) -> InputKind {
        // A single template that carries CDK metadata (a synthesized AWS Solutions
        // template, say) is edited as CloudFormation: only a cloud assembly is CDK input.
        match self.format {
            SourceFormat::TerraformPlan => InputKind::TerraformPlan,
            SourceFormat::Cloudformation if self.assembly => InputKind::CdkAssembly,
            SourceFormat::Cloudformation if self.sam => InputKind::Sam,
            SourceFormat::Cloudformation => InputKind::Cloudformation,
        }
    }

    /// The distinct environments the input was produced for.
    pub fn envs(&self) -> Vec<DeployEnv> {
        let set: std::collections::BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|r| r.env.clone())
            .collect();
        set.into_iter().collect()
    }
}
