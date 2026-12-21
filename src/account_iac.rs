//! `discover`: the IaC of an AWS account, for accounts whose resources were never written
//! as code or whose code is lost. It reads the template of every deployed CloudFormation
//! stack, and has the CloudFormation IaC generator write templates for the resources no
//! stack manages. The templates go to a directory that `scan` then reads.
//!
//! Reading stacks is read-only. The IaC generator needs three calls that change
//! CloudFormation's own records, never a resource: `StartResourceScan`,
//! `CreateGeneratedTemplate` and `DeleteGeneratedTemplate`. They are the only ones besides
//! List, Describe and Get calls (`only_these_calls_change_anything`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::error::{Result, ScanError};
use crate::provider::aws_call::{Call, xml_first};
use crate::services::{Service, service};

/// The calls `discover` makes that write: CloudFormation records of the scan and of the
/// generated templates, which it deletes again.
#[cfg(test)]
const WRITES: &[&str] = &[
    "StartResourceScan",
    "CreateGeneratedTemplate",
    "DeleteGeneratedTemplate",
];
/// Resources per generated template. The IaC generator models up to 500, but a template
/// must stay under 1 MB, which a few hundred resources with policies exceed.
const PER_TEMPLATE: usize = 100;
/// Generated templates in progress at once; CloudFormation allows five per account,
/// and a template being deleted counts.
const CONCURRENT: usize = 4;
/// `ListResourceScanRelatedResources` takes at most this many resources.
const PER_RELATED_CALL: usize = 100;
/// A scan is reused while it is younger than this; CloudFormation keeps one 30 days.
const SCAN_REUSE: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone)]
pub struct Options {
    pub out: PathBuf,
    /// Only resources with this tag key, and value where given, and the resources the
    /// IaC generator relates to them.
    pub tag: Option<(String, Option<String>)>,
    /// Resources whose tag of this key has the same value form one workload.
    pub group_by: Option<String>,
    /// How long to wait for the scan and each template.
    pub wait: Duration,
    /// Time between status polls.
    pub poll: Duration,
}

/// The version of the `discovery.json` layout, `schema/discovery.schema.json`.
pub const SCHEMA_VERSION: u32 = 1;

/// What `discover` wrote, as `discovery.json` in the output directory.
#[derive(Debug, Default, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Discovery {
    pub schema_version: u32,
    pub tool_version: String,
    pub account: String,
    pub region: String,
    /// Why the run stopped, when it did not complete; the rest holds what was written
    /// until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Steps that fell back or were skipped, such as a lookup the role is denied.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Templates of deployed stacks, as their files under the output directory.
    pub stacks: Vec<StackFile>,
    /// Stacks whose template could not be read, with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stacks_unread: Vec<Unread>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_scan: Option<ResourceScan>,
    /// One template per workload for the resources no stack manages, under
    /// `workloads/`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<WorkloadFile>,
    /// Resources or batches the IaC generator could not model, with the reason; they are
    /// in no template.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_generated: Vec<Unread>,
    /// Properties the templates cannot carry as read, by logical id: write-only values
    /// such as passwords and Lambda code, which became parameters or were left out.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub write_only: BTreeMap<String, Vec<WriteOnly>>,
    /// Resources in the account that no template covers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<crate::coverage::Coverage>,
    /// The CDK app with one stack per template, under `cdk/`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdk: Option<crate::cdk_app::CdkApp>,
    /// Identifier values of every resource the scan found, for the coverage check.
    #[serde(skip)]
    pub scanned_ids: BTreeSet<String>,
    /// IDs of the hosted zones the scan found.
    #[serde(skip)]
    pub hosted_zones: Vec<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct WorkloadFile {
    pub name: String,
    pub file: String,
    pub resources: usize,
    /// The template of resources more than one workload uses, which the others import.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// References wired from literal IDs to `Ref` or `Fn::ImportValue`.
    #[serde(skip_serializing_if = "is_zero")]
    pub wired: usize,
    /// Workloads it imports from, which deploy first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct StackFile {
    pub stack: String,
    pub file: String,
    /// Set for a nested stack: the stack that creates it, whose template also names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// A stack set deployed it (its name starts with `StackSet-`): change the stack set
    /// in its administrator account, not the stack, such as a landing zone's baseline.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stack_set: bool,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Unread {
    pub stack: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ResourceScan {
    pub id: String,
    /// Whether this run started the scan, or used one at most a day old.
    pub reused: bool,
    /// Resources the scan found, of the types the IaC generator supports.
    pub resources: usize,
    /// Of those, the resources a stack already manages, and the stacks themselves; their
    /// stack templates cover them.
    pub managed_by_stack: usize,
    /// Resources AWS provides or creates itself, which no template creates, such as
    /// service-linked roles and service defaults, by type and name. Left out.
    pub aws_managed: Vec<String>,
    /// Resources the scan lists twice under different types, such as an Aurora cluster
    /// also as an Amazon Neptune cluster, by the type left out and identifier.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub duplicates: Vec<String>,
    /// Resources of another Region that the scan of this one lists: global resources,
    /// such as IAM roles, that a stack in another Region manages, and S3 buckets in
    /// another Region, by type, name and why. Left out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_regions: Vec<String>,
    /// The resources the templates include: unmanaged ones matching the tag, and the
    /// resources the IaC generator relates to them.
    pub included: usize,
}

/// One generated template: its resources and parameters, and what failed.
#[derive(Debug, Default)]
struct Batch {
    units: Vec<crate::workloads::Unit>,
    parameters: serde_json::Map<String, serde_json::Value>,
    failed: Vec<Unread>,
    write_only: BTreeMap<String, Vec<WriteOnly>>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct WriteOnly {
    /// `MUTUALLY_EXCLUSIVE_PROPERTIES`, `MUTUALLY_EXCLUSIVE_TYPES` or `UNSUPPORTED_PROPERTIES`.
    pub kind: String,
    pub property: String,
    pub required: bool,
}

/// One scanned resource: its type and identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Resource {
    kind: String,
    id: Vec<(String, String)>,
}

/// Runs `discover` against the account `caller` reads.
pub fn run(caller: &(impl Call + Sync), o: &Options, d: &mut Discovery) -> Result<()> {
    prepare_dir(&o.out)?;
    let cfn = service("cloudformation");
    crate::tui::phase("reading the templates of deployed stacks");
    read_stacks(caller, cfn, o, d)?;
    generate(caller, cfn, o, d)
}

impl Discovery {
    pub fn new(account: &str, region: &str) -> Self {
        Discovery {
            schema_version: SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").into(),
            account: account.into(),
            region: region.into(),
            ..Discovery::default()
        }
    }
}

/// Writes `discovery.json` into the output directory.
pub fn save(d: &Discovery, out: &Path) -> Result<()> {
    let json = serde_json::to_string_pretty(d).expect("serializable");
    write(&out.join("discovery.json"), &json)
}

fn prepare_dir(out: &Path) -> Result<()> {
    if out.exists()
        && std::fs::read_dir(out)
            .map_err(|e| ScanError::Input(format!("{}: {e}", out.display())))?
            .next()
            .is_some()
    {
        return Err(ScanError::Input(format!(
            "{} is not empty; discover writes into a new or empty directory",
            out.display()
        )));
    }
    std::fs::create_dir_all(out)
        .map_err(|e| ScanError::Input(format!("cannot create {}: {e}", out.display())))
}

fn write(p: &Path, text: &str) -> Result<()> {
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| ScanError::Input(format!("cannot create {}: {e}", dir.display())))?;
    }
    std::fs::write(p, text)
        .map_err(|e| ScanError::Input(format!("cannot write {}: {e}", p.display())))
}

/// Every stack with its template under `stacks/`; with a tag filter, every stack that
/// carries the tag itself or manages a resource with it, by the
/// `aws:cloudformation:stack-name` tag CloudFormation adds to the resources it creates.
fn read_stacks(caller: &impl Call, cfn: &Service, o: &Options, d: &mut Discovery) -> Result<()> {
    let mut taken = BTreeSet::new();
    let owning = match &o.tag {
        Some(tag) => match crate::coverage::stacks_of_tagged(caller, tag) {
            Ok(s) => s,
            Err(e) => {
                d.notes.push(format!(
                    "stacks were selected by their own tag only, because the Tagging API failed: {e}"
                ));
                BTreeSet::new()
            }
        },
        None => BTreeSet::new(),
    };
    for stack in pages(caller, cfn, "DescribeStacks", &[], "Stacks")? {
        let name = xml_first(&stack, "StackName").unwrap_or_default();
        let status = xml_first(&stack, "StackStatus").unwrap_or_default();
        // A stack whose deletion failed still manages the resources it kept.
        if matches!(
            status.as_str(),
            "REVIEW_IN_PROGRESS" | "DELETE_IN_PROGRESS" | "DELETE_COMPLETE"
        ) {
            continue;
        }
        if let Some((key, value)) = &o.tag {
            let tagged = blocks(&stack, "member").iter().any(|t| {
                xml_first(t, "Key").as_deref() == Some(key)
                    && value
                        .as_ref()
                        .is_none_or(|v| xml_first(t, "Value").as_deref() == Some(v))
            });
            if !tagged && !owning.contains(&name) {
                continue;
            }
        }
        let parent = xml_first(&stack, "ParentId").map(|p| stack_name_of(&p));
        let got = caller
            .call(
                cfn,
                "GetTemplate",
                "POST",
                "/",
                &[("StackName", &name), ("TemplateStage", "Original")],
            )
            .body("GetTemplate")
            .and_then(|b| {
                xml_first(&b, "TemplateBody")
                    .ok_or_else(|| ScanError::DataSource("GetTemplate: no TemplateBody".into()))
            });
        match got {
            Ok(body) => {
                let ext = if body.trim_start().starts_with('{') {
                    "json"
                } else {
                    "yaml"
                };
                let file = format!("stacks/{}.{ext}", unique(&file_name(&name), &mut taken));
                write(&o.out.join(&file), &body)?;
                d.stacks.push(StackFile {
                    stack_set: name.starts_with("StackSet-"),
                    stack: name,
                    file,
                    parent,
                });
            }
            Err(e) => d.stacks_unread.push(Unread {
                stack: name,
                reason: e.to_string(),
            }),
        }
    }
    Ok(())
}

/// The name in a stack ARN `arn:...:stack/<name>/<id>`.
fn stack_name_of(arn: &str) -> String {
    arn.split('/').nth(1).unwrap_or(arn).to_string()
}

/// Scans the account, or reuses a recent scan, and generates templates of up to
/// 100 unmanaged resources each.
fn generate(
    caller: &(impl Call + Sync),
    cfn: &Service,
    o: &Options,
    d: &mut Discovery,
) -> Result<()> {
    let (scan_id, reused) = scan(caller, cfn, o)?;
    crate::tui::phase("listing the scanned resources");
    let mut params: Vec<(&str, &str)> = vec![("ResourceScanId", &scan_id)];
    if let Some((k, v)) = &o.tag {
        params.push(("TagKey", k));
        if let Some(v) = v {
            params.push(("TagValue", v));
        }
    }
    let all = pages(
        caller,
        cfn,
        "ListResourceScanResources",
        &[("ResourceScanId", &scan_id)],
        "Resources",
    )?;
    let selected = if o.tag.is_some() {
        pages(
            caller,
            cfn,
            "ListResourceScanResources",
            &params,
            "Resources",
        )?
    } else {
        all.clone()
    };
    // A stack is covered by its own template: under `stacks/`, among the stacks that
    // could not be read, or left out by `--tag`. No template creates a stack without it.
    let managed = all
        .iter()
        .filter(|r| managed_by_stack(r) || is_stack(r))
        .count();
    // The hosted zones of the selection, for their record sets.
    for r in &selected {
        let res = resource(r);
        if res.kind == "AWS::Route53::HostedZone"
            && let Some((_, id)) = res.id.first()
        {
            d.hosted_zones.push(id.clone());
        }
    }
    let mut rds_ids = BTreeSet::new();
    for r in &all {
        let res = resource(r);
        if res.kind.starts_with("AWS::RDS::") {
            rds_ids.extend(res.id.iter().map(|(_, v)| v.clone()));
        }
        let ids: Vec<String> = res.id.into_iter().map(|(_, v)| v).collect();
        d.scanned_ids
            .extend(crate::workloads::distinctive(&ids).cloned());
    }
    let mut aws_managed = Vec::new();
    // In the order found, each batch of resources followed by the resources related to
    // it, so related resources tend to share a template and keep their references.
    let mut seen = BTreeSet::new();
    let mut keep = |r: &str, into: &mut Vec<Resource>| {
        if managed_by_stack(r) || is_stack(r) {
            return;
        }
        let res = resource(r);
        match aws_owned(&res) {
            Some(name) => aws_managed.push(name),
            None if seen.insert(res.clone()) => into.push(res),
            None => {}
        }
    };
    let mut roots = Vec::new();
    for r in &selected {
        keep(r, &mut roots);
    }
    crate::tui::phase("adding related resources");
    let mut included = Vec::new();
    for chunk in roots.chunks(PER_RELATED_CALL) {
        included.extend_from_slice(chunk);
        let mut p: Vec<(String, String)> = vec![("ResourceScanId".into(), scan_id.clone())];
        p.extend(resource_params("Resources", chunk));
        let refs: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        for r in pages(
            caller,
            cfn,
            "ListResourceScanRelatedResources",
            &refs,
            "RelatedResources",
        )? {
            keep(&r, &mut included);
        }
    }
    let other = other_regions(caller, &d.region.clone(), &included, d);
    included.retain(|r| !other.contains_key(r));
    let other_regions: Vec<String> = other
        .iter()
        .map(|(r, why)| format!("{} {} ({why})", r.kind, r.id.first().map_or("", |(_, v)| v)))
        .collect();
    // SSM documents other accounts share, such as those of AWS Marketplace partners,
    // are their owners' to create.
    let own = if included.iter().any(|r| r.kind == "AWS::SSM::Document") {
        owned_documents(caller)
            .map_err(|e| {
                d.notes.push(format!(
                    "SSM documents other accounts share could not be told apart and are included: {e}"
                ))
            })
            .ok()
    } else {
        None
    };
    if let Some(own) = own {
        included.retain(|r| {
            let shared = r.kind == "AWS::SSM::Document"
                && r.id.first().is_some_and(|(_, n)| !own.contains(n));
            if shared {
                aws_managed.push(format!(
                    "{} {} (shared by another account)",
                    r.kind, r.id[0].1
                ));
            }
            !shared
        });
    }
    // AWS managed keys, which a service creates and no template can, by their
    // `aws/<service>` aliases.
    let mut managed_keys = BTreeMap::new();
    if included.iter().any(|r| r.kind == "AWS::KMS::Key") {
        match aws_managed_keys(caller) {
            Ok(keys) => {
                included.retain(|r| {
                    let managed = r.kind == "AWS::KMS::Key"
                        && r.id.first().is_some_and(|(_, k)| keys.contains_key(k));
                    if managed {
                        aws_managed.push(format!("{} {} (AWS managed key)", r.kind, r.id[0].1));
                    }
                    !managed
                });
                managed_keys = keys;
            }
            Err(e) => d.notes.push(format!(
                "AWS managed KMS keys could not be told apart and are included: {e}"
            )),
        }
    }
    aws_managed.sort();
    aws_managed.dedup();
    d.resource_scan = Some(ResourceScan {
        id: scan_id,
        reused,
        resources: all.len(),
        managed_by_stack: managed,
        aws_managed,
        other_regions,
        duplicates: Vec::new(),
        included: included.len(),
    });
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_secs());
    // Four templates generate at once, one below the account's limit of five. A template over 1 MB
    // fails; its resources are then split in two and generated again, until each fits.
    let queue = std::sync::Mutex::new(
        included
            .chunks(PER_TEMPLATE)
            .collect::<std::collections::VecDeque<&[Resource]>>(),
    );
    let busy = std::sync::atomic::AtomicUsize::new(0);
    let count = std::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::Mutex::new(Vec::new());
    let auth = std::sync::Mutex::new(None);
    std::thread::scope(|sc| {
        for _ in 0..CONCURRENT {
            sc.spawn(|| {
                loop {
                    let next = {
                        let mut q = queue.lock().expect("queue");
                        let c = q.pop_front();
                        if c.is_some() {
                            busy.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        c
                    };
                    let Some(chunk) = next else {
                        // Another worker may still split a chunk into the queue.
                        if busy.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    };
                    let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let name = format!("preflight-cli-{stamp}-{n}");
                    crate::tui::phase(format!("generating templates, {n} started"));
                    let got = if auth.lock().expect("auth").is_some() {
                        Err(ScanError::DataSource(
                            "not generated after an authentication failure".into(),
                        ))
                    } else {
                        template(caller, cfn, o, &name, chunk)
                    };
                    // A template fails as a whole where it is over the size limit, or
                    // where a resource was deleted after the scan; its resources are
                    // split until the ones that fail alone are found.
                    let split = |m: &str| m.contains("size limit") || m.contains("no longer exist");
                    let got = match got {
                        Err(ScanError::DataSource(m)) if split(&m) && chunk.len() == 1 => {
                            let r = &chunk[0];
                            let id = r.id.first().map_or("", |(_, v)| v.as_str());
                            Err(ScanError::DataSource(format!("{} {id}: {m}", r.kind)))
                        }
                        got => got,
                    };
                    match got {
                        Err(ScanError::DataSource(m)) if split(&m) && chunk.len() > 1 => {
                            let (x, y) = chunk.split_at(chunk.len() / 2);
                            let mut q = queue.lock().expect("queue");
                            q.push_front(y);
                            q.push_front(x);
                        }
                        Err(e @ ScanError::Auth(_)) => {
                            *auth.lock().expect("auth") = Some(e);
                        }
                        got => done.lock().expect("done").push((n, name, got)),
                    }
                    busy.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    if let Some(e) = auth.into_inner().expect("auth") {
        return Err(e);
    }
    let mut done = done.into_inner().expect("done");
    done.sort_by_key(|(n, ..)| *n);
    let mut units = Vec::new();
    let mut parameters = serde_json::Map::new();
    let mut logicals = BTreeSet::new();
    for (_, name, got) in done {
        match got {
            Ok(b) => {
                d.not_generated.extend(b.failed);
                // Two batches can name resources and parameters alike: rename within
                // the batch before merging.
                let mut rename = BTreeMap::new();
                let names = b.units.iter().map(|u| u.logical.clone());
                for old in names.chain(b.parameters.keys().cloned()) {
                    let new = unique_logical(&old, &mut logicals);
                    if new != old {
                        rename.insert(old, new);
                    }
                }
                let renamed = |n: &str| rename.get(n).cloned().unwrap_or_else(|| n.to_string());
                for (k, v) in b.write_only {
                    d.write_only.insert(renamed(&k), v);
                }
                for (k, v) in b.parameters {
                    parameters.insert(renamed(&k), v);
                }
                for mut u in b.units {
                    u.logical = renamed(&u.logical);
                    if !rename.is_empty() {
                        rename_refs(&mut u.body, &rename);
                    }
                    units.push(u);
                }
            }
            Err(e) => d.not_generated.push(Unread {
                stack: name,
                reason: e.to_string(),
            }),
        }
    }
    let units = drop_service_owned(units, d);
    let units = unset_managed_keys(units, &managed_keys);
    let engines = if units.iter().any(|u| {
        ["RDS", "Neptune", "DocDB"].contains(&u.kind.split("::").nth(1).unwrap_or_default())
    }) {
        rds_engines(caller)
            .map_err(|e| {
                d.notes.push(format!(
                    "the engines of RDS, Neptune and DocumentDB resources could not be read, so copies are told apart by their properties: {e}"
                ))
            })
            .ok()
    } else {
        None
    };
    let units = drop_engine_shadows(units, &rds_ids, engines.as_ref(), d);
    let units = drop_orphan_roots(units, d);
    let units = split_security_group_rules(units, d);
    let units = drop_orphan_default_groups(units, d);
    crate::tui::phase("grouping the resources into workloads");
    let key = o.group_by.clone();
    let workloads = crate::workloads::group(&units, &parameters, |u| {
        key.as_ref().and_then(|k| tag_value(&u.body, k))
    });
    // Scanned resources in the templates: not the rules split out of their groups, and
    // not the resources that became an attribute of their owner, such as an API's root.
    let in_templates: BTreeSet<&str> = workloads
        .iter()
        .flat_map(|w| w.resources.iter().map(String::as_str))
        .collect();
    if let Some(s) = d.resource_scan.as_mut() {
        s.included = units
            .iter()
            .filter(|u| !u.ids.is_empty() && in_templates.contains(u.logical.as_str()))
            .count();
        for u in units
            .iter()
            .filter(|u| !u.ids.is_empty() && !in_templates.contains(u.logical.as_str()))
        {
            s.aws_managed.push(format!(
                "{} {} (created with its owner, which the templates refer to)",
                u.kind,
                u.ids.join("/")
            ));
        }
        s.aws_managed.sort();
    }
    d.notes.extend(missing_dependencies(&units, &d.account));
    for mut w in workloads {
        let file = format!("workloads/{}.json", w.name);
        for_the_target(&mut w.template, &d.account, &d.region);
        let text = serde_json::to_string_pretty(&w.template).expect("serializable");
        d.notes.extend(w.notes.iter().cloned());
        write(&o.out.join(&file), &text)?;
        d.workloads.push(WorkloadFile {
            name: w.name,
            file,
            resources: w.resources.len(),
            shared: w.shared,
            wired: w.wired,
            imports: w.imports.into_iter().collect(),
        });
    }
    Ok(())
}

/// Makes a workload template's resources name the account and Region it deploys to.
/// Outputs stay: their values are a `Ref` or `Fn::GetAtt`, and their export names are
/// what the imports of other templates name.
fn for_the_target(template: &mut serde_json::Value, account: &str, region: &str) {
    if let Some(r) = template.get_mut("Resources") {
        crate::workloads::own_account(r, account);
        crate::workloads::own_region(r, region);
    }
}

/// Namespaces of the resource types with one copy per partition, which the scan of
/// every Region lists, whichever Region's stack manages them.
const GLOBAL: &[&str] = &["IAM", "CloudFront", "Route53", "GlobalAccelerator"];

/// The resources of `included` that belong to another Region, with why: S3 buckets in
/// another Region, with their policies, and global resources a stack in another Region
/// manages. A lookup that fails adds a note and leaves the resources in.
fn other_regions(
    caller: &(impl Call + Sync),
    region: &str,
    included: &[Resource],
    d: &mut Discovery,
) -> BTreeMap<Resource, String> {
    let mut out = BTreeMap::new();
    let ns = |r: &Resource| r.kind.split("::").nth(1).unwrap_or_default().to_string();
    if included.iter().any(|r| r.kind == "AWS::S3::Bucket") {
        match buckets_in(caller, region) {
            Ok(here) => {
                for r in included {
                    if matches!(r.kind.as_str(), "AWS::S3::Bucket" | "AWS::S3::BucketPolicy")
                        && r.id.first().is_some_and(|(_, b)| !here.contains(b))
                    {
                        out.insert(r.clone(), "a bucket in another Region".to_string());
                    }
                }
            }
            Err(e) => d.notes.push(format!(
                "S3 buckets of other Regions could not be told apart and are included: {e}"
            )),
        }
    }
    let global: Vec<&Resource> = included
        .iter()
        .filter(|r| GLOBAL.contains(&ns(r).as_str()))
        .collect();
    if global.is_empty() {
        return out;
    }
    crate::tui::phase("finding global resources that stacks in other Regions manage");
    match managed_elsewhere(caller, region) {
        Ok(Elsewhere {
            managed,
            denied,
            failed,
        }) => {
            if !denied.is_empty() {
                d.notes.push(format!(
                    "stacks in {} were not read, because the role is denied there",
                    denied.join(", ")
                ));
            }
            if !failed.is_empty() {
                d.notes.push(format!(
                    "global resources that stacks in these Regions manage may be included, because their stacks could not be read: {}",
                    failed.join("; ")
                ));
            }
            for r in global {
                let hit = r
                    .id
                    .iter()
                    .find_map(|(_, v)| managed.get(&(r.kind.clone(), v.clone())));
                if let Some((stack, at)) = hit {
                    out.insert(r.clone(), format!("managed by stack {stack} in {at}"));
                }
            }
        }
        Err(e) => d.notes.push(format!(
            "global resources that stacks in other Regions manage could not be found and are included: {e}"
        )),
    }
    out
}

/// The names of the S3 buckets in `region`.
fn buckets_in(caller: &impl Call, region: &str) -> Result<BTreeSet<String>> {
    let s3 = service("s3");
    let mut out = BTreeSet::new();
    let mut token = String::new();
    for _ in 0..1000 {
        let mut p = vec![("bucket-region", region), ("max-buckets", "10000")];
        if !token.is_empty() {
            p.push(("continuation-token", &token));
        }
        let body = caller
            .call(s3, "ListBuckets", "GET", "/", &p)
            .body("ListBuckets")?;
        for b in blocks(xml_inner(&body, "Buckets").unwrap_or_default(), "Bucket") {
            if let Some(n) = xml_first(&b, "Name") {
                out.insert(n);
            }
        }
        match xml_first(&body, "ContinuationToken") {
            Some(t) if !t.is_empty() && t != token => token = t,
            _ => return Ok(out),
        }
    }
    Err(ScanError::DataSource(
        "ListBuckets: the page list does not end".into(),
    ))
}

/// A resource type and physical ID.
type TypeAndId = (String, String);
/// A stack name and its Region.
type StackAndRegion = (String, String);

/// The resources that stacks in the account's other enabled Regions manage, by type and
/// physical ID, with the stack and Region, and the Regions the role may not read.
fn managed_elsewhere(caller: &(impl Call + Sync), region: &str) -> Result<Elsewhere> {
    let ec2 = service("ec2");
    let body = caller
        .call(ec2, "DescribeRegions", "POST", "/", &[])
        .body("DescribeRegions")?;
    let regions: Vec<String> = blocks(xml_inner(&body, "regionInfo").unwrap_or_default(), "item")
        .iter()
        .filter_map(|i| xml_first(i, "regionName"))
        .filter(|r| r != region)
        .collect();
    let cfn = service("cloudformation");
    let found = std::sync::Mutex::new(BTreeMap::new());
    let failed = std::sync::Mutex::new(Vec::new());
    let denied = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for r in &regions {
            let (found, failed, denied) = (&found, &failed, &denied);
            s.spawn(move || {
                let got = (|| -> Result<Vec<(TypeAndId, StackAndRegion)>> {
                    let c = caller.in_region(r)?;
                    let mut out = Vec::new();
                    for st in pages(&c, cfn, "ListStacks", &[], "StackSummaries")? {
                        if xml_first(&st, "StackStatus").as_deref() == Some("DELETE_COMPLETE") {
                            continue;
                        }
                        let name = xml_first(&st, "StackName").unwrap_or_default();
                        // A stack deleted since `ListStacks` has nothing to list.
                        let listed = match pages(
                            &c,
                            cfn,
                            "ListStackResources",
                            &[("StackName", &name)],
                            "StackResourceSummaries",
                        ) {
                            Ok(l) => l,
                            Err(ScanError::DataSource(m)) if m.contains("does not exist") => {
                                continue;
                            }
                            Err(e) => return Err(e),
                        };
                        for res in listed {
                            if let (Some(t), Some(id)) = (
                                xml_first(&res, "ResourceType"),
                                xml_first(&res, "PhysicalResourceId"),
                            ) {
                                out.push(((t, id), (name.clone(), r.clone())));
                            }
                        }
                    }
                    Ok(out)
                })();
                match got {
                    Ok(v) => found.lock().expect("found").extend(v),
                    // A Region the role may not read, such as one an SCP denies, holds
                    // no stack the account can deploy either.
                    Err(ScanError::Auth(_)) => denied.lock().expect("denied").push(r.clone()),
                    Err(e) => failed.lock().expect("failed").push(format!("{r}: {e}")),
                }
            });
        }
    });
    let mut failed = failed.into_inner().expect("failed");
    failed.sort();
    let mut denied = denied.into_inner().expect("denied");
    denied.sort();
    Ok(Elsewhere {
        managed: found.into_inner().expect("found"),
        denied,
        failed,
    })
}

/// What the stacks of the other Regions manage, and the Regions not read.
struct Elsewhere {
    managed: BTreeMap<TypeAndId, StackAndRegion>,
    /// Regions where the role is denied.
    denied: Vec<String>,
    /// Regions whose stacks could not be read, with the error.
    failed: Vec<String>,
}

/// Names of the SSM documents the account owns.
fn owned_documents(caller: &impl Call) -> Result<BTreeSet<String>> {
    let ssm = service("ssm");
    let mut out = BTreeSet::new();
    let mut token = String::new();
    for _ in 0..1000 {
        let mut body = serde_json::json!({ "Filters": [{ "Key": "Owner", "Values": ["Self"] }], "MaxResults": 50 });
        if !token.is_empty() {
            body["NextToken"] = serde_json::Value::String(token.clone());
        }
        let text = body.to_string();
        let b = caller
            .call(
                ssm,
                "ListDocuments",
                "POST",
                "/",
                &[(crate::provider::aws_call::BODY, &text)],
            )
            .body("ListDocuments")?;
        let v: serde_json::Value = serde_json::from_str(&b)
            .map_err(|e| ScanError::DataSource(format!("ListDocuments: {e}")))?;
        for d in v["DocumentIdentifiers"].as_array().into_iter().flatten() {
            if let Some(n) = d["Name"].as_str() {
                out.insert(n.to_string());
            }
        }
        match v["NextToken"].as_str() {
            Some(t) if !t.is_empty() && t != token => token = t.into(),
            _ => return Ok(out),
        }
    }
    Err(ScanError::DataSource(
        "ListDocuments: the page list does not end".into(),
    ))
}

/// A note for each resource of the account that a kept one uses and the templates do
/// not hold, because the resource scan does not list it: a Lambda layer version, a
/// CloudFront function a distribution associates, and an origin access identity a
/// policy names. The user creates it in the target
/// before the template that uses it deploys.
fn missing_dependencies(units: &[crate::workloads::Unit], account: &str) -> Vec<String> {
    let held = |kind: &str| -> BTreeSet<&str> {
        units
            .iter()
            .filter(|u| u.kind == kind)
            .flat_map(|u| u.ids.iter().map(String::as_str))
            .collect()
    };
    // A layer version by `<name>:<version>`, the end of its ARN.
    let tail = |arn: &str| arn.rsplit_once(":layer:").map(|(_, t)| t.to_string());
    let layers: BTreeSet<String> = held("AWS::Lambda::LayerVersion")
        .into_iter()
        .filter_map(tail)
        .collect();
    let identities = held("AWS::CloudFront::CloudFrontOriginAccessIdentity");
    // Every string, also the one an `Fn::Sub` holds.
    fn texts<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
        match v {
            serde_json::Value::String(s) => out.push(s),
            serde_json::Value::Array(a) => a.iter().for_each(|x| texts(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| texts(x, out)),
            _ => {}
        }
    }
    let functions: BTreeSet<&str> = held("AWS::CloudFront::Function")
        .into_iter()
        .map(|id| id.rsplit('/').next().unwrap_or(id))
        .collect();
    // An ARN as a string or as the `Fn::Sub` the IaC generator writes.
    let text = |v: &serde_json::Value| -> Option<String> {
        v.as_str()
            .or_else(|| v.get("Fn::Sub")?.as_str())
            .map(String::from)
    };
    let mut used: BTreeMap<(&str, String), BTreeSet<&str>> = BTreeMap::new();
    for u in units {
        let user = u.ids.first().map_or(u.logical.as_str(), String::as_str);
        let p = &u.body["Properties"];
        match u.kind.as_str() {
            "AWS::Lambda::Function" => {
                for arn in p["Layers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(text)
                {
                    // The account's own layers, by its ID or as the IaC generator's
                    // `Fn::Sub` writes it.
                    let own = !account.is_empty() && arn.split(':').nth(4) == Some(account)
                        || arn.contains(":${AWS::AccountId}:layer:");
                    if own && tail(&arn).is_some_and(|t| !layers.contains(&t)) {
                        used.entry(("Lambda layer version", arn))
                            .or_default()
                            .insert(user);
                    }
                }
            }
            "AWS::CloudFront::Distribution" => {
                let c = &p["DistributionConfig"];
                let behaviors = std::iter::once(&c["DefaultCacheBehavior"])
                    .chain(c["CacheBehaviors"].as_array().into_iter().flatten());
                for a in behaviors
                    .flat_map(|b| b["FunctionAssociations"].as_array().into_iter().flatten())
                {
                    if let Some(arn) = text(&a["FunctionARN"])
                        && arn.contains(":cloudfront::")
                        && let Some(name) = arn.rsplit_once(":function/").map(|(_, n)| n)
                        && !functions.contains(name)
                    {
                        let name = name.to_string();
                        used.entry(("CloudFront function", name))
                            .or_default()
                            .insert(user);
                    }
                }
            }
            _ => {}
        }
        // An origin access identity a policy names as its canonical user.
        let mut strings = Vec::new();
        texts(p, &mut strings);
        for s in strings {
            if let Some((_, id)) =
                s.split_once(":iam::cloudfront:user/CloudFront Origin Access Identity ")
                && !id.is_empty()
                && !identities.contains(id)
            {
                used.entry(("CloudFront origin access identity", id.to_string()))
                    .or_default()
                    .insert(user);
            }
        }
    }
    used.into_iter()
        .map(|((what, id), users)| {
            let users: Vec<&str> = users.into_iter().collect();
            format!(
                "{what} {id} is not in the templates; create it in the target before deploying {}",
                users.join(", ")
            )
        })
        .collect()
}

/// Points the settings that name an AWS managed key, outside policies, at the key's
/// `aws/<service>` alias, which names the service's own key in the target: the key's ID
/// differs there, and no template can create it. A setting that takes an ARN, such as a
/// backup vault's `EncryptionKeyArn`, is removed instead, so the service uses its own key
/// as it does where none is set.
fn unset_managed_keys(
    mut units: Vec<crate::workloads::Unit>,
    keys: &BTreeMap<String, String>,
) -> Vec<crate::workloads::Unit> {
    // The alias of the key a key ID or ARN names, also as the `Fn::Sub` the IaC
    // generator writes for an ARN.
    fn alias<'a>(v: &serde_json::Value, keys: &'a BTreeMap<String, String>) -> Option<&'a str> {
        let s = v.as_str().or_else(|| v.get("Fn::Sub")?.as_str())?;
        let id = match s.rsplit_once(":key/") {
            Some((head, id)) if head.contains(":kms:") => id,
            _ => s,
        };
        keys.get(id).map(String::as_str)
    }
    fn walk(v: &mut serde_json::Value, keys: &BTreeMap<String, String>) {
        match v {
            serde_json::Value::Object(o) => {
                o.retain(|k, x| {
                    alias(x, keys).is_none() || !k.to_ascii_lowercase().ends_with("arn")
                });
                for (k, x) in o.iter_mut() {
                    if let Some(a) = alias(x, keys) {
                        *x = serde_json::Value::String(a.to_string());
                    } else if !crate::workloads::DOCUMENTS.contains(&k.as_str()) {
                        walk(x, keys);
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, keys)),
            _ => {}
        }
    }
    if !keys.is_empty() {
        for u in &mut units {
            if let Some(p) = u.body.get_mut("Properties") {
                walk(p, keys);
            }
        }
    }
    units
}

/// The AWS managed keys, by the `aws/` alias that names each: key ID to alias name.
fn aws_managed_keys(caller: &impl Call) -> Result<BTreeMap<String, String>> {
    let kms = service("kms");
    let mut out = BTreeMap::new();
    let mut marker = String::new();
    for _ in 0..1000 {
        let mut body = serde_json::json!({ "Limit": 100 });
        if !marker.is_empty() {
            body["Marker"] = serde_json::Value::String(marker.clone());
        }
        let text = body.to_string();
        let b = caller
            .call(
                kms,
                "ListAliases",
                "POST",
                "/",
                &[(crate::provider::aws_call::BODY, &text)],
            )
            .body("ListAliases")?;
        let v: serde_json::Value = serde_json::from_str(&b)
            .map_err(|e| ScanError::DataSource(format!("ListAliases: {e}")))?;
        for a in v["Aliases"].as_array().into_iter().flatten() {
            if let Some(n) = a["AliasName"]
                .as_str()
                .filter(|n| n.starts_with("alias/aws/"))
                && let Some(k) = a["TargetKeyId"].as_str()
            {
                out.insert(k.to_string(), n.to_string());
            }
        }
        match v["NextMarker"].as_str() {
            Some(m) if v["Truncated"] == serde_json::json!(true) && m != marker => {
                marker = m.into();
            }
            _ => return Ok(out),
        }
    }
    Err(ScanError::DataSource(
        "ListAliases: the page list does not end".into(),
    ))
}

/// Leaves out the root resource `/` of a REST API that the templates do not hold, which
/// API Gateway creates with the API; with its API, the root becomes the API's
/// `RootResourceId` in the workload template.
fn drop_orphan_roots(
    units: Vec<crate::workloads::Unit>,
    d: &mut Discovery,
) -> Vec<crate::workloads::Unit> {
    let apis: BTreeSet<String> = units
        .iter()
        .filter(|u| u.kind == "AWS::ApiGateway::RestApi")
        .flat_map(|u| u.ids.iter().cloned())
        .collect();
    let (keep, drop): (Vec<_>, Vec<_>) = units.into_iter().partition(|u| {
        !(u.kind == "AWS::ApiGateway::Resource"
            && u.body["Properties"].get("ParentId").is_none()
            && u.ids.first().is_none_or(|a| !apis.contains(a)))
    });
    if let Some(s) = d.resource_scan.as_mut() {
        s.included = s.included.saturating_sub(drop.len());
        s.aws_managed.extend(drop.iter().map(|u| {
            format!(
                "{} {} (the root of an API the templates do not hold)",
                u.kind,
                u.ids.join("/")
            )
        }));
    }
    keep
}

/// The namespace (`RDS`, `Neptune` or `DocDB`) of each database, cluster and parameter
/// group the RDS API lists, by its kind, such as `DBCluster`, and name, from its engine
/// or parameter group family.
fn rds_engines(caller: &impl Call) -> Result<BTreeMap<(String, String), String>> {
    let rds = service("rds");
    let of = |engine: &str| {
        if engine.starts_with("neptune") {
            "Neptune"
        } else if engine.starts_with("docdb") {
            "DocDB"
        } else {
            "RDS"
        }
        .to_string()
    };
    let mut out = BTreeMap::new();
    for (op, list, item, id, engine) in [
        (
            "DescribeDBClusters",
            "DBClusters",
            "DBCluster",
            "DBClusterIdentifier",
            "Engine",
        ),
        (
            "DescribeDBInstances",
            "DBInstances",
            "DBInstance",
            "DBInstanceIdentifier",
            "Engine",
        ),
        (
            "DescribeDBClusterParameterGroups",
            "DBClusterParameterGroups",
            "DBClusterParameterGroup",
            "DBClusterParameterGroupName",
            "DBParameterGroupFamily",
        ),
        (
            "DescribeDBParameterGroups",
            "DBParameterGroups",
            "DBParameterGroup",
            "DBParameterGroupName",
            "DBParameterGroupFamily",
        ),
    ] {
        let mut marker = String::new();
        for _ in 0..1000 {
            let mut p = vec![("MaxRecords", "100")];
            if !marker.is_empty() {
                p.push(("Marker", &marker));
            }
            let body = caller.call(rds, op, "POST", "/", &p).body(op)?;
            for b in blocks(xml_inner(&body, list).unwrap_or_default(), item) {
                if let (Some(n), Some(e)) = (xml_first(&b, id), xml_first(&b, engine)) {
                    out.insert((item.to_string(), n), of(&e));
                }
            }
            match xml_first(&body, "Marker") {
                Some(m) if !m.is_empty() && m != marker => marker = m,
                _ => break,
            }
        }
    }
    Ok(out)
}

/// Leaves out the copies the RDS API makes of one database under several engines: the
/// scan lists an Aurora or RDS database, its parameter groups and subnet group also as
/// Amazon Neptune and Amazon DocumentDB resources, which share that API, and a Neptune
/// or DocumentDB database also as an RDS one. A Neptune or DocumentDB resource stays
/// where its definition names its engine, or the scan has no RDS resource of its
/// identifier; an RDS resource stays unless its `Engine` is `neptune` or `docdb`.
fn drop_engine_shadows(
    units: Vec<crate::workloads::Unit>,
    rds_ids: &BTreeSet<String>,
    engines: Option<&BTreeMap<(String, String), String>>,
    d: &mut Discovery,
) -> Vec<crate::workloads::Unit> {
    let ns = |u: &crate::workloads::Unit| u.kind.split("::").nth(1).unwrap_or_default().to_string();
    // The namespace the RDS API gives a database or parameter group of this kind and
    // name; other resource types, such as option groups, have no engine copies.
    let actual = |u: &crate::workloads::Unit| -> Option<String> {
        let kind = u.kind.rsplit("::").next()?;
        if !matches!(
            kind,
            "DBCluster" | "DBInstance" | "DBClusterParameterGroup" | "DBParameterGroup"
        ) {
            return Some(ns(u));
        }
        engines?
            .get(&(kind.to_string(), u.ids.first()?.clone()))
            .cloned()
    };
    let guess = |u: &crate::workloads::Unit| {
        let text = u.body["Properties"].to_string().to_ascii_lowercase();
        match ns(u).as_str() {
            "Neptune" => text.contains("neptune") || !u.ids.iter().any(|v| rds_ids.contains(v)),
            "DocDB" => text.contains("docdb") || !u.ids.iter().any(|v| rds_ids.contains(v)),
            "RDS" => !matches!(
                u.body["Properties"]["Engine"].as_str(),
                Some("neptune") | Some("docdb")
            ),
            _ => true,
        }
    };
    let subnet = |u: &crate::workloads::Unit| u.kind.ends_with("::DBSubnetGroup");
    let mut first: Vec<(crate::workloads::Unit, bool)> = units
        .into_iter()
        .map(|u| {
            let keep = match ns(&u).as_str() {
                "RDS" | "Neptune" | "DocDB" if !subnet(&u) => match actual(&u) {
                    Some(a) => a == ns(&u),
                    None => guess(&u),
                },
                _ => true,
            };
            (u, keep)
        })
        .collect();
    // A subnet group serves every engine: its Neptune or DocumentDB copy stays where a
    // kept database of that engine names it, and then its RDS copy goes.
    let named_by: BTreeSet<(String, String)> = first
        .iter()
        .filter(|(u, k)| *k && !subnet(u) && matches!(ns(u).as_str(), "Neptune" | "DocDB"))
        .flat_map(|(u, _)| {
            let n = ns(u);
            u.body["Properties"]["DBSubnetGroupName"]
                .as_str()
                .map(|g| (n, g.to_string()))
        })
        .collect();
    for (u, k) in first.iter_mut().filter(|(u, _)| subnet(u)) {
        let name = u.ids.first().cloned().unwrap_or_default();
        *k = match ns(u).as_str() {
            "Neptune" | "DocDB" => named_by.contains(&(ns(u), name)),
            _ => !named_by.iter().any(|(_, g)| *g == name),
        };
    }
    let (keep, drop): (Vec<_>, Vec<_>) = first.into_iter().partition(|(_, k)| *k);
    let keep: Vec<crate::workloads::Unit> = keep.into_iter().map(|(u, _)| u).collect();
    let drop: Vec<crate::workloads::Unit> = drop.into_iter().map(|(u, _)| u).collect();
    if let Some(s) = d.resource_scan.as_mut() {
        s.included = s.included.saturating_sub(drop.len());
        s.duplicates.extend(
            drop.iter()
                .map(|u| format!("{} {}", u.kind, u.ids.first().cloned().unwrap_or_default())),
        );
    }
    keep
}

/// Leaves out network interfaces a service created and manages, such as EFS mount
/// targets or Lambda's, by their description, and their attachments; the service
/// creates them again in the target.
fn drop_service_owned(
    units: Vec<crate::workloads::Unit>,
    d: &mut Discovery,
) -> Vec<crate::workloads::Unit> {
    const BY: &[&str] = &[
        "EFS mount target",
        "AWS Lambda VPC ENI",
        "AWS created network interface",
        "ELB ",
        "Interface for NAT Gateway",
        "RDSNetworkInterface",
        "VPC Endpoint Interface",
        "Network Load Balancer",
        "DMSNetworkInterface",
        "Amazon EKS",
        "ElastiCache",
        "Created By Amazon Workspaces",
        // An ECS task's interface names its ARN, in any partition.
        ":ecs:",
    ];
    let owned: BTreeSet<String> = units
        .iter()
        .filter(|u| u.kind == "AWS::EC2::NetworkInterface")
        .filter(|u| {
            let desc = u.body["Properties"]["Description"]
                .as_str()
                .unwrap_or_default();
            BY.iter().any(|b| desc.contains(b))
        })
        .flat_map(|u| u.ids.iter().cloned().chain([u.logical.clone()]))
        .collect();
    let known: BTreeSet<String> = units
        .iter()
        .flat_map(|u| u.ids.iter().cloned().chain([u.logical.clone()]))
        .collect();
    // A volume attached by a device the instance's block device mappings name, and its
    // attachment: the mapping creates the volume at launch with the same settings.
    let by_id = |v: &serde_json::Value, kind: &str| -> Option<String> {
        let key = v.as_str().or_else(|| v["Ref"].as_str())?;
        units
            .iter()
            .find(|u| u.kind == kind && (u.logical == key || u.ids.iter().any(|i| i == key)))
            .map(|u| u.logical.clone())
    };
    let mut launched: BTreeSet<String> = BTreeSet::new();
    for u in units
        .iter()
        .filter(|u| u.kind == "AWS::EC2::VolumeAttachment")
    {
        let p = &u.body["Properties"];
        let Some(instance) = by_id(&p["InstanceId"], "AWS::EC2::Instance") else {
            continue;
        };
        let mapped = units
            .iter()
            .find(|i| i.logical == instance)
            .and_then(|i| i.body["Properties"]["BlockDeviceMappings"].as_array())
            .is_some_and(|ms| ms.iter().any(|m| m["DeviceName"] == p["Device"]));
        if mapped {
            launched.insert(u.logical.clone());
            launched.extend(by_id(&p["VolumeId"], "AWS::EC2::Volume"));
        }
    }
    // The association of a VPC's primary CIDR block, which EC2 makes with the VPC.
    for u in units.iter().filter(|u| u.kind == "AWS::EC2::VPCCidrBlock") {
        let p = &u.body["Properties"];
        let primary = by_id(&p["VpcId"], "AWS::EC2::VPC")
            .and_then(|v| units.iter().find(|x| x.logical == v))
            .is_some_and(|v| {
                p["CidrBlock"].is_string() && v.body["Properties"]["CidrBlock"] == p["CidrBlock"]
            });
        if primary {
            launched.insert(u.logical.clone());
        }
    }
    let (keep, drop): (Vec<_>, Vec<_>) = units.into_iter().partition(|u| {
        if launched.contains(&u.logical) {
            return false;
        }
        let p = &u.body["Properties"];
        // An attachment the instance's launch made, one to a service's interface, or
        // one to no instance, which a service made and no template can.
        let eni = &p["NetworkInterfaceId"];
        let eni = eni.as_str().or_else(|| eni["Ref"].as_str());
        let attachment = u.kind == "AWS::EC2::NetworkInterfaceAttachment"
            && (p["DeviceIndex"].as_str() == Some("0")
                || p.get("InstanceId").is_none()
                || eni.is_some_and(|r| owned.contains(r)));
        // An Elastic IP association to an interface a service manages, such as a NAT
        // gateway's, or to one the templates do not hold: the service makes it.
        let association = u.kind == "AWS::EC2::EIPAssociation"
            && p.get("InstanceId").is_none()
            && eni.is_some_and(|r| owned.contains(r) || !known.contains(r));
        // CloudFront's managed policies, named `Managed-`, which every account has.
        let managed = matches!(
            u.kind.as_str(),
            "AWS::CloudFront::CachePolicy"
                | "AWS::CloudFront::OriginRequestPolicy"
                | "AWS::CloudFront::ResponseHeadersPolicy"
        ) && p
            .as_object()
            .and_then(|o| o.values().find_map(|c| c["Name"].as_str()))
            .is_some_and(|n| n.starts_with("Managed-"));
        !owned.contains(&u.logical) && !attachment && !association && !managed
    });
    if let Some(s) = d.resource_scan.as_mut() {
        s.included = s.included.saturating_sub(drop.len());
        s.aws_managed.extend(
            drop.iter()
                .map(|u| format!("{} {}", u.kind, u.ids.first().cloned().unwrap_or_default())),
        );
        s.aws_managed.sort();
    }
    keep
}

/// Leaves out the default security group of a VPC the templates do not hold, which EC2
/// creates with the VPC and reserves the name of; the rules split out of it stay, with
/// its literal ID.
fn drop_orphan_default_groups(
    units: Vec<crate::workloads::Unit>,
    d: &mut Discovery,
) -> Vec<crate::workloads::Unit> {
    // A VPC by its ID, or by its logical ID where the IaC generator wrote a `Ref`.
    let vpcs: BTreeSet<String> = units
        .iter()
        .filter(|u| u.kind == "AWS::EC2::VPC")
        .flat_map(|u| u.ids.iter().cloned().chain([u.logical.clone()]))
        .collect();
    let (keep, drop): (Vec<_>, Vec<_>) = units.into_iter().partition(|u| {
        let p = &u.body["Properties"];
        !(u.kind == "AWS::EC2::SecurityGroup"
            && p["GroupName"].as_str() == Some("default")
            && p["VpcId"]
                .as_str()
                .or_else(|| p["VpcId"]["Ref"].as_str())
                .is_none_or(|v| !vpcs.contains(v)))
    });
    for g in &drop {
        let id = g.ids.first().cloned().unwrap_or_default();
        let rules = keep
            .iter()
            .filter(|u| {
                u.ids.is_empty() && u.body["Properties"]["GroupId"].as_str() == Some(id.as_str())
            })
            .count();
        if rules > 0 {
            d.notes.push(format!(
                "{} the ID of the default security group {id}; set it to the default security group of the target VPC",
                if rules == 1 { "1 rule keeps".to_string() } else { format!("{rules} rules keep") }
            ));
        }
    }
    if let Some(s) = d.resource_scan.as_mut() {
        s.included = s.included.saturating_sub(drop.len());
        s.aws_managed.extend(drop.iter().map(|u| {
            format!(
                "{} {} (the default security group of a VPC the templates do not hold)",
                u.kind,
                u.ids.first().cloned().unwrap_or_default()
            )
        }));
    }
    keep
}

/// Moves the inline rules of a security group that name a security group into rules
/// of their own, so a group that allows itself, or two that allow each other, refer to
/// each other through the rules and not in a cycle. The egress rules that name a group
/// stay inline where the group has no other egress rule, since a group without inline
/// egress rules gets EC2's allow-all rule. Of the default group of a VPC, which EC2
/// creates with the VPC, only the rules EC2 did not add become rules of their own; the
/// group stays to stand for the VPC's `DefaultSecurityGroup`.
fn split_security_group_rules(
    units: Vec<crate::workloads::Unit>,
    d: &mut Discovery,
) -> Vec<crate::workloads::Unit> {
    use serde_json::{Value, json};
    let mut taken: BTreeSet<String> = units
        .iter()
        .map(|u| u.logical.to_ascii_lowercase())
        .collect();
    // VPCs with an IPv6 CIDR block, whose default group EC2 also gives an IPv6
    // allow-all egress rule.
    let ipv6: BTreeSet<String> = units
        .iter()
        .filter(|u| u.kind == "AWS::EC2::VPCCidrBlock")
        .filter(|u| {
            u.body["Properties"]
                .as_object()
                .is_some_and(|p| p.keys().any(|k| k.contains("Ipv6")))
        })
        .filter_map(|u| u.body["Properties"]["VpcId"].as_str().map(String::from))
        .collect();
    let mut out = Vec::with_capacity(units.len());
    for mut u in units {
        if u.kind != "AWS::EC2::SecurityGroup" {
            out.push(u);
            continue;
        }
        let own = u.ids.first().cloned().unwrap_or_default();
        let default = u.body["Properties"]["GroupName"].as_str() == Some("default");
        let v6_vpc = u.body["Properties"]["VpcId"]
            .as_str()
            .is_some_and(|v| ipv6.contains(v));
        let mut rules = Vec::new();
        for (key, kind, peer) in [
            (
                "SecurityGroupIngress",
                "AWS::EC2::SecurityGroupIngress",
                "SourceSecurityGroupId",
            ),
            (
                "SecurityGroupEgress",
                "AWS::EC2::SecurityGroupEgress",
                "DestinationSecurityGroupId",
            ),
        ] {
            let what = if kind.ends_with("Ingress") {
                "self-referencing ingress"
            } else {
                "allow-all egress"
            };
            let Some(list) = u.body["Properties"]
                .get_mut(key)
                .and_then(Value::as_array_mut)
            else {
                if default {
                    d.notes.push(format!(
                        "the default security group {own} has no {what} rule of EC2's own; EC2 adds it in the target, so remove it there"
                    ));
                }
                continue;
            };
            // EC2's own rules: the group allowing itself in, and all traffic out, over
            // IPv4 and, in an IPv6 VPC, over IPv6.
            let ipv4 = |r: &Value| {
                r["IpProtocol"].as_str() == Some("-1")
                    && if kind.ends_with("Ingress") {
                        r[peer].as_str() == Some(own.as_str())
                    } else {
                        r["CidrIp"].as_str() == Some("0.0.0.0/0")
                    }
            };
            let ec2_default = |r: &Value| {
                ipv4(r)
                    || kind.ends_with("Egress")
                        && r["IpProtocol"].as_str() == Some("-1")
                        && r["CidrIpv6"].as_str() == Some("::/0")
            };
            let had_default = list.iter().any(ipv4);
            let had_v6 = !kind.ends_with("Egress")
                || !v6_vpc
                || list.iter().any(|r| {
                    r["IpProtocol"].as_str() == Some("-1") && r["CidrIpv6"].as_str() == Some("::/0")
                });
            let (moved, stay): (Vec<Value>, Vec<Value>) = std::mem::take(list)
                .into_iter()
                .partition(|r| if default { true } else { r.get(peer).is_some() });
            let (mut moved, mut stay) = (moved, stay);
            if !default && kind.ends_with("Egress") && stay.is_empty() && !moved.is_empty() {
                stay = std::mem::take(&mut moved);
            }
            if default {
                if !had_default {
                    d.notes.push(format!(
                        "the default security group {own} has no {what} rule of EC2's own; EC2 adds it in the target, so remove it there"
                    ));
                }
                if !had_v6 {
                    d.notes.push(format!(
                        "the default security group {own} has no IPv6 allow-all egress rule of EC2's own; EC2 adds it in the target, so remove it there"
                    ));
                }
                moved.retain(|r| !ec2_default(r));
            }
            *list = stay;
            for mut r in moved {
                if let Some(o) = r.as_object_mut() {
                    o.insert("GroupId".into(), json!(own));
                    // The account of a group in the same account is the stack's own.
                    if o.get("SourceSecurityGroupOwnerId").and_then(Value::as_str)
                        == Some(d.account.as_str())
                    {
                        o.remove("SourceSecurityGroupOwnerId");
                    }
                }
                let logical = unique_logical(&format!("{}{}", u.logical, &key[13..]), &mut taken);
                rules.push(crate::workloads::Unit {
                    logical,
                    kind: kind.into(),
                    ids: Vec::new(),
                    body: json!({ "Type": kind, "Properties": r }),
                });
            }
        }
        if let Some(p) = u.body["Properties"].as_object_mut() {
            for key in ["SecurityGroupIngress", "SecurityGroupEgress"] {
                if p.get(key)
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
                {
                    p.remove(key);
                }
            }
        }
        out.push(u);
        out.extend(rules);
    }
    out
}

/// The value of tag `key` in a resource definition, as a list of `Key` and `Value` or
/// as a map.
fn tag_value(body: &serde_json::Value, key: &str) -> Option<String> {
    let tags = body.get("Properties")?.get("Tags")?;
    match tags {
        serde_json::Value::Array(a) => a
            .iter()
            .find(|t| t.get("Key").and_then(|k| k.as_str()) == Some(key))
            .and_then(|t| t.get("Value")?.as_str().map(String::from)),
        serde_json::Value::Object(m) => m.get(key)?.as_str().map(String::from),
        _ => None,
    }
}

/// A COMPLETE scan of at most a day, or a new full scan, and whether it was reused.
fn scan(caller: &impl Call, cfn: &Service, o: &Options) -> Result<(String, bool)> {
    let now = std::time::SystemTime::now();
    let mut running = None;
    for s in pages(
        caller,
        cfn,
        "ListResourceScans",
        &[],
        "ResourceScanSummaries",
    )? {
        let complete = xml_first(&s, "Status").as_deref() == Some("COMPLETE");
        let fresh = xml_first(&s, "EndTime")
            .and_then(|t| age(&t, now))
            .is_some_and(|a| a < SCAN_REUSE);
        // A partial scan may lack the types a related resource needs.
        let full = xml_first(&s, "ScanType").is_none_or(|t| t == "FULL");
        if complete
            && fresh
            && full
            && let Some(id) = xml_first(&s, "ResourceScanId")
        {
            return Ok((id, true));
        }
        // An account runs one scan at a time: wait for a full one in progress.
        if running.is_none() && full && xml_first(&s, "Status").as_deref() == Some("IN_PROGRESS") {
            running = xml_first(&s, "ResourceScanId");
        }
    }
    let (id, reused) = match running {
        Some(id) => {
            crate::tui::phase("waiting for the resource scan in progress");
            (id, true)
        }
        None => {
            crate::tui::phase(
                "starting a resource scan; this takes about 10 minutes per 1,000 resources",
            );
            let body = caller
                .call(cfn, "StartResourceScan", "POST", "/", &[])
                .body("StartResourceScan")?;
            let id = xml_first(&body, "ResourceScanId").ok_or_else(|| {
                ScanError::DataSource("StartResourceScan: no ResourceScanId".into())
            })?;
            (id, false)
        }
    };
    wait(o, "the resource scan", || {
        let b = caller
            .call(
                cfn,
                "DescribeResourceScan",
                "POST",
                "/",
                &[("ResourceScanId", &id)],
            )
            .body("DescribeResourceScan")?;
        Ok(match xml_first(&b, "Status").as_deref() {
            Some("COMPLETE") => Some(()),
            Some("FAILED") | Some("EXPIRED") => {
                return Err(ScanError::DataSource(format!(
                    "the resource scan failed: {}",
                    xml_first(&b, "StatusReason").unwrap_or_default()
                )));
            }
            _ => None,
        })
    })?;
    Ok((id, reused))
}

/// One generated template, read and then deleted from CloudFormation.
fn template(
    caller: &impl Call,
    cfn: &Service,
    o: &Options,
    name: &str,
    chunk: &[Resource],
) -> Result<Batch> {
    let mut p: Vec<(String, String)> = vec![
        ("GeneratedTemplateName".into(), name.into()),
        (
            "TemplateConfiguration.DeletionPolicy".into(),
            "RETAIN".into(),
        ),
        (
            "TemplateConfiguration.UpdateReplacePolicy".into(),
            "RETAIN".into(),
        ),
    ];
    p.extend(resource_params("Resources", chunk));
    let refs: Vec<(&str, &str)> = p.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    // Templates being deleted count against the five in progress, so a create can be
    // refused for a while; it is retried until `o.wait` passes.
    wait(o, "a free template slot", || {
        match caller.call(cfn, "CreateGeneratedTemplate", "POST", "/", &refs) {
            crate::provider::aws_call::Outcome::Error(c)
                if c == "ConcurrentResourcesLimitExceeded" =>
            {
                Ok(None)
            }
            o => o.body("CreateGeneratedTemplate").map(Some),
        }
    })?;
    let result = (|| {
        let described = wait(o, "the generated template", || {
            let b = caller
                .call(
                    cfn,
                    "DescribeGeneratedTemplate",
                    "POST",
                    "/",
                    &[("GeneratedTemplateName", name)],
                )
                .body("DescribeGeneratedTemplate")?;
            Ok(match xml_first(&b, "Status").as_deref() {
                Some("COMPLETE") => Some(b),
                Some("FAILED") => {
                    return Err(ScanError::DataSource(format!(
                        "template generation failed: {}",
                        xml_first(&b, "StatusReason").unwrap_or_default()
                    )));
                }
                _ => None,
            })
        })?;
        let body = caller
            .call(
                cfn,
                "GetGeneratedTemplate",
                "POST",
                "/",
                &[("GeneratedTemplateName", name), ("Format", "JSON")],
            )
            .body("GetGeneratedTemplate")?;
        let text = xml_first(&body, "TemplateBody")
            .ok_or_else(|| ScanError::DataSource("GetGeneratedTemplate: no TemplateBody".into()))?;
        let doc: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| ScanError::DataSource(format!("GetGeneratedTemplate: not JSON: {e}")))?;
        Ok(batch(&described, &doc))
    })();
    // Generated templates count against a quota of 1,000 per account.
    let deleted = caller
        .call(
            cfn,
            "DeleteGeneratedTemplate",
            "POST",
            "/",
            &[("GeneratedTemplateName", name)],
        )
        .body("DeleteGeneratedTemplate");
    let left = |e: &ScanError| {
        format!(
            "the generated template {name} was not deleted ({e}); delete it in the IaC generator of the CloudFormation console"
        )
    };
    match (result, deleted) {
        (r, Ok(_)) => r,
        (Ok(mut b), Err(e)) => {
            b.failed.push(Unread {
                stack: name.into(),
                reason: left(&e),
            });
            Ok(b)
        }
        (Err(ScanError::DataSource(m)), Err(e)) => {
            Err(ScanError::DataSource(format!("{m}; {}", left(&e))))
        }
        (Err(r), Err(_)) => Err(r),
    }
}

fn batch(b: &str, doc: &serde_json::Value) -> Batch {
    let mut g = Batch::default();
    if let Some(p) = doc.get("Parameters").and_then(|p| p.as_object()) {
        g.parameters = p.clone();
    }
    let resources = doc.get("Resources").and_then(|r| r.as_object());
    for r in blocks(xml_inner(b, "Resources").unwrap_or_default(), "member") {
        let id = xml_first(&r, "LogicalResourceId").unwrap_or_default();
        let kind = xml_first(&r, "ResourceType").unwrap_or_default();
        if xml_first(&r, "ResourceStatus").as_deref() == Some("FAILED") {
            g.failed.push(Unread {
                stack: format!("{id} ({kind})"),
                reason: xml_first(&r, "ResourceStatusReason").unwrap_or_default(),
            });
            continue;
        }
        if let Some(body) = resources.and_then(|m| m.get(&id)) {
            g.units.push(crate::workloads::Unit {
                logical: id.clone(),
                kind: kind.clone(),
                ids: resource(&r).id.into_iter().map(|(_, v)| v).collect(),
                body: body.clone(),
            });
        }
        for w in blocks(xml_inner(&r, "Warnings").unwrap_or_default(), "member") {
            let wk = xml_first(&w, "Type").unwrap_or_default();
            for p in blocks(xml_inner(&w, "Properties").unwrap_or_default(), "member") {
                let path = xml_first(&p, "PropertyPath").unwrap_or_default();
                g.write_only.entry(id.clone()).or_default().push(WriteOnly {
                    kind: wk.clone(),
                    property: path,
                    required: xml_first(&p, "Required").as_deref() == Some("true"),
                });
            }
        }
    }
    // Settings that exclude one another, such as a function's code from S3, an image or
    // inline, become sibling parameters; the owner gives the ones they use, so each
    // defaults to empty, which leaves its setting out.
    fn choices(
        v: &serde_json::Value,
        params: &serde_json::Map<String, serde_json::Value>,
        out: &mut BTreeSet<String>,
    ) {
        match v {
            serde_json::Value::Object(o) => {
                let refs: Vec<&str> = o
                    .values()
                    .filter_map(|x| x["Ref"].as_str())
                    .filter(|r| params.contains_key(*r))
                    .collect();
                if refs.len() > 1 {
                    out.extend(refs.into_iter().map(String::from));
                }
                o.values().for_each(|x| choices(x, params, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| choices(x, params, out)),
            _ => {}
        }
    }
    // Only the object that holds a setting the IaC generator warns is one of several
    // that exclude one another, such as a function's `Code`.
    let mut optional = BTreeSet::new();
    for u in &g.units {
        for w in g.write_only.get(&u.logical).into_iter().flatten() {
            if !w.kind.starts_with("MUTUALLY_EXCLUSIVE") {
                continue;
            }
            let parent = w.property.rsplit_once('/').map_or("", |(p, _)| p);
            let pointer = if parent.is_empty() {
                String::new()
            } else {
                format!("/{parent}")
            };
            if let Some(v) = u.body["Properties"].pointer(&pointer) {
                let mut found = BTreeSet::new();
                choices(v, &g.parameters, &mut found);
                // Only the parameters directly in that object.
                if let Some(o) = v.as_object() {
                    found.retain(|p| o.values().any(|x| x["Ref"].as_str() == Some(p)));
                }
                optional.extend(found);
            }
        }
    }
    for name in optional {
        if let Some(spec) = g.parameters.get_mut(&name).and_then(|s| s.as_object_mut()) {
            spec.entry("Default").or_insert(serde_json::json!(""));
            // A value given at deployment, as a write-only one is, also in the CDK app.
            spec.insert("NoEcho".into(), serde_json::json!("true"));
        }
    }
    g
}

/// Polls `check` until it returns a value or `o.wait` passes.
fn wait<T>(o: &Options, what: &str, mut check: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let start = std::time::Instant::now();
    loop {
        if let Some(v) = check()? {
            return Ok(v);
        }
        if start.elapsed() > o.wait {
            return Err(ScanError::DataSource(format!(
                "{what} did not complete within {}; run discover again later into a new or empty directory, which waits for or reuses the scan",
                match o.wait.as_secs() / 60 {
                    1 => "1 minute".to_string(),
                    m => format!("{m} minutes"),
                }
            )));
        }
        std::thread::sleep(o.poll);
    }
}

/// Every member of `list` across pages of `op`.
fn pages(
    caller: &impl Call,
    s: &Service,
    op: &str,
    params: &[(&str, &str)],
    list: &str,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut next = String::new();
    let mut seen = BTreeSet::new();
    loop {
        let mut p = params.to_vec();
        if !next.is_empty() {
            p.push(("NextToken", &next));
        }
        let body = caller.call(s, op, "POST", "/", &p).body(op)?;
        out.extend(blocks(xml_inner(&body, list).unwrap_or_default(), "member"));
        next = xml_first(&body, "NextToken").unwrap_or_default();
        if next.is_empty() {
            return Ok(out);
        }
        if !seen.insert(next.clone()) {
            return Err(ScanError::DataSource(format!(
                "{op}: the page list does not end"
            )));
        }
    }
}

/// The text inside the first `<tag>` element, with nested elements of the same name.
fn xml_inner<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = body.find(&open)? + open.len();
    let end = close_of(&body[start..], tag)?;
    Some(&body[start..start + end])
}

/// The top-level `<tag>` elements of `body`, each as its inner text; nested elements of
/// the same name stay inside their parent.
fn blocks(body: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find(&open) {
        let inner = &rest[i + open.len()..];
        let Some(end) = close_of(inner, tag) else {
            break;
        };
        out.push(inner[..end].to_string());
        rest = &inner[end + tag.len() + 3..];
    }
    out
}

/// The offset of the `</tag>` that closes an element whose content starts `s`.
fn close_of(s: &str, tag: &str) -> Option<usize> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut depth = 0;
    let mut i = 0;
    loop {
        let o = s[i..].find(&open).map(|x| x + i);
        let c = s[i..].find(&close).map(|x| x + i)?;
        match o {
            Some(o) if o < c => {
                depth += 1;
                i = o + open.len();
            }
            _ if depth == 0 => return Some(c),
            _ => {
                depth -= 1;
                i = c + close.len();
            }
        }
    }
}

fn managed_by_stack(r: &str) -> bool {
    xml_first(r, "ManagedByStack").as_deref() == Some("true")
}

/// A stack, whose own template `stacks/` holds where it was read.
fn is_stack(r: &str) -> bool {
    xml_first(r, "ResourceType").as_deref() == Some("AWS::CloudFormation::Stack")
}

fn resource(r: &str) -> Resource {
    let id = xml_inner(r, "ResourceIdentifier").unwrap_or_default();
    let mut pairs: Vec<(String, String)> = blocks(id, "entry")
        .iter()
        .filter_map(|e| Some((xml_first(e, "key")?, xml_first(e, "value")?)))
        .collect();
    pairs.sort();
    Resource {
        kind: xml_first(r, "ResourceType").unwrap_or_default(),
        id: pairs,
    }
}

/// A resource AWS provides or creates itself, which no template creates: service-linked
/// and IAM Identity Center roles, the defaults of a service, AWS-defined GameLift
/// locations, and log streams, which hold data rather than configuration. Its
/// `type name`, else None.
fn aws_owned(r: &Resource) -> Option<String> {
    let name =
        r.id.iter()
            .map(|(_, v)| v.as_str())
            .next()
            .unwrap_or_default();
    let last = name.rsplit('/').next().unwrap_or(name);
    let owned = match r.kind.as_str() {
        "AWS::IAM::Role" => {
            name.contains("/aws-service-role/")
                || name.contains("/aws-reserved/")
                || last.starts_with("AWSServiceRoleFor")
                || last.starts_with("AWSReservedSSO_")
        }
        "AWS::CodeDeploy::DeploymentConfig" => last.starts_with("CodeDeployDefault."),
        // The alias of an AWS managed key, a name no template can create.
        "AWS::KMS::Alias" => name.starts_with("alias/aws/"),
        "AWS::ElastiCache::ParameterGroup"
        | "AWS::RDS::DBParameterGroup"
        | "AWS::RDS::DBClusterParameterGroup"
        | "AWS::RDS::OptionGroup"
        | "AWS::Redshift::ClusterParameterGroup"
        | "AWS::DAX::ParameterGroup"
        | "AWS::MemoryDB::ParameterGroup"
        | "AWS::Neptune::DBParameterGroup"
        | "AWS::Neptune::DBClusterParameterGroup"
        | "AWS::DocDB::DBClusterParameterGroup" => last.starts_with("default"),
        "AWS::GameLift::Location" => !last.starts_with("custom-"),
        "AWS::MediaLive::CloudWatchAlarmTemplate"
        | "AWS::MediaLive::CloudWatchAlarmTemplateGroup"
        | "AWS::MediaLive::EventBridgeRuleTemplate"
        | "AWS::MediaLive::EventBridgeRuleTemplateGroup" => last.starts_with("aws-"),
        "AWS::AppRunner::AutoScalingConfiguration"
        | "AWS::AppRunner::ObservabilityConfiguration" => name.contains("/DefaultConfiguration/"),
        "AWS::Cassandra::Keyspace" => last.starts_with("system"),
        "AWS::IoT::DomainConfiguration" => last.starts_with("iot:"),
        "AWS::IoT::EncryptionConfiguration" => true,
        "AWS::MemoryDB::ACL" => last == "open-access",
        "AWS::Events::EventBus" => last == "default",
        // The default opt-out list and its empty policy exist in every account.
        "AWS::SMSVOICE::OptOutList" | "AWS::SMSVOICE::ResourcePolicy" => last == "Default",
        // Permissions AWS owns have `aws` as their account.
        "AWS::RAM::Permission" => {
            last.starts_with("AWSRAM") || name.contains(":ram::aws:permission/")
        }
        "AWS::MemoryDB::User" => last == "default",
        // ElastiCache creates `default` and the `default.` IAM users and groups; a `.`
        // is not allowed in a name of one's own.
        "AWS::ElastiCache::User" | "AWS::ElastiCache::UserGroup" => {
            last == "default" || last.starts_with("default.")
        }
        // AWS AppConfig's own extensions are named `AWS.`.
        "AWS::AppConfig::Extension" => last.starts_with("AWS."),
        // X-Ray's default group and sampling rule exist in every account.
        "AWS::XRay::SamplingRule" => last == "Default",
        "AWS::XRay::Group" => last == "Default" || name.contains(":group/Default/"),
        "AWS::CloudTrail::Channel" => name.contains("/aws-service-channel/"),
        // SSM reserves these prefixes for documents Amazon owns.
        "AWS::SSM::Document" => {
            let l = last.to_ascii_lowercase();
            ["aws", "amazon", "amzn"].iter().any(|p| l.starts_with(p))
        }
        "AWS::Logs::LogStream" => true,
        "AWS::Scheduler::ScheduleGroup" => last == "default",
        "AWS::S3::StorageLens" => last == "default-account-dashboard",
        "AWS::Billing::BillingView" => last == "primary",
        "AWS::Athena::WorkGroup" => last == "primary",
        "AWS::ECS::CapacityProvider" => last == "FARGATE" || last == "FARGATE_SPOT",
        // AWS Control Tower and Amazon EC2 Auto Scaling create these in the accounts they
        // manage, and do so again in the target.
        "AWS::Config::ConfigRule" => last.starts_with("AWSControlTower_"),
        "AWS::Events::Rule" => {
            last == "AWSControlTowerManagedRule" || last == "AutoScalingManagedRule"
        }
        _ => false,
    };
    owned.then(|| format!("{} {last}", r.kind))
}

/// `prefix.member.N.ResourceType` and the identifier map of each resource.
fn resource_params(prefix: &str, rs: &[Resource]) -> Vec<(String, String)> {
    let mut p = Vec::new();
    for (n, r) in rs.iter().enumerate() {
        let m = format!("{prefix}.member.{}", n + 1);
        p.push((format!("{m}.ResourceType"), r.kind.clone()));
        for (e, (k, v)) in r.id.iter().enumerate() {
            p.push((
                format!("{m}.ResourceIdentifier.entry.{}.key", e + 1),
                k.clone(),
            ));
            p.push((
                format!("{m}.ResourceIdentifier.entry.{}.value", e + 1),
                v.clone(),
            ));
        }
    }
    p
}

/// A file name for a stack: its name with characters other than letters, digits, `-`
/// and `_` replaced.
fn file_name(s: &str) -> String {
    let n: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if n.is_empty() {
        "stack".into()
    } else if crate::workloads::reserved_on_windows(&n) {
        format!("{n}_")
    } else {
        n
    }
}

/// A logical ID no other has, ignoring case, since the CDK app's variable names are
/// derived from it: alphanumeric, with a number appended where needed.
fn unique_logical(base: &str, taken: &mut BTreeSet<String>) -> String {
    let mut n = base.to_string();
    let mut i = 2;
    while !taken.insert(n.to_ascii_lowercase()) {
        n = format!("{base}{i}");
        i += 1;
    }
    n
}

/// Points `Ref`, `Fn::GetAtt` and `DependsOn` in `v` at the new names in `rename`.
fn rename_refs(v: &mut serde_json::Value, rename: &BTreeMap<String, String>) {
    use serde_json::Value;
    match v {
        Value::Object(o) => {
            for (k, x) in o.iter_mut() {
                match (k.as_str(), &mut *x) {
                    ("Ref" | "DependsOn", Value::String(n)) => {
                        if let Some(new) = rename.get(n.as_str()) {
                            *n = new.clone();
                        }
                    }
                    ("Fn::GetAtt" | "DependsOn", Value::Array(a)) if !a.is_empty() => {
                        let all = k == "DependsOn";
                        for (i, e) in a.iter_mut().enumerate() {
                            if let Value::String(n) = e
                                && (all || i == 0)
                                && let Some(new) = rename.get(n.as_str())
                            {
                                *n = new.clone();
                            }
                        }
                    }
                    _ => rename_refs(x, rename),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rename_refs(x, rename)),
        _ => {}
    }
}

/// A file name no other has, ignoring case, as on Windows and macOS.
fn unique(base: &str, taken: &mut BTreeSet<String>) -> String {
    let mut n = base.to_string();
    let mut i = 2;
    while !taken.insert(n.to_ascii_lowercase()) {
        n = format!("{base}-{i}");
        i += 1;
    }
    n
}

/// How long ago an ISO 8601 UTC time such as `2026-12-17T18:05:11.123Z` was.
fn age(t: &str, now: std::time::SystemTime) -> Option<Duration> {
    let (date, time) = t.split_once('T')?;
    let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let hms: Vec<i64> = time
        .trim_end_matches('Z')
        .split(['+', '.'])
        .next()?
        .split(':')
        .filter_map(|x| x.parse().ok())
        .collect();
    let [h, mi, s] = hms[..] else { return None };
    // Days from 1970-01-01 (proleptic Gregorian).
    let (y2, m2) = if m <= 2 { (y - 1, m + 12) } else { (y, m) };
    let days = 365 * y2 + y2 / 4 - y2 / 100 + y2 / 400 + (153 * (m2 - 3) + 2) / 5 + day - 719469;
    let then = days * 86400 + h * 3600 + mi * 60 + s;
    let now = now.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
    (now >= then).then(|| Duration::from_secs((now - then) as u64))
}

/// The IAM actions discover needs, for the guard below and the IAM policy.
/// Resource Explorer `ListResources` is authorized by `resource-explorer-2:Search`.
#[cfg(test)]
pub(crate) const CALLS: &[&str] = &[
    "cloudformation:DescribeStacks",
    "cloudformation:GetTemplate",
    "cloudformation:ListResourceScans",
    "cloudformation:StartResourceScan",
    "cloudformation:DescribeResourceScan",
    "cloudformation:ListResourceScanResources",
    "cloudformation:ListResourceScanRelatedResources",
    "cloudformation:CreateGeneratedTemplate",
    "cloudformation:DescribeGeneratedTemplate",
    "cloudformation:GetGeneratedTemplate",
    "cloudformation:DeleteGeneratedTemplate",
    "ssm:ListDocuments",
    "kms:ListAliases",
    "resource-explorer-2:Search",
    "tag:GetResources",
    "route53:GetHostedZone",
    "s3:ListAllMyBuckets",
    "ec2:DescribeRegions",
    "cloudformation:ListStacks",
    "cloudformation:ListStackResources",
    "rds:DescribeDBClusters",
    "rds:DescribeDBInstances",
    "rds:DescribeDBClusterParameterGroups",
    "rds:DescribeDBParameterGroups",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::aws_call::Outcome;

    /// An operation and its parameters.
    type Recorded = (String, Vec<(String, String)>);

    /// The IAM action that authorizes `op` of the service with this endpoint prefix.
    fn iam_action(prefix: &str, op: &str) -> String {
        match (prefix, op) {
            ("s3", "ListBuckets") => "s3:ListAllMyBuckets".into(),
            ("resource-explorer-2", "ListResources") => "resource-explorer-2:Search".into(),
            ("tagging", _) => format!("tag:{op}"),
            _ => format!("{prefix}:{op}"),
        }
    }

    #[test]
    fn every_call_discover_makes_is_in_the_policy() {
        // A run with a tag, an S3 bucket and an IAM role, which makes the most calls.
        let out = tmp("calls");
        let _ = std::fs::remove_dir_all(&out);
        let mut f = fake();
        f.answers.insert(
            "ListResourceScanResources",
            format!(
                "<Resources>{}{}</Resources>",
                scanned("AWS::S3::Bucket", "BucketName", "logs", false),
                scanned("AWS::IAM::Role", "RoleName", "app-role", false),
            ),
        );
        f.answers
            .insert("GetResources", r#"{"ResourceTagMappingList":[]}"#.into());
        let mut o = options(out.clone());
        o.tag = Some(("team".into(), None));
        discover(&f, "111122223333", &o).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        // The RDS engine lookup, in two pages.
        let mut r = fake();
        r.answers.insert(
            "DescribeDBClusters",
            "<DBClusters><DBCluster><DBClusterIdentifier>graph</DBClusterIdentifier><Engine>neptune</Engine></DBCluster></DBClusters><Marker>m1</Marker>".into(),
        );
        r.answers
            .insert("DescribeDBInstances", "<DBInstances></DBInstances>".into());
        r.answers.insert(
            "DescribeDBClusterParameterGroups",
            "<DBClusterParameterGroups><DBClusterParameterGroup><DBClusterParameterGroupName>p</DBClusterParameterGroupName><DBParameterGroupFamily>docdb5.0</DBParameterGroupFamily></DBClusterParameterGroup></DBClusterParameterGroups>".into(),
        );
        r.answers.insert(
            "DescribeDBParameterGroups",
            "<DBParameterGroups></DBParameterGroups>".into(),
        );
        let engines = rds_engines(&r).unwrap();
        assert_eq!(
            engines[&("DBCluster".to_string(), "graph".to_string())],
            "Neptune"
        );
        assert_eq!(
            engines[&("DBClusterParameterGroup".to_string(), "p".to_string())],
            "DocDB"
        );
        let pages = r
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(o, _)| o == "DescribeDBClusters")
            .count();
        assert_eq!(pages, 2, "the marker is followed until it repeats");
        let mut seen = f.actions.lock().unwrap().clone();
        seen.extend(r.actions.lock().unwrap().iter().cloned());
        for a in &seen {
            assert!(
                CALLS.contains(&a.as_str()),
                "{a} is called but not in CALLS"
            );
        }
        assert!(seen.len() >= 16, "{seen:?}");
    }

    /// Answers each operation from a table and records every call.
    struct Fake {
        answers: BTreeMap<&'static str, String>,
        calls: std::sync::Mutex<Vec<Recorded>>,
        /// Templates of more resources than this fail as too large.
        max: usize,
        /// A resource deleted after the scan, by identifier: its templates fail.
        gone: Option<&'static str>,
        /// The `ListStacks` answer of the other Regions.
        elsewhere: Option<String>,
        /// The IAM action of every call answered.
        actions: std::sync::Mutex<BTreeSet<String>>,
    }

    impl Call for Fake {
        fn call(&self, svc: &Service, op: &str, _: &str, _: &str, p: &[(&str, &str)]) -> Outcome {
            self.actions
                .lock()
                .unwrap()
                .insert(iam_action(&svc.endpoint_prefix, op));
            self.calls.lock().unwrap().push((
                op.into(),
                p.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
            ));
            if op == "DescribeGeneratedTemplate" {
                let name = p[0].1;
                let calls = self.calls.lock().unwrap();
                let (_, create) = calls
                    .iter()
                    .find(|(o, c)| {
                        o == "CreateGeneratedTemplate"
                            && c.iter()
                                .any(|(k, v)| k == "GeneratedTemplateName" && v == name)
                    })
                    .unwrap();
                let n = create
                    .iter()
                    .filter(|(k, _)| k.ends_with(".ResourceType"))
                    .count();
                if n > self.max {
                    return Outcome::Ok("<Status>FAILED</Status><StatusReason>Template size limit of 1 MB is exceeded.</StatusReason>".into());
                }
                if let Some(g) = self.gone
                    && create.iter().any(|(_, v)| v == g)
                {
                    return Outcome::Ok("<Status>FAILED</Status><StatusReason>1 resource(s) no longer exist. They may have been terminated or replaced since the scan was completed.</StatusReason>".into());
                }
            }
            match self.answers.get(op) {
                Some(b) => Outcome::Ok(b.clone()),
                None => Outcome::Error(format!("unexpected {op}")),
            }
        }
        /// Another Region answers from `elsewhere`, or with no stacks.
        fn in_region(&self, _: &str) -> Result<Self> {
            let mut answers = self.answers.clone();
            answers.insert(
                "ListStacks",
                self.elsewhere
                    .clone()
                    .unwrap_or_else(|| "<StackSummaries></StackSummaries>".into()),
            );
            Ok(Fake {
                answers,
                calls: std::sync::Mutex::new(Vec::new()),
                max: self.max,
                gone: self.gone,
                elsewhere: None,
                actions: std::sync::Mutex::new(BTreeSet::new()),
            })
        }
    }

    fn scanned(kind: &str, key: &str, value: &str, managed: bool) -> String {
        format!(
            "<member><ResourceType>{kind}</ResourceType><ResourceIdentifier><entry><key>{key}</key><value>{value}</value></entry></ResourceIdentifier><ManagedByStack>{managed}</ManagedByStack></member>"
        )
    }

    fn fake() -> Fake {
        let mut a = BTreeMap::new();
        a.insert(
            "DescribeStacks",
            "<DescribeStacksResult><Stacks><member><StackName>app</StackName><StackStatus>UPDATE_COMPLETE</StackStatus><Tags><member><Key>team</Key><Value>a</Value></member></Tags></member><member><StackName>gone</StackName><StackStatus>DELETE_COMPLETE</StackStatus></member></Stacks></DescribeStacksResult>".to_string(),
        );
        a.insert(
            "GetTemplate",
            "<TemplateBody>Resources:\n  B:\n    Type: AWS::S3::Bucket\n</TemplateBody>"
                .to_string(),
        );
        a.insert(
            "ListResourceScans",
            "<ResourceScanSummaries></ResourceScanSummaries>".to_string(),
        );
        a.insert(
            "StartResourceScan",
            "<ResourceScanId>arn:scan</ResourceScanId>".to_string(),
        );
        a.insert(
            "DescribeResourceScan",
            "<Status>COMPLETE</Status>".to_string(),
        );
        a.insert(
            "ListResourceScanResources",
            format!(
                "<Resources>{}{}{}{}</Resources>",
                scanned("AWS::S3::Bucket", "BucketName", "logs", false),
                scanned("AWS::S3::Bucket", "BucketName", "in-stack", true),
                scanned(
                    "AWS::CloudFormation::Stack",
                    "StackId",
                    "arn:aws:cloudformation:eu-central-1:111122223333:stack/app/1",
                    false
                ),
                scanned(
                    "AWS::IAM::Role",
                    "RoleName",
                    "AWSServiceRoleForSupport",
                    false
                ),
            ),
        );
        a.insert(
            "ListResourceScanRelatedResources",
            format!(
                "<RelatedResources>{}</RelatedResources>",
                scanned("AWS::S3::BucketPolicy", "Bucket", "logs", false)
            ),
        );
        a.insert(
            "CreateGeneratedTemplate",
            "<GeneratedTemplateId>arn:t</GeneratedTemplateId>".to_string(),
        );
        a.insert(
            "DescribeGeneratedTemplate",
            "<Status>COMPLETE</Status><Resources><member><LogicalResourceId>Logs</LogicalResourceId><ResourceType>AWS::S3::Bucket</ResourceType><ResourceIdentifier><entry><key>BucketName</key><value>logs</value></entry></ResourceIdentifier><ResourceStatus>COMPLETE</ResourceStatus><Warnings><member><Type>MUTUALLY_EXCLUSIVE_PROPERTIES</Type><Properties><member><PropertyPath>/Code/S3Bucket</PropertyPath><Required>true</Required></member></Properties></member></Warnings></member><member><LogicalResourceId>LogsPolicy</LogicalResourceId><ResourceType>AWS::S3::BucketPolicy</ResourceType><ResourceIdentifier><entry><key>Bucket</key><value>logs</value></entry></ResourceIdentifier><ResourceStatus>COMPLETE</ResourceStatus></member></Resources>".to_string(),
        );
        a.insert(
            "GetGeneratedTemplate",
            r#"<TemplateBody>{"Resources":{"Logs":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"logs"}},"LogsPolicy":{"Type":"AWS::S3::BucketPolicy","Properties":{"Bucket":"logs"}}}}</TemplateBody>"#.to_string(),
        );
        a.insert("DeleteGeneratedTemplate", String::new());
        a.insert(
            "ListBuckets",
            "<ListAllMyBucketsResult><Buckets><Bucket><Name>logs</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_string(),
        );
        a.insert(
            "DescribeRegions",
            "<regionInfo><item><regionName>eu-central-1</regionName></item><item><regionName>us-east-1</regionName></item></regionInfo>".to_string(),
        );
        a.insert(
            "ListStackResources",
            "<StackResourceSummaries><member><ResourceType>AWS::IAM::Role</ResourceType><PhysicalResourceId>bootstrap-role</PhysicalResourceId></member></StackResourceSummaries>".to_string(),
        );
        Fake {
            answers: a,
            calls: std::sync::Mutex::new(Vec::new()),
            max: usize::MAX,
            gone: None,
            elsewhere: None,
            actions: std::sync::Mutex::new(BTreeSet::new()),
        }
    }

    fn options(out: PathBuf) -> Options {
        Options {
            out,
            tag: None,
            group_by: None,
            wait: Duration::from_secs(5),
            poll: Duration::from_millis(1),
        }
    }

    fn discover(f: &Fake, account: &str, o: &Options) -> Result<Discovery> {
        let mut d = Discovery::new(account, "eu-central-1");
        run(f, o, &mut d).map(|()| d)
    }

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "preflight-cli-discover-{name}-{}",
            std::process::id()
        ))
    }

    #[test]
    fn a_scan_in_progress_is_waited_for_and_a_template_not_deleted_is_reported() {
        let out = tmp("running");
        let _ = std::fs::remove_dir_all(&out);
        let mut f = fake();
        f.answers.insert(
            "ListResourceScans",
            "<ResourceScanSummaries><member><ResourceScanId>arn:running</ResourceScanId><Status>IN_PROGRESS</Status></member></ResourceScanSummaries>".into(),
        );
        f.answers.remove("DeleteGeneratedTemplate");
        let d = discover(&f, "1", &options(out.clone())).unwrap();
        let calls = f.calls.lock().unwrap();
        assert!(!calls.iter().any(|(o, _)| o == "StartResourceScan"));
        assert!(
            calls
                .iter()
                .any(|(o, p)| o == "DescribeResourceScan" && p[0].1 == "arn:running")
        );
        assert!(d.resource_scan.as_ref().unwrap().reused);
        let left: Vec<&Unread> = d
            .not_generated
            .iter()
            .filter(|u| u.reason.contains("was not deleted"))
            .collect();
        assert_eq!(left.len(), 1, "{:?}", d.not_generated);
        assert!(left[0].stack.starts_with("preflight-cli-"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_name_two_batches_use_is_renamed_with_its_references() {
        let rename = BTreeMap::from([("Role".to_string(), "Role2".to_string())]);
        let mut v = serde_json::json!({
            "Properties": { "Role": { "Fn::GetAtt": ["Role", "Arn"] }, "Name": { "Ref": "Role" }, "Other": "Role" },
            "DependsOn": ["Role", "Bucket"]
        });
        rename_refs(&mut v, &rename);
        assert_eq!(
            v,
            serde_json::json!({
                "Properties": { "Role": { "Fn::GetAtt": ["Role2", "Arn"] }, "Name": { "Ref": "Role2" }, "Other": "Role" },
                "DependsOn": ["Role2", "Bucket"]
            })
        );
    }

    #[test]
    fn stack_files_differ_in_more_than_case_and_avoid_device_names() {
        let mut taken = BTreeSet::new();
        assert_eq!(unique(&file_name("App"), &mut taken), "App");
        assert_eq!(unique(&file_name("app"), &mut taken), "app-2");
        assert_eq!(file_name("CON"), "CON_");
        assert_eq!(crate::workloads::slug("com1"), "com1-workload");
    }

    #[test]
    fn writes_stack_and_generated_templates_and_deletes_the_generated_one() {
        let out = tmp("all");
        let _ = std::fs::remove_dir_all(&out);
        let f = fake();
        let d = discover(&f, "111122223333", &options(out.clone())).unwrap();
        assert_eq!(d.stacks.len(), 1, "a deleted stack is not read");
        assert!(out.join("stacks/app.yaml").is_file());
        let s = d.resource_scan.as_ref().unwrap();
        // The stack itself counts as covered by its template under `stacks/`.
        assert_eq!((s.resources, s.managed_by_stack, s.included), (4, 2, 2));
        assert_eq!(s.aws_managed, ["AWS::IAM::Role AWSServiceRoleForSupport"]);
        assert_eq!(d.workloads.len(), 1, "the policy belongs to its bucket");
        assert_eq!(d.workloads[0].resources, 2);
        assert!(out.join(&d.workloads[0].file).is_file());
        assert!(d.scanned_ids.contains("in-stack"));
        assert_eq!(
            d.write_only["Logs"],
            [WriteOnly {
                kind: "MUTUALLY_EXCLUSIVE_PROPERTIES".into(),
                property: "/Code/S3Bucket".into(),
                required: true
            }]
        );
        let calls = f.calls.lock().unwrap();
        let create = calls
            .iter()
            .find(|(op, _)| op == "CreateGeneratedTemplate")
            .unwrap();
        assert!(create.1.contains(&(
            "Resources.member.1.ResourceIdentifier.entry.1.key".into(),
            "BucketName".into()
        )));
        assert!(create.1.contains(&(
            "TemplateConfiguration.DeletionPolicy".into(),
            "RETAIN".into()
        )));
        assert_eq!(calls.last().unwrap().0, "DeleteGeneratedTemplate");
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_template_over_1_mb_is_split_until_it_fits() {
        let out = tmp("split");
        let _ = std::fs::remove_dir_all(&out);
        let mut f = fake();
        f.max = 1;
        let d = discover(&f, "111122223333", &options(out.clone())).unwrap();
        assert!(d.not_generated.is_empty());
        let creates = f
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(op, _)| op == "CreateGeneratedTemplate")
            .count();
        assert_eq!(creates, 3, "one too large, then one per resource");
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_resource_deleted_after_the_scan_fails_alone() {
        let out = tmp("gone");
        let _ = std::fs::remove_dir_all(&out);
        let mut f = fake();
        f.gone = Some("logs");
        let d = discover(&f, "111122223333", &options(out.clone())).unwrap();
        // The bucket and its policy, which share the identifier: each is named alone.
        let reasons: Vec<&str> = d.not_generated.iter().map(|u| u.reason.as_str()).collect();
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("AWS::S3::Bucket logs: ")));
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("AWS::S3::BucketPolicy logs: "))
        );
        let creates = f
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(op, _)| op == "CreateGeneratedTemplate")
            .count();
        assert_eq!(creates, 3, "the batch, then one per resource");
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn the_tag_filters_stacks() {
        let out = tmp("stacks");
        let _ = std::fs::remove_dir_all(&out);
        let mut o = options(out.clone());
        o.tag = Some(("team".into(), Some("b".into())));
        let d = discover(&fake(), "111122223333", &o).unwrap();
        assert!(d.stacks.is_empty());
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn the_tag_also_selects_the_stacks_of_tagged_resources() {
        let out = tmp("owning");
        let _ = std::fs::remove_dir_all(&out);
        let mut f = fake();
        f.answers.insert(
            "GetResources",
            r#"{"ResourceTagMappingList":[{"ResourceARN":"arn:aws:s3:::b","Tags":[{"Key":"team","Value":"b"},{"Key":"aws:cloudformation:stack-name","Value":"app"}]}]}"#.into(),
        );
        let mut o = options(out.clone());
        o.tag = Some(("team".into(), Some("b".into())));
        let d = discover(&f, "111122223333", &o).unwrap();
        assert_eq!(d.stacks.len(), 1, "app manages a resource tagged team=b");
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        let calls = f.calls.lock().unwrap();
        let (_, p) = calls.iter().find(|(o, _)| o == "GetResources").unwrap();
        assert!(p[0].1.contains(r#""Values":["b"]"#), "{p:?}");
        drop(calls);
        // Without the Tagging API, the stack's own tag decides, and a note says so.
        let out2 = tmp("owning-denied");
        let _ = std::fs::remove_dir_all(&out2);
        let mut o = options(out2.clone());
        o.tag = Some(("team".into(), Some("b".into())));
        let d = discover(&fake(), "111122223333", &o).unwrap();
        assert!(d.stacks.is_empty());
        assert!(
            d.notes.iter().any(|n| n.contains("Tagging API")),
            "{:?}",
            d.notes
        );
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::remove_dir_all(&out2);
    }

    #[test]
    fn resources_of_other_regions_are_left_out() {
        let out = tmp("regions");
        let _ = std::fs::remove_dir_all(&out);
        let mut f = fake();
        f.answers.insert(
            "ListResourceScanResources",
            format!(
                "<Resources>{}{}{}{}</Resources>",
                scanned("AWS::S3::Bucket", "BucketName", "logs", false),
                scanned("AWS::S3::Bucket", "BucketName", "far-away", false),
                scanned("AWS::IAM::Role", "RoleName", "bootstrap-role", false),
                scanned("AWS::IAM::Role", "RoleName", "app-role", false),
            ),
        );
        f.answers.insert(
            "ListResourceScanRelatedResources",
            "<RelatedResources></RelatedResources>".into(),
        );
        f.elsewhere = Some(
            "<StackSummaries><member><StackName>CDKToolkit</StackName><StackStatus>CREATE_COMPLETE</StackStatus></member></StackSummaries>".into(),
        );
        let d = discover(&f, "111122223333", &options(out.clone())).unwrap();
        let s = d.resource_scan.as_ref().unwrap();
        assert_eq!(
            s.other_regions,
            [
                "AWS::IAM::Role bootstrap-role (managed by stack CDKToolkit in us-east-1)",
                "AWS::S3::Bucket far-away (a bucket in another Region)",
            ]
        );
        assert_eq!(s.included, 2, "logs and app-role");
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        let calls = f.calls.lock().unwrap();
        let (_, p) = calls.iter().find(|(o, _)| o == "ListBuckets").unwrap();
        assert!(p.contains(&("bucket-region".into(), "eu-central-1".into())));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn copies_under_other_engines_and_service_attachments_are_left_out() {
        use crate::workloads::Unit;
        let u = |logical: &str, kind: &str, id: &str, props: serde_json::Value| Unit {
            logical: logical.into(),
            kind: kind.into(),
            ids: vec![id.into()],
            body: serde_json::json!({ "Type": kind, "Properties": props }),
        };
        let mut d = Discovery {
            resource_scan: Some(ResourceScan {
                id: String::new(),
                reused: true,
                resources: 0,
                managed_by_stack: 0,
                aws_managed: Vec::new(),
                other_regions: Vec::new(),
                duplicates: Vec::new(),
                included: 5,
            }),
            ..Discovery::default()
        };
        let rds = BTreeSet::from(["orders-db".to_string(), "graph".to_string()]);
        // Without the RDS API, the properties decide.
        let units = vec![
            u(
                "Aurora",
                "AWS::Neptune::DBCluster",
                "orders-db",
                serde_json::json!({ "DBClusterParameterGroupName": "default.aurora-postgresql15" }),
            ),
            u(
                "Graph",
                "AWS::Neptune::DBCluster",
                "graph",
                serde_json::json!({ "DBClusterParameterGroupName": "default.neptune1.3" }),
            ),
            u(
                "GraphAsRds",
                "AWS::RDS::DBCluster",
                "graph",
                serde_json::json!({ "Engine": "neptune" }),
            ),
            u(
                "Rds",
                "AWS::RDS::DBCluster",
                "orders-db",
                serde_json::json!({ "Engine": "aurora-postgresql" }),
            ),
            u(
                "Lone",
                "AWS::DocDB::DBCluster",
                "docs",
                serde_json::json!({}),
            ),
        ];
        let kept: Vec<String> = drop_engine_shadows(units, &rds, None, &mut d)
            .into_iter()
            .map(|u| u.logical)
            .collect();
        assert_eq!(kept, ["Graph", "Rds", "Lone"]);
        let s = d.resource_scan.as_ref().unwrap();
        assert_eq!(s.included, 3);
        assert_eq!(s.duplicates.len(), 2);
        // With it, the engine decides, whatever the names say, and a subnet group goes
        // with the engine of the database that names it.
        let k = |kind: &str, name: &str| (kind.to_string(), name.to_string());
        let engines = BTreeMap::from([
            (k("DBCluster", "graph"), "Neptune".to_string()),
            (k("DBCluster", "orders-db"), "RDS".to_string()),
            (
                k("DBClusterParameterGroup", "graph-params"),
                "Neptune".to_string(),
            ),
        ]);
        let units = vec![
            u(
                "Graph",
                "AWS::Neptune::DBCluster",
                "graph",
                serde_json::json!({ "DBSubnetGroupName": "net" }),
            ),
            u(
                "GraphAsRds",
                "AWS::RDS::DBCluster",
                "graph",
                serde_json::json!({}),
            ),
            u(
                "Params",
                "AWS::Neptune::DBClusterParameterGroup",
                "graph-params",
                serde_json::json!({ "Family": "neptune1.3" }),
            ),
            u(
                "ParamsAsRds",
                "AWS::RDS::DBClusterParameterGroup",
                "graph-params",
                serde_json::json!({}),
            ),
            u(
                "Aurora",
                "AWS::Neptune::DBCluster",
                "orders-db",
                serde_json::json!({}),
            ),
            u(
                "Net",
                "AWS::Neptune::DBSubnetGroup",
                "net",
                serde_json::json!({}),
            ),
            u(
                "NetAsRds",
                "AWS::RDS::DBSubnetGroup",
                "net",
                serde_json::json!({}),
            ),
            u(
                "Other",
                "AWS::DocDB::DBSubnetGroup",
                "other",
                serde_json::json!({}),
            ),
            u(
                "OtherAsRds",
                "AWS::RDS::DBSubnetGroup",
                "other",
                serde_json::json!({}),
            ),
            u(
                "Options",
                "AWS::RDS::OptionGroup",
                "graph",
                serde_json::json!({}),
            ),
        ];
        let kept: Vec<String> = drop_engine_shadows(units, &rds, Some(&engines), &mut d)
            .into_iter()
            .map(|u| u.logical)
            .collect();
        assert_eq!(kept, ["Graph", "Params", "Net", "OtherAsRds", "Options"]);
        let units = vec![
            u(
                "Eni",
                "AWS::EC2::NetworkInterface",
                "eni-0a1b2c3d4e",
                serde_json::json!({ "Description": "mine" }),
            ),
            u(
                "Attach",
                "AWS::EC2::NetworkInterfaceAttachment",
                "ela-attach-0a1b2c3d",
                serde_json::json!({ "DeviceIndex": "1", "NetworkInterfaceId": { "Ref": "Eni" } }),
            ),
        ];
        let kept: Vec<String> = drop_service_owned(units, &mut d)
            .into_iter()
            .map(|u| u.logical)
            .collect();
        assert_eq!(kept, ["Eni"], "an attachment to no instance");
    }

    #[test]
    fn sibling_parameters_of_a_choice_default_to_empty() {
        let doc = serde_json::json!({
            "Parameters": { "K": { "Type": "String" }, "Z": { "Type": "String" }, "P": { "Type": "String" } },
            "Resources": {
                "Fn": { "Type": "AWS::Lambda::Function", "Properties": {
                    "Code": { "S3Key": { "Ref": "K" }, "ZipFile": { "Ref": "Z" } } } },
                "Db": { "Type": "AWS::RDS::DBInstance", "Properties": { "MasterUserPassword": { "Ref": "P" } } }
            }
        });
        let b = "<Resources><member><LogicalResourceId>Fn</LogicalResourceId><ResourceType>AWS::Lambda::Function</ResourceType><Warnings><member><Type>MUTUALLY_EXCLUSIVE_TYPES</Type><Properties><member><PropertyPath>Code/S3ObjectStorageMode</PropertyPath><Required>true</Required></member></Properties></member></Warnings></member><member><LogicalResourceId>Db</LogicalResourceId><ResourceType>AWS::RDS::DBInstance</ResourceType></member></Resources>";
        let g = batch(b, &doc);
        assert_eq!(g.parameters["K"]["Default"], "");
        assert_eq!(g.parameters["Z"]["Default"], "");
        assert!(
            g.parameters["P"].get("Default").is_none(),
            "a single value stays required"
        );
    }

    #[test]
    fn security_group_rules_that_name_groups_become_rules_of_their_own() {
        use crate::workloads::Unit;
        let sg = |logical: &str, id: &str, props: serde_json::Value| Unit {
            logical: logical.into(),
            kind: "AWS::EC2::SecurityGroup".into(),
            ids: vec![id.into()],
            body: serde_json::json!({ "Type": "AWS::EC2::SecurityGroup", "Properties": props }),
        };
        let mut d = Discovery::new("111122223333", "eu-central-1");
        let units = vec![
            sg(
                "App",
                "sg-0aaaaaaaaa",
                serde_json::json!({
                "GroupName": "app",
                "SecurityGroupIngress": [
                    { "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "SourceSecurityGroupId": "sg-0aaaaaaaaa", "SourceSecurityGroupOwnerId": "111122223333" },
                    { "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "10.0.0.0/8" }],
                "SecurityGroupEgress": [{ "IpProtocol": "-1", "DestinationSecurityGroupId": "sg-0bbbbbbbbb" }] }),
            ),
            sg(
                "Default",
                "sg-0ccccccccc",
                serde_json::json!({
                "GroupName": "default",
                "SecurityGroupIngress": [
                    { "IpProtocol": "-1", "SourceSecurityGroupId": "sg-0ccccccccc" },
                    { "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "CidrIp": "0.0.0.0/0" }] }),
            ),
        ];
        let out = split_security_group_rules(units, &mut d);
        let names: Vec<&str> = out.iter().map(|u| u.logical.as_str()).collect();
        assert_eq!(names, ["App", "AppIngress", "Default", "DefaultIngress"]);
        let p = &out[0].body["Properties"];
        assert_eq!(
            p["SecurityGroupIngress"].as_array().unwrap().len(),
            1,
            "the CIDR rule stays"
        );
        assert_eq!(
            p["SecurityGroupEgress"].as_array().unwrap().len(),
            1,
            "the last egress rule stays"
        );
        assert_eq!(out[1].body["Properties"]["GroupId"], "sg-0aaaaaaaaa");
        assert!(
            out[1].body["Properties"]
                .get("SourceSecurityGroupOwnerId")
                .is_none()
        );
        assert!(
            out[2].body["Properties"]
                .get("SecurityGroupIngress")
                .is_none()
        );
        assert_eq!(
            out[3].body["Properties"]["FromPort"], 80,
            "only the rule EC2 did not add"
        );
        assert_eq!(d.notes.len(), 1, "no allow-all egress: {:?}", d.notes);
    }

    #[test]
    fn export_names_stay_what_imports_name_where_a_logical_id_holds_the_account() {
        let export = "discovered-Bucket111122223333";
        let mut t = serde_json::json!({
            "Resources": {
                "Fn": { "Type": "AWS::Lambda::Function", "Properties": {
                    "Env": { "Fn::ImportValue": export },
                    "Role": "arn:aws:iam::111122223333:role/r" } } },
            "Outputs": { "Bucket111122223333Export": {
                "Value": { "Ref": "Bucket111122223333" }, "Export": { "Name": export } } }
        });
        for_the_target(&mut t, "111122223333", "eu-west-1");
        assert_eq!(
            t["Outputs"]["Bucket111122223333Export"]["Export"]["Name"],
            serde_json::json!(export)
        );
        let p = &t["Resources"]["Fn"]["Properties"];
        assert_eq!(p["Env"], serde_json::json!({ "Fn::ImportValue": export }));
        assert_eq!(
            p["Role"],
            serde_json::json!({ "Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/r" })
        );
    }

    #[test]
    fn a_volume_an_instance_launched_with_is_left_out() {
        use crate::workloads::Unit;
        let u = |logical: &str, kind: &str, id: &str, props: serde_json::Value| Unit {
            logical: logical.into(),
            kind: kind.into(),
            ids: vec![id.into()],
            body: serde_json::json!({ "Type": kind, "Properties": props }),
        };
        let units = vec![
            u(
                "I",
                "AWS::EC2::Instance",
                "i-0a1b2c3d4e",
                serde_json::json!({
                "BlockDeviceMappings": [{ "DeviceName": "/dev/xvda", "Ebs": { "VolumeSize": 8 } }] }),
            ),
            u(
                "Root",
                "AWS::EC2::Volume",
                "vol-0aaaaaaaa",
                serde_json::json!({ "Size": 8 }),
            ),
            u(
                "RootAt",
                "AWS::EC2::VolumeAttachment",
                "a",
                serde_json::json!({
                "Device": "/dev/xvda", "InstanceId": { "Ref": "I" }, "VolumeId": { "Ref": "Root" } }),
            ),
            u(
                "Data",
                "AWS::EC2::Volume",
                "vol-0bbbbbbbb",
                serde_json::json!({ "Size": 100 }),
            ),
            u(
                "DataAt",
                "AWS::EC2::VolumeAttachment",
                "b",
                serde_json::json!({
                "Device": "/dev/sdf", "InstanceId": "i-0a1b2c3d4e", "VolumeId": "vol-0bbbbbbbb" }),
            ),
        ];
        let mut d = Discovery::new("111122223333", "eu-west-1");
        let kept: Vec<String> = drop_service_owned(units, &mut d)
            .into_iter()
            .map(|u| u.logical)
            .collect();
        assert_eq!(kept, ["I", "Data", "DataAt"]);
    }

    #[test]
    fn the_association_of_a_vpcs_primary_cidr_block_is_left_out() {
        use crate::workloads::Unit;
        let u = |logical: &str, kind: &str, id: &str, props: serde_json::Value| Unit {
            logical: logical.into(),
            kind: kind.into(),
            ids: vec![id.into()],
            body: serde_json::json!({ "Type": kind, "Properties": props }),
        };
        let units = vec![
            u(
                "Vpc",
                "AWS::EC2::VPC",
                "vpc-0a1b2c3d",
                serde_json::json!({ "CidrBlock": "10.0.0.0/16" }),
            ),
            u(
                "Primary",
                "AWS::EC2::VPCCidrBlock",
                "vpc-cidr-assoc-0a",
                serde_json::json!({
                "VpcId": { "Ref": "Vpc" }, "CidrBlock": "10.0.0.0/16" }),
            ),
            u(
                "Extra",
                "AWS::EC2::VPCCidrBlock",
                "vpc-cidr-assoc-0b",
                serde_json::json!({
                "VpcId": "vpc-0a1b2c3d", "CidrBlock": "10.1.0.0/16" }),
            ),
            u(
                "V6",
                "AWS::EC2::VPCCidrBlock",
                "vpc-cidr-assoc-0c",
                serde_json::json!({
                "VpcId": "vpc-0a1b2c3d", "AmazonProvidedIpv6CidrBlock": true }),
            ),
        ];
        let mut d = Discovery::new("111122223333", "eu-west-1");
        let kept: Vec<String> = drop_service_owned(units, &mut d)
            .into_iter()
            .map(|u| u.logical)
            .collect();
        assert_eq!(kept, ["Vpc", "Extra", "V6"]);
    }

    #[test]
    fn settings_that_name_an_aws_managed_key_take_its_alias_or_go() {
        use crate::workloads::Unit;
        let key = "1234abcd-12ab-34cd-56ef-1234567890ab";
        let vault = Unit {
            logical: "Vault".into(),
            kind: "AWS::Backup::BackupVault".into(),
            ids: vec!["v".into()],
            body: serde_json::json!({ "Type": "AWS::Backup::BackupVault", "Properties": {
                "BackupVaultName": "v",
                "EncryptionKeyArn": { "Fn::Sub": format!("arn:${{AWS::Partition}}:kms:${{AWS::Region}}:${{AWS::AccountId}}:key/{key}") },
                "Nested": { "KmsKeyId": key, "Other": "kept" },
                "AccessPolicy": { "Resource": format!("arn:aws:kms:eu-west-1:111122223333:key/{key}") } } }),
        };
        let keys = BTreeMap::from([(key.to_string(), "alias/aws/backup".to_string())]);
        let out = unset_managed_keys(vec![vault], &keys);
        assert_eq!(
            out[0].body["Properties"],
            serde_json::json!({
                "BackupVaultName": "v",
                "Nested": { "KmsKeyId": "alias/aws/backup", "Other": "kept" },
                "AccessPolicy": { "Resource": format!("arn:aws:kms:eu-west-1:111122223333:key/{key}") } })
        );
    }

    #[test]
    fn a_layer_or_function_the_templates_do_not_hold_is_noted() {
        use crate::workloads::Unit;
        let u = |logical: &str, kind: &str, id: &str, props: serde_json::Value| Unit {
            logical: logical.into(),
            kind: kind.into(),
            ids: vec![id.into()],
            body: serde_json::json!({ "Type": kind, "Properties": props }),
        };
        let held = "arn:aws:lambda:eu-west-1:111122223333:layer:held:1";
        let units = vec![
            u(
                "Held",
                "AWS::Lambda::LayerVersion",
                held,
                serde_json::json!({}),
            ),
            u(
                "Fn",
                "AWS::Lambda::Function",
                "fn-a",
                serde_json::json!({ "Layers": [
                    held,
                    "arn:aws:lambda:eu-west-1:111122223333:layer:gone:2",
                    "arn:aws:lambda:eu-west-1:444455556666:layer:public:7",
                    { "Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:layer:subbed:3" },
                    { "Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:layer:held:1" } ] }),
            ),
        ];
        let mut units = units;
        units.push(u(
            "Fn2",
            "AWS::CloudFront::Function",
            "arn:aws:cloudfront::111122223333:function/Held",
            serde_json::json!({}),
        ));
        units.push(u(
            "Dist",
            "AWS::CloudFront::Distribution",
            "E1A2B3C4D5E6F7",
            serde_json::json!({ "DistributionConfig": {
                "DefaultCacheBehavior": { "FunctionAssociations": [
                    { "FunctionARN": { "Fn::Sub": "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:function/Held" } } ] },
                "CacheBehaviors": [{ "FunctionAssociations": [
                    { "FunctionARN": { "Fn::Sub": "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:function/Gone" } } ] }] } }),
        ));
        units.push(u(
            "Policy",
            "AWS::S3::BucketPolicy",
            "site",
            serde_json::json!({ "PolicyDocument": { "Statement": [{ "Principal": { "AWS": {
                "Fn::Sub": "arn:${AWS::Partition}:iam::cloudfront:user/CloudFront Origin Access Identity E1OAIGONE0001" } } }] } }),
        ));
        let notes = missing_dependencies(&units, "111122223333");
        assert_eq!(notes.len(), 4, "{notes:?}");
        assert!(
            notes[1].starts_with("CloudFront origin access identity E1OAIGONE0001 ")
                && notes[1].ends_with("site")
        );
        assert!(
            notes[0].starts_with("CloudFront function Gone ")
                && notes[0].ends_with("E1A2B3C4D5E6F7")
        );
        for layer in ["layer:gone:2", "layer:subbed:3"] {
            assert!(
                notes[2..]
                    .iter()
                    .any(|n| n.contains(layer) && n.ends_with("fn-a")),
                "{layer}"
            );
        }
    }

    #[test]
    fn a_default_group_without_its_vpc_is_left_out_and_its_rules_noted() {
        use crate::workloads::Unit;
        let u = |logical: &str, kind: &str, ids: &[&str], props: serde_json::Value| Unit {
            logical: logical.into(),
            kind: kind.into(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
            body: serde_json::json!({ "Type": kind, "Properties": props }),
        };
        let mut d = Discovery::new("111122223333", "eu-central-1");
        let units = vec![
            u(
                "Vpc",
                "AWS::EC2::VPC",
                &["vpc-0a1b2c3d"],
                serde_json::json!({}),
            ),
            u(
                "Kept",
                "AWS::EC2::SecurityGroup",
                &["sg-0aaaaaaaaa"],
                serde_json::json!({ "GroupName": "default", "VpcId": { "Ref": "Vpc" } }),
            ),
            u(
                "Gone",
                "AWS::EC2::SecurityGroup",
                &["sg-0bbbbbbbbb"],
                serde_json::json!({ "GroupName": "default", "VpcId": "vpc-0ffffffff" }),
            ),
            u(
                "GoneIngress",
                "AWS::EC2::SecurityGroupIngress",
                &[],
                serde_json::json!({ "GroupId": "sg-0bbbbbbbbb", "IpProtocol": "tcp" }),
            ),
        ];
        let kept: Vec<String> = drop_orphan_default_groups(units, &mut d)
            .into_iter()
            .map(|u| u.logical)
            .collect();
        assert_eq!(kept, ["Vpc", "Kept", "GoneIngress"]);
        assert!(
            d.notes[0]
                .starts_with("1 rule keeps the ID of the default security group sg-0bbbbbbbbb"),
            "{:?}",
            d.notes
        );
        // The IPv6 allow-all egress of an IPv6 VPC is EC2's own, and no note without the
        // IPv4 one.
        let mut d = Discovery::new("111122223333", "eu-central-1");
        let units = vec![u(
            "Default",
            "AWS::EC2::SecurityGroup",
            &["sg-0ccccccccc"],
            serde_json::json!({
            "GroupName": "default",
            "SecurityGroupIngress": [{ "IpProtocol": "-1", "SourceSecurityGroupId": "sg-0ccccccccc" }],
            "SecurityGroupEgress": [{ "IpProtocol": "-1", "CidrIpv6": "::/0" }] }),
        )];
        let out = split_security_group_rules(units, &mut d);
        assert_eq!(out.len(), 1, "no rule of EC2's own becomes a resource");
        assert_eq!(d.notes.len(), 1, "{:?}", d.notes);
        assert!(d.notes[0].contains("allow-all egress"));
        // In an IPv6 VPC, a default group without EC2's IPv6 egress rule gets a note.
        let mut d = Discovery::new("111122223333", "eu-central-1");
        let units = vec![
            u(
                "Cidr",
                "AWS::EC2::VPCCidrBlock",
                &["vpc-cidr-assoc-0a"],
                serde_json::json!({ "VpcId": "vpc-0dddddddd", "AmazonProvidedIpv6CidrBlock": true }),
            ),
            u(
                "Default",
                "AWS::EC2::SecurityGroup",
                &["sg-0dddddddd"],
                serde_json::json!({
                "GroupName": "default", "VpcId": "vpc-0dddddddd",
                "SecurityGroupIngress": [{ "IpProtocol": "-1", "SourceSecurityGroupId": "sg-0dddddddd" }],
                "SecurityGroupEgress": [{ "IpProtocol": "-1", "CidrIp": "0.0.0.0/0" }] }),
            ),
        ];
        split_security_group_rules(units, &mut d);
        assert_eq!(d.notes.len(), 1, "{:?}", d.notes);
        assert!(d.notes[0].contains("IPv6 allow-all egress"));
        // A default group whose `Ref` VPC is not in the templates goes too.
        let mut d = Discovery::new("111122223333", "eu-central-1");
        let units = vec![u(
            "G",
            "AWS::EC2::SecurityGroup",
            &["sg-0eeeeeeeee"],
            serde_json::json!({ "GroupName": "default", "VpcId": { "Ref": "Missing" } }),
        )];
        assert!(drop_orphan_default_groups(units, &mut d).is_empty());
    }

    #[test]
    fn discovery_json_follows_its_committed_schema() {
        crate::report::tests::assert_committed_schema::<Discovery>("discovery.schema.json");
        let d = Discovery::new("111122223333", "eu-central-1");
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["schema_version"], SCHEMA_VERSION);
        assert!(v.get("error").is_none() && v.get("notes").is_none());
    }

    #[test]
    fn a_full_directory_is_refused() {
        let out = tmp("full");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("x"), "").unwrap();
        assert!(discover(&fake(), "1", &options(out.clone())).is_err());
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn only_these_calls_change_anything() {
        for action in CALLS {
            let op = action.split(':').nth(1).unwrap();
            assert!(
                ["List", "Describe", "Get", "Search"]
                    .iter()
                    .any(|p| op.starts_with(p))
                    || WRITES.contains(&op),
                "{op}"
            );
        }
        let policy: serde_json::Value =
            serde_json::from_str(include_str!("../iam/preflight-cli-discover.json")).unwrap();
        let text = policy.to_string();
        for action in CALLS {
            assert!(
                text.contains(&format!("\"{action}\"")),
                "{action} is not in the policy"
            );
        }
    }

    #[test]
    fn resources_aws_provides_are_left_out() {
        let r = |kind: &str, v: &str| Resource {
            kind: kind.into(),
            id: vec![("Id".into(), v.into())],
        };
        for (kind, v) in [
            ("AWS::IAM::Role", "AWSServiceRoleForSupport"),
            (
                "AWS::CodeDeploy::DeploymentConfig",
                "CodeDeployDefault.AllAtOnce",
            ),
            ("AWS::RDS::DBParameterGroup", "default.postgres16"),
            ("AWS::MediaLive::CloudWatchAlarmTemplate", "aws-2887788"),
            ("AWS::Cassandra::Keyspace", "system_schema"),
            ("AWS::Logs::LogStream", "x"),
            (
                "AWS::RAM::Permission",
                "AWSRAMPermissionGlueAllTablesReadWriteForDatabase",
            ),
            (
                "AWS::SSM::Document",
                "AWSSupport-ShareEncryptedAMIOrEBSSnapshot",
            ),
            (
                "AWS::RAM::Permission",
                "arn:aws:ram::aws:permission/APIGatewayPrivateDomainNameManagementPolicyDefaultPermission",
            ),
            ("AWS::ElastiCache::User", "default.iam-user"),
            ("AWS::Athena::WorkGroup", "primary"),
            ("AWS::ECS::CapacityProvider", "FARGATE_SPOT"),
            ("AWS::Scheduler::ScheduleGroup", "default"),
            (
                "AWS::Config::ConfigRule",
                "AWSControlTower_AWS-GR_RESTRICTED_SSH",
            ),
            (
                "AWS::Events::Rule",
                "arn:aws:events:eu-central-1:111122223333:rule/AWSControlTowerManagedRule",
            ),
            ("AWS::ElastiCache::UserGroup", "default.iam-user-group"),
            (
                "AWS::AppConfig::Extension",
                "AWS.AppConfig.DeploymentNotificationsToEventBridge",
            ),
            (
                "AWS::XRay::SamplingRule",
                "arn:aws:xray:eu-central-1:111122223333:sampling-rule/Default",
            ),
        ] {
            assert!(aws_owned(&r(kind, v)).is_some(), "{kind} {v}");
        }
        for (kind, v) in [
            ("AWS::IAM::Role", "orders-fn"),
            ("AWS::RDS::DBParameterGroup", "orders-pg"),
            ("AWS::Cassandra::Keyspace", "orders"),
            ("AWS::S3::Bucket", "default-bucket"),
            ("AWS::ElastiCache::UserGroup", "default-app-group"),
            (
                "AWS::RAM::Permission",
                "arn:aws:ram:eu-central-1:111122223333:permission/app-share",
            ),
            ("AWS::AppConfig::Extension", "abc1234"),
            ("AWS::Athena::WorkGroup", "orders"),
            ("AWS::Config::ConfigRule", "orders-encrypted-volumes"),
        ] {
            assert!(aws_owned(&r(kind, v)).is_none(), "{kind} {v}");
        }
    }

    #[test]
    fn nested_members_stay_in_their_parent() {
        let b = "<member><a>1</a><Tags><member><Key>k</Key></member></Tags></member><member><a>2</a></member>";
        let m = blocks(b, "member");
        assert_eq!(m.len(), 2);
        assert!(m[0].contains("<Key>k</Key>"));
    }

    #[test]
    fn age_of_an_iso_time() {
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1_797_525_200);
        assert_eq!(
            age("2026-12-17T16:33:20Z", now),
            Some(Duration::from_secs(0))
        );
        assert_eq!(
            age("2026-12-17T15:33:20.500Z", now),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(age("garbage", now), None);
    }
}
