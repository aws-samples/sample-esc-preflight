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

/// What `discover` wrote, as `discovery.json` in the output directory.
#[derive(Debug, Default, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Discovery {
    pub account: String,
    pub region: String,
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
    /// Of those, the resources a stack already manages; their stack template covers them.
    pub managed_by_stack: usize,
    /// Resources AWS provides or creates itself, which no template creates, such as
    /// service-linked roles and service defaults, by type and name. Left out.
    pub aws_managed: Vec<String>,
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
pub fn run(
    caller: &(impl Call + Sync),
    account: &str,
    region: &str,
    o: &Options,
) -> Result<Discovery> {
    prepare_dir(&o.out)?;
    let cfn = service("cloudformation");
    let mut d = Discovery {
        account: account.into(),
        region: region.into(),
        ..Discovery::default()
    };
    crate::tui::phase("reading the templates of deployed stacks");
    read_stacks(caller, cfn, o, &mut d)?;
    generate(caller, cfn, o, &mut d)?;
    Ok(d)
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
/// carries the tag itself.
fn read_stacks(caller: &impl Call, cfn: &Service, o: &Options, d: &mut Discovery) -> Result<()> {
    let mut taken = BTreeSet::new();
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
            if !tagged {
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
    let managed = all.iter().filter(|r| managed_by_stack(r)).count();
    // The hosted zones of the selection, for their record sets.
    for r in &selected {
        let res = resource(r);
        if res.kind == "AWS::Route53::HostedZone"
            && let Some((_, id)) = res.id.first()
        {
            d.hosted_zones.push(id.clone());
        }
    }
    for r in &all {
        let res = resource(r);
        let ids: Vec<String> = res.id.into_iter().map(|(_, v)| v).collect();
        d.scanned_ids
            .extend(crate::workloads::distinctive(&ids).cloned());
    }
    let mut aws_managed = Vec::new();
    // In the order found, each batch of resources followed by the resources related to
    // it, so related resources tend to share a template and keep their references.
    let mut seen = BTreeSet::new();
    let mut keep = |r: &str, into: &mut Vec<Resource>| {
        if managed_by_stack(r) {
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
    // SSM documents other accounts share, such as those of AWS Marketplace partners,
    // are their owners' to create.
    if included.iter().any(|r| r.kind == "AWS::SSM::Document")
        && let Ok(own) = owned_documents(caller)
    {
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
    aws_managed.sort();
    aws_managed.dedup();
    d.resource_scan = Some(ResourceScan {
        id: scan_id,
        reused,
        resources: all.len(),
        managed_by_stack: managed,
        aws_managed,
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
                    match got {
                        Err(ScanError::DataSource(m))
                            if m.contains("size limit") && chunk.len() > 1 =>
                        {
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
    crate::tui::phase("grouping the resources into workloads");
    let key = o.group_by.clone();
    let workloads = crate::workloads::group(&units, &parameters, |u| {
        key.as_ref().and_then(|k| tag_value(&u.body, k))
    });
    for w in workloads {
        let file = format!("workloads/{}.json", w.name);
        let text = serde_json::to_string_pretty(&w.template).expect("serializable");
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
    let (keep, drop): (Vec<_>, Vec<_>) = units.into_iter().partition(|u| {
        let p = &u.body["Properties"];
        let attachment = u.kind == "AWS::EC2::NetworkInterfaceAttachment"
            && (p["DeviceIndex"].as_str() == Some("0")
                || p["NetworkInterfaceId"]
                    .as_str()
                    .is_some_and(|r| owned.contains(r)));
        !owned.contains(&u.logical) && !attachment
    });
    if let Some(s) = d.resource_scan.as_mut() {
        s.included -= drop.len();
        s.aws_managed.extend(
            drop.iter()
                .map(|u| format!("{} {}", u.kind, u.ids.first().cloned().unwrap_or_default())),
        );
        s.aws_managed.sort();
    }
    keep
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
                g.write_only.entry(id.clone()).or_default().push(WriteOnly {
                    kind: wk.clone(),
                    property: xml_first(&p, "PropertyPath").unwrap_or_default(),
                    required: xml_first(&p, "Required").as_deref() == Some("true"),
                });
            }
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
                "{what} did not complete within {} minutes; run discover again later into a new or empty directory, which waits for or reuses the scan",
                o.wait.as_secs() / 60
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
        "AWS::ElastiCache::ParameterGroup"
        | "AWS::RDS::DBParameterGroup"
        | "AWS::RDS::DBClusterParameterGroup"
        | "AWS::RDS::OptionGroup"
        | "AWS::Redshift::ClusterParameterGroup"
        | "AWS::DAX::ParameterGroup"
        | "AWS::MemoryDB::ParameterGroup" => last.starts_with("default"),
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
        "AWS::RAM::Permission" => last.starts_with("AWSRAM"),
        "AWS::MemoryDB::User" | "AWS::ElastiCache::User" => last == "default",
        "AWS::CloudTrail::Channel" => name.contains("/aws-service-channel/"),
        // SSM reserves these prefixes for documents Amazon owns.
        "AWS::SSM::Document" => {
            let l = last.to_ascii_lowercase();
            ["aws", "amazon", "amzn"].iter().any(|p| l.starts_with(p))
        }
        "AWS::Logs::LogStream" => true,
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
const CALLS: &[&str] = &[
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
    "resource-explorer-2:Search",
    "tag:GetResources",
    "route53:GetHostedZone",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::aws_call::Outcome;

    /// An operation and its parameters.
    type Recorded = (String, Vec<(String, String)>);

    /// Answers each operation from a table and records every call.
    struct Fake {
        answers: BTreeMap<&'static str, String>,
        calls: std::sync::Mutex<Vec<Recorded>>,
        /// Templates of more resources than this fail as too large.
        max: usize,
    }

    impl Call for Fake {
        fn call(&self, _: &Service, op: &str, _: &str, _: &str, p: &[(&str, &str)]) -> Outcome {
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
            }
            match self.answers.get(op) {
                Some(b) => Outcome::Ok(b.clone()),
                None => Outcome::Error(format!("unexpected {op}")),
            }
        }
        fn in_region(&self, _: &str) -> Result<Self> {
            unreachable!()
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
                "<Resources>{}{}{}</Resources>",
                scanned("AWS::S3::Bucket", "BucketName", "logs", false),
                scanned("AWS::S3::Bucket", "BucketName", "in-stack", true),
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
        Fake {
            answers: a,
            calls: std::sync::Mutex::new(Vec::new()),
            max: usize::MAX,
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
        let d = run(&f, "1", "eu-central-1", &options(out.clone())).unwrap();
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
        let d = run(&f, "111122223333", "eu-central-1", &options(out.clone())).unwrap();
        assert_eq!(d.stacks.len(), 1, "a deleted stack is not read");
        assert!(out.join("stacks/app.yaml").is_file());
        let s = d.resource_scan.as_ref().unwrap();
        assert_eq!((s.resources, s.managed_by_stack, s.included), (3, 1, 2));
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
        let d = run(&f, "111122223333", "eu-central-1", &options(out.clone())).unwrap();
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
    fn the_tag_filters_stacks() {
        let out = tmp("stacks");
        let _ = std::fs::remove_dir_all(&out);
        let mut o = options(out.clone());
        o.tag = Some(("team".into(), Some("b".into())));
        let d = run(&fake(), "111122223333", "eu-central-1", &o).unwrap();
        assert!(d.stacks.is_empty());
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_full_directory_is_refused() {
        let out = tmp("full");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("x"), "").unwrap();
        assert!(run(&fake(), "1", "eu-central-1", &options(out.clone())).is_err());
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
        ] {
            assert!(aws_owned(&r(kind, v)).is_some(), "{kind} {v}");
        }
        for (kind, v) in [
            ("AWS::IAM::Role", "orders-fn"),
            ("AWS::RDS::DBParameterGroup", "orders-pg"),
            ("AWS::Cassandra::Keyspace", "orders"),
            ("AWS::S3::Bucket", "default-bucket"),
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
