//! Groups the resources `discover` generated into workloads, one CloudFormation template
//! each, by how they refer to one another, and wires the references the IaC generator
//! wrote as literal IDs to `Ref` and `Fn::ImportValue`.
//!
//! A resource refers to another when a string value of its properties is the other's
//! identifier, or an ARN that ends with it. A resource whose own identifier names
//! another, such as a bucket policy, a CDK-style log group `/aws/lambda/<function>` or an
//! API stage, belongs to it. A workload is a resource nothing refers to and everything it
//! refers to, directly or not. A resource more than one workload uses is shared and goes
//! to the `shared` template, which the workloads import from.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

/// One resource of a generated template.
#[derive(Debug, Clone)]
pub struct Unit {
    pub logical: String,
    pub kind: String,
    /// The values of its primary identifier, such as a role name or a VPC ID.
    pub ids: Vec<String>,
    /// Its definition: `Type`, `Properties` and the policies.
    pub body: Value,
}

#[derive(Debug)]
pub struct Workload {
    pub name: String,
    pub shared: bool,
    pub template: Value,
    pub resources: Vec<String>,
    /// References wired to `Ref` or `Fn::ImportValue`.
    pub wired: usize,
    /// Workloads whose exports it imports.
    pub imports: BTreeSet<String>,
    /// What a person must set by hand before it deploys.
    pub notes: Vec<String>,
}

/// Prefix of the export names of the shared template.
pub const EXPORT_PREFIX: &str = "discovered";
/// CloudFormation quotas of a template: 500 resources, one of which the CDK app's stack
/// takes for its metadata, 200 outputs and 200 parameters.
const PER_STACK: usize = 499;
const MAX_OUTPUTS: usize = 200;
/// One less than CloudFormation's 200, for the `BootstrapVersion` parameter the CDK app
/// adds.
const MAX_PARAMETERS: usize = 199;
/// Bytes of compact JSON per template, well under the 1 MB a template in S3 can have,
/// for the indentation `cdk synth` and the CDK metadata add.
const MAX_BYTES: usize = 600_000;

/// The workloads of `units`, with each workload's parameters taken from `parameters`
/// (the generated templates' parameters, by name). `group` gives a resource's grouping
/// tag value, where `--group-by` names one: resources with the same value form one
/// workload.
pub fn group(
    units: &[Unit],
    parameters: &Map<String, Value>,
    group: impl Fn(&Unit) -> Option<String>,
) -> Vec<Workload> {
    let n = units.len();
    let index = index(units);
    // Resources a service creates with their owner, which the template refers to by an
    // attribute of the owner and does not create.
    let alias = aliases(units, &index);
    // Owner of each resource: itself, or the resource its identifier names.
    let owner: Vec<usize> = (0..n)
        .map(|i| {
            alias
                .get(&i)
                .map(|(a, _)| *a)
                .or_else(|| rule_group(units, &index, i))
                .or_else(|| owner_of(units, &index, i))
                .unwrap_or(i)
        })
        .collect();
    let root = |mut i: usize| {
        let mut seen = 0;
        while owner[i] != i && seen < n {
            i = owner[i];
            seen += 1;
        }
        i
    };
    let unit_of: Vec<usize> = (0..n).map(root).collect();
    // Edges between units, from references in properties.
    let mut out: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut incoming: BTreeSet<usize> = BTreeSet::new();
    // What each resource refers to, and whether another one may import it by ID.
    let mut refs: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut exportable = vec![false; n];
    let logical_of: BTreeMap<&str, usize> = units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.logical.as_str(), i))
        .collect();
    for (i, u) in units.iter().enumerate() {
        // A `Ref` the IaC generator wrote refers as much as a literal ID does.
        let props = u.body.get("Properties").unwrap_or(&Value::Null);
        let mut named = BTreeSet::new();
        collect_refs(props, &mut named);
        collect_getatts(props, &mut named);
        let by_ref: Vec<usize> = named
            .iter()
            .filter_map(|l| logical_of.get(l.as_str()).copied())
            .collect();
        let literal = leaves(props).into_iter().flat_map(|leaf| {
            referred(units, &index, leaf)
                .into_iter()
                .map(move |j| (Some(leaf), j))
        });
        // An origin access identity a policy names, which becomes a `Ref`.
        let mut oais = Vec::new();
        oai_ids(props, &mut oais);
        let by_oai: Vec<usize> =
            oais.iter()
                .filter_map(|id| {
                    index.get(id.as_str())?.iter().copied().find(|&j| {
                        units[j].kind == "AWS::CloudFront::CloudFrontOriginAccessIdentity"
                    })
                })
                .collect();
        // A generated ID inside an ARN, which `sub_ids` wires.
        let mut subs = Vec::new();
        sub_arns(props, &mut subs);
        let by_sub: Vec<usize> = subs
            .iter()
            .flat_map(|s| s.split([':', '/']))
            .filter(|p| p.len() >= 3 && !p.contains(['$', '{', '}']))
            .filter_map(|p| {
                index
                    .get(p)?
                    .iter()
                    .copied()
                    .find(|&j| j != i && generated(&units[j], p))
            })
            .collect();
        let by_ref = by_ref.into_iter().chain(by_oai).chain(by_sub);
        for (leaf, j) in literal.chain(by_ref.map(|j| (None, j))) {
            {
                if j != i {
                    refs[i].insert(j);
                    exportable[j] |= leaf.is_none_or(|l| generated(&units[j], l));
                }
                let (a, b) = (unit_of[i], unit_of[j]);
                if a != b {
                    out.entry(a).or_default().insert(b);
                    incoming.insert(b);
                }
            }
        }
    }
    // Units that refer to one another, such as a role and the managed policies it
    // attaches that name it back, are one unit, led by the one most refer to.
    let lead = cycles(&out, &unit_of);
    let unit_of: Vec<usize> = unit_of.iter().map(|u| lead[u]).collect();
    let mut merged: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut incoming: BTreeSet<usize> = BTreeSet::new();
    for (a, bs) in &out {
        for b in bs {
            let (a, b) = (lead[a], lead[b]);
            if a != b {
                merged.entry(a).or_default().insert(b);
                incoming.insert(b);
            }
        }
    }
    let out = merged;
    let heads: BTreeSet<usize> = unit_of.iter().copied().collect();
    // Roots: units nothing refers to.
    let mut roots: Vec<usize> = heads
        .iter()
        .copied()
        .filter(|h| !incoming.contains(h))
        .collect();
    let reach = |r: usize| {
        let mut seen = BTreeSet::from([r]);
        let mut stack = vec![r];
        while let Some(x) = stack.pop() {
            for &y in out.get(&x).into_iter().flatten() {
                if seen.insert(y) {
                    stack.push(y);
                }
            }
        }
        seen
    };
    let mut covered: BTreeSet<usize> = roots.iter().flat_map(|&r| reach(r)).collect();
    for &h in &heads {
        if !covered.contains(&h) {
            roots.push(h);
            covered.extend(reach(h));
        }
    }
    // Resources per unit, to tell a single resource from a group.
    let mut size: BTreeMap<usize, usize> = BTreeMap::new();
    for &u in &unit_of {
        *size.entry(u).or_default() += 1;
    }
    // Roots with the same grouping tag form one workload. A single resource with no
    // reference, or one that refers only to shared resources, such as a security group
    // rule or a role that attaches a shared policy, joins the standalone resources of
    // its service; the first pass finds what is shared.
    let name_roots = |lean: &BTreeSet<usize>| {
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &r in &roots {
            let lonely = size[&r] == 1
                && (!out.contains_key(&r) && !incoming.contains(&r) || lean.contains(&r));
            let name = match group(&units[r]) {
                Some(g) => g,
                None if lonely => format!("standalone-{}", namespace(&units[r].kind)),
                None => {
                    // Two roots of the same name stay two workloads.
                    let base = display_name(&units[r]);
                    let mut n = base.clone();
                    let mut k = 2;
                    while by_name.contains_key(&n) {
                        n = format!("{base}-{k}");
                        k += 1;
                    }
                    n
                }
            };
            by_name.entry(name).or_default().push(r);
        }
        by_name
    };
    // Which workloads reach each unit.
    let users_of = |by_name: &BTreeMap<String, Vec<usize>>| {
        let mut users: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for (name, rs) in by_name {
            for &r in rs {
                for x in reach(r) {
                    users.entry(x).or_default().insert(name.clone());
                }
            }
        }
        users
    };
    let first = users_of(&name_roots(&BTreeSet::new()));
    let shared_first: BTreeSet<usize> = first
        .iter()
        .filter(|(_, w)| w.len() > 1)
        .map(|(&u, _)| u)
        .collect();
    let lean: BTreeSet<usize> = roots
        .iter()
        .copied()
        .filter(|&r| {
            let rest: Vec<usize> = reach(r).into_iter().filter(|&x| x != r).collect();
            !rest.is_empty() && rest.iter().all(|x| shared_first.contains(x))
        })
        .collect();
    let users = users_of(&name_roots(&lean));
    let mut members: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let w = &users[&unit_of[i]];
        let name = if w.len() == 1 {
            w.iter().next().expect("one").to_string()
        } else {
            "shared".to_string()
        };
        members.entry(name).or_default().push(i);
    }
    let workload_of: BTreeMap<usize, String> = members
        .iter()
        .flat_map(|(w, is)| is.iter().map(move |&i| (i, w.clone())))
        .collect();
    let mut exports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut built = Vec::new();
    let mut taken = BTreeSet::new();
    let cost: Vec<Cost> = units
        .iter()
        .enumerate()
        .map(|(i, u)| {
            let mut params = BTreeSet::new();
            collect_refs(
                u.body.get("Properties").unwrap_or(&Value::Null),
                &mut params,
            );
            params.retain(|p| parameters.contains_key(p));
            Cost {
                bytes: u.body.to_string().len() + u.logical.len(),
                params,
                exports: usize::from(exportable[i])
                    + alias.values().filter(|(a, _)| *a == i).count(),
            }
        })
        .collect();
    // The place of each file among the pieces of its workload.
    let mut piece: BTreeMap<String, usize> = BTreeMap::new();
    for (name, is) in &members {
        // A workload over a template's quotas is split with the resources referred to
        // first, so each piece imports only from the pieces before it.
        let mut chunks = pieces(is, &cost);
        if chunks.len() > 1 {
            chunks = pieces(&dependencies_first(is, &refs), &cost);
        }
        let many = chunks.len() > 1;
        for (k, chunk) in chunks.into_iter().enumerate() {
            let file = if many {
                format!("{}-{}", slug(name), k + 1)
            } else {
                slug(name)
            };
            let file = unique(&file, &mut taken);
            piece.insert(file.clone(), k);
            built.push((file, name.clone(), chunk));
        }
    }
    let mut attr_exports: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    let file_of: BTreeMap<usize, String> = built
        .iter()
        .flat_map(|(f, _, is)| is.iter().map(move |&i| (i, f.clone())))
        .collect();
    let by_logical_index: BTreeMap<&str, usize> = units
        .iter()
        .enumerate()
        .map(|(i, u)| (u.logical.as_str(), i))
        .collect();
    let mut out_list = Vec::new();
    for (file, name, is) in &built {
        let mut resources = Map::new();
        let mut wired = 0;
        let mut imports = BTreeSet::new();
        let mut used_params = BTreeSet::new();
        let mut notes = Vec::new();
        // Dependencies within the template, `Ref` and `DependsOn`: one that would close a
        // cycle is left out, and the literal stays.
        let mut deps: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &i in is {
            let mut body = units[i].body.clone();
            if alias.contains_key(&i) {
                continue;
            }
            normalize(&units[i].kind, &mut body);
            let mut depends = BTreeSet::new();
            if let Some(props) = body.get_mut("Properties") {
                wire(props, &mut |leaf: &str| {
                    let j = *referred(units, &index, leaf).first()?;
                    if j == i {
                        return None;
                    }
                    // A resource created with its owner is an attribute of the owner, such
                    // as an API's `RootResourceId`.
                    if let Some(&(a, attr)) = alias.get(&j) {
                        let logical = &units[a].logical;
                        if file_of[&a] == *file {
                            if reaches(&deps, a, i) {
                                return None;
                            }
                            deps.entry(i).or_default().insert(a);
                            wired += 1;
                            return Some(json!({ "Fn::GetAtt": [logical, attr] }));
                        }
                        if workload_of[&a] == "shared" && name != "shared"
                            || workload_of[&a] == *name && piece[&file_of[&a]] < piece[file]
                        {
                            imports.insert(file_of[&a].clone());
                            attr_exports
                                .entry(file_of[&a].clone())
                                .or_default()
                                .insert((logical.clone(), attr.to_string()));
                            wired += 1;
                            return Some(
                                json!({ "Fn::ImportValue": export_name(&format!("{logical}-{attr}")) }),
                            );
                        }
                        return None;
                    }
                    // A bucket's Regional domain name is its `RegionalDomainName`.
                    if units[j].kind == "AWS::S3::Bucket" && s3_domain_bucket(leaf).is_some() {
                        let logical = &units[j].logical;
                        let attr = "RegionalDomainName";
                        if file_of[&j] == *file {
                            if reaches(&deps, j, i) {
                                return None;
                            }
                            deps.entry(i).or_default().insert(j);
                            wired += 1;
                            return Some(json!({ "Fn::GetAtt": [logical, attr] }));
                        }
                        if workload_of[&j] == "shared" && name != "shared"
                            || workload_of[&j] == *name && piece[&file_of[&j]] < piece[file]
                        {
                            imports.insert(file_of[&j].clone());
                            attr_exports
                                .entry(file_of[&j].clone())
                                .or_default()
                                .insert((logical.clone(), attr.to_string()));
                            wired += 1;
                            return Some(
                                json!({ "Fn::ImportValue": export_name(&format!("{logical}-{attr}")) }),
                            );
                        }
                        return None;
                    }
                    let generated = generated(&units[j], leaf);
                    if file_of[&j] == *file {
                        if reaches(&deps, j, i) {
                            return None;
                        }
                        deps.entry(i).or_default().insert(j);
                        if generated {
                            wired += 1;
                            return Some(id_value(&units[j]));
                        }
                        depends.insert(units[j].logical.clone());
                        None
                    } else if workload_of[&j] == "shared" && name != "shared"
                        || workload_of[&j] == *name && piece[&file_of[&j]] < piece[file]
                    {
                        // The shared stack, or an earlier piece of the same workload,
                        // deploys first, also where a name stays literal.
                        imports.insert(file_of[&j].clone());
                        if !generated {
                            return None;
                        }
                        wired += 1;
                        exports
                            .entry(file_of[&j].clone())
                            .or_default()
                            .insert(units[j].logical.clone());
                        Some(json!({ "Fn::ImportValue": export_name(&units[j].logical) }))
                    } else {
                        None
                    }
                });
                // The ID an origin access identity's canonical user name holds in a policy:
                // `arn:...:iam::cloudfront:user/CloudFront Origin Access Identity <ID>`.
                oai_principals(props, &mut |id: &str| {
                    let j = *index.get(id)?.iter().find(|&&j| {
                        units[j].kind == "AWS::CloudFront::CloudFrontOriginAccessIdentity"
                    })?;
                    if file_of[&j] == *file {
                        if reaches(&deps, j, i) {
                            return None;
                        }
                        deps.entry(i).or_default().insert(j);
                        wired += 1;
                        return Some(json!({ "Ref": units[j].logical }));
                    }
                    if workload_of[&j] == "shared" && name != "shared"
                        || workload_of[&j] == *name && piece[&file_of[&j]] < piece[file]
                    {
                        imports.insert(file_of[&j].clone());
                        exports
                            .entry(file_of[&j].clone())
                            .or_default()
                            .insert(units[j].logical.clone());
                        wired += 1;
                        return Some(json!({ "Fn::ImportValue": export_name(&units[j].logical) }));
                    }
                    None
                });
                // A generated ID inside an ARN, such as a distribution's in a policy's
                // `AWS:SourceArn`, becomes a variable of `Fn::Sub`.
                // The resources it names this way, whose `DependsOn` the variable makes
                // implicit.
                let mut implicit = BTreeSet::new();
                sub_ids(props, &mut |part: &str| {
                    let j = *index.get(part)?.iter().find(|&&j| {
                        j != i && !alias.contains_key(&j) && generated(&units[j], part)
                    })?;
                    if file_of[&j] == *file {
                        if reaches(&deps, j, i) {
                            notes.push(format!(
                                "{} in {file} names {} {part} inside an ARN, which would close a cycle; set its ID after the stack deploys",
                                units[i].logical, units[j].kind
                            ));
                            return None;
                        }
                        deps.entry(i).or_default().insert(j);
                        implicit.insert(units[j].logical.clone());
                        wired += 1;
                        return Some(id_value(&units[j]));
                    }
                    if workload_of[&j] == "shared" && name != "shared"
                        || workload_of[&j] == *name && piece[&file_of[&j]] < piece[file]
                    {
                        imports.insert(file_of[&j].clone());
                        exports
                            .entry(file_of[&j].clone())
                            .or_default()
                            .insert(units[j].logical.clone());
                        wired += 1;
                        return Some(json!({ "Fn::ImportValue": export_name(&units[j].logical) }));
                    }
                    notes.push(format!(
                        "{} in {file} names {} {part} inside an ARN, which another template creates; set its ID after that template deploys",
                        units[i].logical, units[j].kind
                    ));
                    None
                });
                // A `Ref` or `Fn::GetAtt` the IaC generator wrote to a resource that went
                // to another template: an import where that template deploys first,
                // else the resource's literal ID with a dependency on nothing.
                cross_refs(props, &mut |logical: &str, attr: Option<&str>| {
                    let j = *by_logical_index.get(logical)?;
                    if file_of.get(&j) == Some(file) || alias.contains_key(&j) {
                        return None;
                    }
                    if workload_of[&j] == "shared" && name != "shared"
                        || workload_of[&j] == *name && piece[&file_of[&j]] < piece[file]
                    {
                        imports.insert(file_of[&j].clone());
                        wired += 1;
                        let l = units[j].logical.clone();
                        return Some(match attr {
                            None => {
                                exports
                                    .entry(file_of[&j].clone())
                                    .or_default()
                                    .insert(l.clone());
                                json!({ "Fn::ImportValue": export_name(&l) })
                            }
                            Some(a) => {
                                attr_exports
                                    .entry(file_of[&j].clone())
                                    .or_default()
                                    .insert((l.clone(), a.to_string()));
                                json!({ "Fn::ImportValue": export_name(&format!("{l}-{a}")) })
                            }
                        });
                    }
                    // That template deploys later or alongside: a `Ref` takes the
                    // resource's ID, an `Arn` its ARN identifier where it has one. Other
                    // attributes stay, with a note.
                    let u = &units[j];
                    let literal = literal_of(u, attr);
                    if literal.is_none()
                        && let Some(a) = attr
                    {
                        notes.push(format!(
                            "{} in {file} uses the {a} of {} {}, which another template creates; set it after that template deploys",
                            units[i].logical,
                            u.kind,
                            u.ids.first().map_or(u.logical.as_str(), String::as_str)
                        ));
                    }
                    literal
                });
                collect_refs(props, &mut used_params);
                // A `Ref` or `Fn::GetAtt` in the properties already orders the resource.
                let mut named = BTreeSet::new();
                collect_refs(props, &mut named);
                collect_getatts(props, &mut named);
                depends.retain(|l| !implicit.contains(l) && !named.contains(l));
            }
            if !depends.is_empty() {
                let mut d: BTreeSet<String> = match body.get("DependsOn") {
                    Some(Value::String(s)) => BTreeSet::from([s.clone()]),
                    Some(Value::Array(a)) => a
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect(),
                    _ => BTreeSet::new(),
                };
                d.extend(depends);
                body["DependsOn"] = json!(d);
            }
            resources.insert(units[i].logical.clone(), body);
        }
        let mut t = Map::new();
        t.insert("AWSTemplateFormatVersion".into(), json!("2010-09-09"));
        t.insert(
            "Description".into(),
            json!(format!("{name}: resources written by Preflight CLI discover with the CloudFormation IaC generator")),
        );
        let params: Map<String, Value> = used_params
            .iter()
            .filter_map(|p| parameters.get(p).map(|v| (p.clone(), v.clone())))
            .collect();
        let conditions = optional(&params, &mut resources);
        if !params.is_empty() {
            t.insert("Parameters".into(), Value::Object(params));
        }
        if !conditions.is_empty() {
            t.insert("Conditions".into(), Value::Object(conditions));
        }
        t.insert("Resources".into(), Value::Object(resources));
        out_list.push(Workload {
            name: file.clone(),
            shared: name == "shared",
            template: Value::Object(t),
            resources: is
                .iter()
                .filter(|i| !alias.contains_key(i))
                .map(|&i| units[i].logical.clone())
                .collect(),
            wired,
            imports,
            // A policy can repeat an ARN, and each place adds the same note; the first
            // stays, in the order found.
            notes: {
                let mut seen = BTreeSet::new();
                notes
                    .into_iter()
                    .filter(|n| seen.insert(n.clone()))
                    .collect()
            },
        });
    }
    // Outputs of the templates others import from.
    let by_logical: BTreeMap<&str, &Unit> = units.iter().map(|u| (u.logical.as_str(), u)).collect();
    for w in &mut out_list {
        let attrs = attr_exports.get(&w.name);
        if exports.contains_key(&w.name) || attrs.is_some() {
            let mut outputs: Map<String, Value> = exports
                .get(&w.name)
                .into_iter()
                .flatten()
                .map(|l| {
                    (
                        format!("{l}Export"),
                        json!({ "Value": id_value(by_logical[l.as_str()]), "Export": { "Name": export_name(l) } }),
                    )
                })
                .collect();
            for (l, attr) in attrs.into_iter().flatten() {
                outputs.insert(
                    format!("{l}{attr}Export"),
                    json!({ "Value": { "Fn::GetAtt": [l, attr] }, "Export": { "Name": export_name(&format!("{l}-{attr}")) } }),
                );
            }
            w.template["Outputs"] = Value::Object(outputs);
        }
    }
    out_list
}

/// The leader of each unit's strongly connected component in `out` (Kosaraju): the
/// member most edges point to, the lowest on a tie.
fn cycles(out: &BTreeMap<usize, BTreeSet<usize>>, unit_of: &[usize]) -> BTreeMap<usize, usize> {
    let nodes: BTreeSet<usize> = unit_of.iter().copied().collect();
    let mut rev: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut indeg: BTreeMap<usize, usize> = BTreeMap::new();
    for (a, bs) in out {
        for &b in bs {
            rev.entry(b).or_default().insert(*a);
            *indeg.entry(b).or_default() += 1;
        }
    }
    // Finish order of a depth-first search, without recursion.
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for &s in &nodes {
        if !seen.insert(s) {
            continue;
        }
        let mut stack: Vec<(usize, Vec<usize>)> =
            vec![(s, out.get(&s).into_iter().flatten().copied().collect())];
        while let Some((x, next)) = stack.last_mut() {
            if let Some(y) = next.pop() {
                if seen.insert(y) {
                    let ys = out.get(&y).into_iter().flatten().copied().collect();
                    stack.push((y, ys));
                }
            } else {
                order.push(*x);
                stack.pop();
            }
        }
    }
    let mut lead = BTreeMap::new();
    for &s in order.iter().rev() {
        if lead.contains_key(&s) {
            continue;
        }
        let mut comp = vec![s];
        let mut stack = vec![s];
        lead.insert(s, s);
        while let Some(x) = stack.pop() {
            for &y in rev.get(&x).into_iter().flatten() {
                if let std::collections::btree_map::Entry::Vacant(e) = lead.entry(y) {
                    e.insert(s);
                    comp.push(y);
                    stack.push(y);
                }
            }
        }
        let best = *comp
            .iter()
            .max_by_key(|&&c| (indeg.get(&c).copied().unwrap_or(0), std::cmp::Reverse(c)))
            .expect("one");
        for c in comp {
            lead.insert(c, best);
        }
    }
    lead
}

/// Whether `to` depends on `from` through `deps`, directly or not.
fn reaches(deps: &BTreeMap<usize, BTreeSet<usize>>, from: usize, to: usize) -> bool {
    let mut seen = BTreeSet::from([from]);
    let mut stack = vec![from];
    while let Some(x) = stack.pop() {
        if x == to {
            return true;
        }
        for &y in deps.get(&x).into_iter().flatten() {
            if seen.insert(y) {
                stack.push(y);
            }
        }
    }
    false
}

/// A workload's name from its first resource: the identifier's last part where it is a
/// name, else the logical id.
fn display_name(u: &Unit) -> String {
    let v = u.ids.first().map(String::as_str).unwrap_or_default();
    let last = v
        .rsplit(['/', ':'])
        .find(|p| !p.is_empty())
        .unwrap_or_default();
    // The IaC generator's logical IDs can change from one run to the next, so names
    // come from the identifier: the name itself, at most 50 characters, or for an ID
    // AWS generated, the type and the start of the ID.
    if last.len() < 3
        || generated(u, v)
        || generated(u, last)
        || is_generated_id(last)
        || last.chars().all(|c| c.is_ascii_hexdigit())
    {
        // A name for it: its `Name` tag, its `Name`, or its type's name property, such
        // as `FunctionName`.
        let p = &u.body["Properties"];
        let tag = match &p["Tags"] {
            Value::Array(a) => a
                .iter()
                .find(|t| t["Key"] == "Name")
                .and_then(|t| t["Value"].as_str()),
            Value::Object(o) => o.get("Name").and_then(Value::as_str),
            _ => None,
        };
        let own = format!("{}Name", u.kind.rsplit("::").next().unwrap_or_default());
        let group = (u.kind == "AWS::EC2::SecurityGroup")
            .then(|| p["GroupName"].as_str())
            .flatten();
        let named = [tag, p["Name"].as_str(), p[own.as_str()].as_str(), group]
            .into_iter()
            .flatten()
            .find(|n| (3..=50).contains(&n.len()));
        if let Some(n) = named {
            return n.to_string();
        }
        let kind: Vec<&str> = u.kind.split("::").skip(1).collect();
        let short: String = last
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        if short.len() < 3 {
            return u.logical.clone();
        }
        format!("{}-{short}", kind.join("-").to_ascii_lowercase())
    } else {
        last.chars().take(50).collect()
    }
}

fn export_name(logical: &str) -> String {
    format!("{EXPORT_PREFIX}-{logical}")
}

/// Makes each property set from a parameter that defaults to empty optional: the value
/// becomes `Fn::If` on a condition that the parameter is given, with `AWS::NoValue`
/// otherwise. Returns the conditions.
fn optional(params: &Map<String, Value>, resources: &mut Map<String, Value>) -> Map<String, Value> {
    fn walk(v: &mut Value, names: &BTreeMap<&str, String>, used: &mut BTreeSet<String>) {
        match v {
            Value::Object(o) => {
                if o.len() == 1
                    && let Some(Value::String(p)) = o.get("Ref")
                    && let Some(c) = names.get(p.as_str())
                {
                    let p = p.clone();
                    *v = json!({ "Fn::If": [c, { "Ref": p }, { "Ref": "AWS::NoValue" }] });
                    used.insert(p);
                    return;
                }
                o.values_mut().for_each(|x| walk(x, names, used));
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, names, used)),
            _ => {}
        }
    }
    // Each condition is `<Parameter>Given`, with a number where a resource or parameter
    // has that name.
    let mut taken: BTreeSet<String> = resources.keys().chain(params.keys()).cloned().collect();
    let names: BTreeMap<&str, String> = params
        .iter()
        .filter(|(_, s)| s["Default"] == json!(""))
        .map(|(n, _)| {
            let mut c = format!("{n}Given");
            let mut k = 2;
            while taken.contains(&c) {
                c = format!("{n}Given{k}");
                k += 1;
            }
            taken.insert(c.clone());
            (n.as_str(), c)
        })
        .collect();
    let mut used = BTreeSet::new();
    if !names.is_empty() {
        for r in resources.values_mut() {
            if let Some(p) = r.get_mut("Properties") {
                walk(p, &names, &mut used);
            }
        }
    }
    used.into_iter()
        .map(|p| {
            let c = json!({ "Fn::Not": [{ "Fn::Equals": [{ "Ref": p }, ""] }] });
            (names[p.as_str()].clone(), c)
        })
        .collect()
}

/// The security group a rule resource belongs to, by its `GroupId`.
fn rule_group(units: &[Unit], index: &BTreeMap<&str, Vec<usize>>, i: usize) -> Option<usize> {
    let u = &units[i];
    if !matches!(
        u.kind.as_str(),
        "AWS::EC2::SecurityGroupIngress" | "AWS::EC2::SecurityGroupEgress"
    ) {
        return None;
    }
    let p = &u.body["Properties"];
    let g =
        by_id_or_ref(units, index, &p["GroupId"], "AWS::EC2::SecurityGroup").filter(|&j| j != i)?;
    // A rule of a VPC's default group, which stands for the VPC, belongs to the group
    // it names, so that group stays with the workload that uses it.
    if units[g].body["Properties"]["GroupName"].as_str() == Some("default") {
        let peer = ["SourceSecurityGroupId", "DestinationSecurityGroupId"]
            .iter()
            .find_map(|k| by_id_or_ref(units, index, &p[*k], "AWS::EC2::SecurityGroup"));
        if let Some(peer) = peer.filter(|&j| j != g) {
            return Some(peer);
        }
    }
    Some(g)
}

/// The resource of `kind` a value names: by its identifier, or by a `Ref` the IaC
/// generator wrote to its logical ID.
fn by_id_or_ref(
    units: &[Unit],
    index: &BTreeMap<&str, Vec<usize>>,
    v: &Value,
    kind: &str,
) -> Option<usize> {
    if let Some(id) = v.as_str() {
        return index
            .get(id)?
            .iter()
            .copied()
            .find(|&j| units[j].kind == kind);
    }
    let logical = v.get("Ref")?.as_str()?;
    units
        .iter()
        .position(|u| u.logical == logical && u.kind == kind)
}

/// The resources a service creates with their owner, by index, with the owner and the
/// owner's attribute that gives their ID: the root resource `/` of a REST API, which
/// has no parent, and the default security group of a VPC.
fn aliases(
    units: &[Unit],
    index: &BTreeMap<&str, Vec<usize>>,
) -> BTreeMap<usize, (usize, &'static str)> {
    let find = |id: Option<&str>, kind: &str| -> Option<usize> {
        index
            .get(id?)?
            .iter()
            .copied()
            .find(|&a| units[a].kind == kind)
    };
    (0..units.len())
        .filter_map(|i| {
            let u = &units[i];
            let p = &u.body["Properties"];
            match u.kind.as_str() {
                "AWS::ApiGateway::Resource" if p.get("ParentId").is_none() => {
                    let api = find(
                        u.ids.first().map(String::as_str),
                        "AWS::ApiGateway::RestApi",
                    )?;
                    Some((i, (api, "RootResourceId")))
                }
                "AWS::EC2::SecurityGroup" if p["GroupName"].as_str() == Some("default") => {
                    let vpc = by_id_or_ref(units, index, &p["VpcId"], "AWS::EC2::VPC")?;
                    Some((i, (vpc, "DefaultSecurityGroup")))
                }
                _ => None,
            }
        })
        .collect()
}

/// What a resource adds to a template.
struct Cost {
    bytes: usize,
    params: BTreeSet<String>,
    /// The outputs it may take: its ID and the attributes other templates may import.
    exports: usize,
}

/// `is` in pieces within a template's quotas, in order.
fn pieces(is: &[usize], cost: &[Cost]) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let (mut bytes, mut exports) = (0, 0);
    let mut params: BTreeSet<&str> = BTreeSet::new();
    for &i in is {
        let c = &cost[i];
        let more = c
            .params
            .iter()
            .filter(|p| !params.contains(p.as_str()))
            .count();
        if !cur.is_empty()
            && (cur.len() >= PER_STACK
                || bytes + c.bytes > MAX_BYTES
                || exports + c.exports > MAX_OUTPUTS
                || params.len() + more > MAX_PARAMETERS)
        {
            out.push(std::mem::take(&mut cur));
            (bytes, exports) = (0, 0);
            params.clear();
        }
        cur.push(i);
        bytes += c.bytes;
        exports += c.exports;
        params.extend(c.params.iter().map(String::as_str));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `is` with each resource after the ones of `is` it refers to, where no cycle prevents
/// it.
fn dependencies_first(is: &[usize], refs: &[BTreeSet<usize>]) -> Vec<usize> {
    let set: BTreeSet<usize> = is.iter().copied().collect();
    let within = |x: usize| -> Vec<usize> {
        refs[x]
            .iter()
            .rev()
            .copied()
            .filter(|j| set.contains(j))
            .collect()
    };
    let mut seen = BTreeSet::new();
    let mut order = Vec::with_capacity(is.len());
    for &s in is {
        if !seen.insert(s) {
            continue;
        }
        let mut stack = vec![(s, within(s))];
        while let Some(top) = stack.last_mut() {
            match top.1.pop() {
                Some(y) => {
                    if seen.insert(y) {
                        stack.push((y, within(y)));
                    }
                }
                None => {
                    order.push(top.0);
                    stack.pop();
                }
            }
        }
    }
    order
}

/// The value that gives a resource's ID in a template: `Ref`, or for an Elastic IP,
/// whose `Ref` is the address, its allocation ID.
fn id_value(u: &Unit) -> Value {
    match u.kind.as_str() {
        "AWS::EC2::EIP" => json!({ "Fn::GetAtt": [u.logical, "AllocationId"] }),
        _ => json!({ "Ref": u.logical }),
    }
}

/// The identifier values of a resource another can refer to: all of a single
/// identifier, and of a composite one only the parts AWS generated and ARNs, since parts
/// such as a stage name or an HTTP method also appear elsewhere.
pub fn distinctive(ids: &[String]) -> impl Iterator<Item = &String> {
    let single = ids.len() == 1;
    ids.iter()
        .filter(move |v| single || v.starts_with("arn:") || is_generated_id(v))
}

/// Identifier values of at least 3 characters, to the resources that have them.
fn index(units: &[Unit]) -> BTreeMap<&str, Vec<usize>> {
    let mut m: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, u) in units.iter().enumerate() {
        // The part of a composite identifier that `Ref` returns names the resource too.
        let own = match u.kind.as_str() {
            "AWS::ApiGateway::Resource" | "AWS::Cognito::UserPoolClient" => u.ids.last(),
            _ => None,
        };
        for v in distinctive(&u.ids).chain(own).collect::<BTreeSet<_>>() {
            if v.len() >= 3 {
                m.entry(v.as_str()).or_default().push(i);
            }
        }
    }
    // A value that is one resource's whole identifier and part of others', such as a
    // VPC ID in a gateway attachment, refers to that resource alone.
    for is in m.values_mut() {
        if is.iter().any(|&i| units[i].ids.len() == 1) {
            is.retain(|&i| units[i].ids.len() == 1);
        }
    }
    m
}

/// The resources a string value names: by identifier, or as an ARN whose resource part
/// ends with an identifier.
/// A Regional S3 domain name the IaC generator wrote as `Fn::Sub` with the Region:
/// `{"Fn::Sub": "<bucket>.s3.${AWS::Region}.amazonaws.com"}`.
fn sub_s3_domain(o: &Map<String, Value>) -> Option<&str> {
    let s = o.get("Fn::Sub")?.as_str()?;
    (o.len() == 1 && s3_domain_bucket(s).is_some()).then_some(s)
}

/// The bucket a Regional S3 domain name names, `<bucket>.s3.<region>.amazonaws.com`.
fn s3_domain_bucket(leaf: &str) -> Option<&str> {
    let (bucket, rest) = leaf.split_once(".s3.")?;
    let region = rest.strip_suffix(".amazonaws.com")?;
    (!bucket.is_empty() && !region.is_empty() && !region.contains('.')).then_some(bucket)
}

fn referred(units: &[Unit], index: &BTreeMap<&str, Vec<usize>>, leaf: &str) -> Vec<usize> {
    if let Some(b) = s3_domain_bucket(leaf)
        && let Some(v) = index.get(b)
    {
        return v
            .iter()
            .copied()
            .filter(|&j| units[j].kind == "AWS::S3::Bucket")
            .collect();
    }
    let resource = leaf
        .starts_with("arn:")
        .then(|| leaf.splitn(6, ':').nth(5).unwrap_or_default());
    if let Some(v) = index.get(leaf) {
        // A parent's ARN that is part of a child's identifier, such as the function of a
        // Lambda permission, names the parent when the ARN ends with its identifier.
        // Only a resource of the ARN's own service: the parts of a qualified ARN, such as
        // a function's alias `live`, can name others.
        let service = leaf.split(':').nth(2).unwrap_or_default();
        let parent = |js: &Vec<usize>| {
            js.iter()
                .copied()
                .filter(|&j| units[j].ids.len() == 1 && namespace(&units[j].kind) == service)
                .collect::<Vec<_>>()
        };
        let whole = v.iter().any(|&j| units[j].ids.len() == 1);
        if !whole && let Some(r) = resource {
            let parts: Vec<&str> = r.split(['/', ':']).collect();
            for p in parts.iter().skip(usize::from(parts.len() > 1)).rev() {
                if let Some(js) = index.get(p).map(parent).filter(|js| !js.is_empty()) {
                    return js;
                }
            }
        }
        return v.clone();
    }
    if let Some(resource) = resource {
        let parts: Vec<&str> = resource.split(['/', ':']).collect();
        // The first part names the resource type when there are several.
        let parts = || parts.iter().skip(usize::from(parts.len() > 1)).rev();
        // A resource of the ARN's own service first, since a qualifier such as a
        // function's alias `live` can name another; then any, for services whose ARN
        // name differs from their type's, such as `states` for Step Functions.
        let service = leaf.split(':').nth(2).unwrap_or_default();
        for p in parts() {
            if let Some(v) = index.get(p) {
                let own: Vec<usize> = v
                    .iter()
                    .copied()
                    .filter(|&j| namespace(&units[j].kind) == service)
                    .collect();
                if !own.is_empty() {
                    return own;
                }
            }
        }
        for p in parts() {
            if let Some(v) = index.get(p) {
                return v.clone();
            }
        }
    }
    Vec::new()
}

/// The resource unit `i`'s identifier names, if any.
fn owner_of(units: &[Unit], index: &BTreeMap<&str, Vec<usize>>, i: usize) -> Option<usize> {
    let own = &units[i].ids;
    // A composite identifier: one part is the parent's identifier, or its ARN, such as
    // a Lambda permission's function.
    if own.len() > 1 {
        for v in own {
            if let Some(&j) = referred(units, index, v)
                .iter()
                .find(|&&j| j != i && units[j].ids.len() == 1)
            {
                return Some(j);
            }
        }
    }
    let v = own.first()?;
    // The same identifier as a resource of the same service, such as a bucket policy.
    if let Some(js) = index.get(v.as_str())
        && let Some(&j) = js.iter().find(|&&j| {
            j != i
                && units[j].ids.len() == 1
                && namespace(&units[j].kind) == namespace(&units[i].kind)
                && units[i].kind > units[j].kind
        })
    {
        return Some(j);
    }
    // A log group named after its function: `/aws/lambda/<name>` and the like.
    if units[i].kind == "AWS::Logs::LogGroup" {
        let last = v.rsplit('/').next().unwrap_or(v);
        if let Some(js) = index.get(last)
            && let Some(&j) = js.iter().find(|&&j| j != i)
        {
            return Some(j);
        }
    }
    None
}

/// Every string in `v`, outside intrinsic functions such as `Fn::Sub`.
fn leaves(v: &Value) -> Vec<&str> {
    let mut out = Vec::new();
    fn walk<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        match v {
            Value::String(s) => out.push(s),
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Object(o) => match sub_s3_domain(o) {
                Some(s) => out.push(s),
                None => o
                    .iter()
                    .filter(|(k, _)| !k.starts_with("Fn::") && *k != "Ref")
                    .for_each(|(_, x)| walk(x, out)),
            },
            _ => {}
        }
    }
    walk(v, &mut out);
    out
}

/// An origin access identity's canonical user ARN, split before its ID:
/// `arn:...:iam::cloudfront:user/CloudFront Origin Access Identity <ID>`.
fn oai_user(s: &str) -> Option<(&str, &str)> {
    const USER: &str = ":iam::cloudfront:user/CloudFront Origin Access Identity ";
    let at = s.find(USER)? + USER.len();
    let id = &s[at..];
    (!id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric())).then(|| (&s[..at], id))
}

/// The origin access identity IDs anywhere in `v`, also inside policies and `Fn::Sub`.
fn oai_ids(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.extend(oai_user(s).map(|(_, id)| id.to_string())),
        Value::Array(a) => a.iter().for_each(|x| oai_ids(x, out)),
        Value::Object(o) => o.values().for_each(|x| oai_ids(x, out)),
        _ => {}
    }
}

/// Replaces each origin access identity ID in a canonical user ARN anywhere in `v`, also
/// inside policies, with what `f` returns for the ID, joined to the rest of the ARN.
fn oai_principals(v: &mut Value, f: &mut impl FnMut(&str) -> Option<Value>) {
    let split = |s: &str| oai_user(s).map(|(h, id)| (h.to_string(), id.to_string()));
    match v {
        Value::String(s) => {
            if let Some((head, id)) = split(s)
                && let Some(n) = f(&id)
            {
                // The partition follows the template's: `arn:${AWS::Partition}:iam::...`.
                let rest = head.split_once(":iam::").map_or("", |(_, r)| r);
                let head = format!("arn:${{AWS::Partition}}:iam::{rest}");
                *v = json!({ "Fn::Join": ["", [{ "Fn::Sub": head }, n]] });
            }
        }
        Value::Object(o) => {
            if o.len() == 1
                && let Some(Value::String(s)) = o.get("Fn::Sub")
                && let Some((head, id)) = split(s)
            {
                if let Some(n) = f(&id) {
                    *v = json!({ "Fn::Join": ["", [{ "Fn::Sub": head }, n]] });
                }
                return;
            }
            o.values_mut().for_each(|x| oai_principals(x, f));
        }
        Value::Array(a) => a.iter_mut().for_each(|x| oai_principals(x, f)),
        _ => {}
    }
}

/// Replaces the generated IDs that are parts of an ARN, such as the distribution ID of
/// `arn:...:distribution/E1A2B3C4D5E6F7`, also inside policies and `Fn::Sub`, with the
/// variable for what `f` returns for the ID: a `Ref`, an attribute or an import.
fn sub_ids(v: &mut Value, f: &mut impl FnMut(&str) -> Option<Value>) {
    // `s` with each part between `:` and `/` that `f` names replaced, if any is.
    fn rewrite(
        s: &str,
        escape: bool,
        f: &mut impl FnMut(&str) -> Option<Value>,
        vars: &mut Map<String, Value>,
    ) -> Option<String> {
        let mut out = String::new();
        let mut changed = false;
        let mut start = 0;
        let bytes = s.as_bytes();
        for end in (0..=s.len()).filter(|&e| e == s.len() || matches!(bytes[e], b':' | b'/')) {
            let piece = &s[start..end];
            let whole = start == 0 && end == s.len();
            let inside_var = s[..start].matches("${").count() > s[..start].matches('}').count();
            let new = (!whole && !inside_var && piece.len() >= 3)
                .then(|| f(piece))
                .flatten();
            match new {
                Some(Value::Object(o)) if o.get("Ref").is_some_and(Value::is_string) => {
                    out.push_str(&format!("${{{}}}", o["Ref"].as_str().unwrap_or_default()));
                    changed = true;
                }
                Some(n) => {
                    let name = format!("Id{}", vars.len() + 1);
                    out.push_str(&format!("${{{name}}}"));
                    vars.insert(name, n);
                    changed = true;
                }
                None if escape => out.push_str(&piece.replace("${", "${!")),
                None => out.push_str(piece),
            }
            if end < s.len() {
                out.push(bytes[end] as char);
            }
            start = end + 1;
        }
        changed.then_some(out)
    }
    let build = |s: String, vars: Map<String, Value>| {
        if vars.is_empty() {
            json!({ "Fn::Sub": s })
        } else {
            json!({ "Fn::Sub": [s, vars] })
        }
    };
    match v {
        // Only ARNs: names, tags and descriptions that hold an ID stay as they are.
        Value::String(s) if s.starts_with("arn:") => {
            let mut vars = Map::new();
            if let Some(n) = rewrite(s, true, f, &mut vars) {
                *v = build(n, vars);
            }
        }
        Value::Object(o) => {
            if o.len() == 1
                && let Some(Value::String(s)) = o.get("Fn::Sub")
            {
                let mut vars = Map::new();
                if s.starts_with("arn:")
                    && let Some(n) = rewrite(s, false, f, &mut vars)
                {
                    *v = build(n, vars);
                }
                return;
            }
            o.iter_mut()
                .filter(|(k, _)| !k.starts_with("Fn::") && *k != "Ref")
                .for_each(|(_, x)| sub_ids(x, f));
        }
        Value::Array(a) => a.iter_mut().for_each(|x| sub_ids(x, f)),
        _ => {}
    }
}

/// Replaces strings in `v` with what `f` returns for them.
fn wire(v: &mut Value, f: &mut impl FnMut(&str) -> Option<Value>) {
    match v {
        Value::String(s) => {
            if let Some(n) = f(s) {
                *v = n;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| wire(x, f)),
        Value::Object(o) => {
            if let Some(n) = sub_s3_domain(o).and_then(&mut *f) {
                *v = n;
                return;
            }
            o.iter_mut()
                .filter(|(k, _)| !k.starts_with("Fn::") && *k != "Ref")
                .for_each(|(_, x)| wire(x, f));
        }
        _ => {}
    }
}

/// Properties whose value is a free-form JSON document, such as a policy or a state
/// machine definition, in which an empty object can carry meaning.
pub const DOCUMENTS: &[&str] = &[
    "AccessPolicies",
    "AccessPolicy",
    "DataProtectionPolicy",
    "FileSystemPolicy",
    "PermissionsPolicyDocument",
    "PolicyText",
    "RepositoryPolicyText",
    "AssumeRolePolicyDocument",
    "Body",
    "Content",
    "Definition",
    "EventPattern",
    "KeyPolicy",
    "Policy",
    "PolicyDocument",
    "PolicyTemplate",
    "ResourcePolicy",
    "Schema",
];

/// Cleans what the IaC generator writes as read but CloudFormation does not accept: the
/// empty settings `prune_empty` drops; one of two settings that exclude each other, such
/// as a security group's name next to its ID or a zone ID next to its zone; defaults and
/// read-only settings CloudFormation rejects, such as an instance's block device
/// throughput; empty strings where a name or ARN is optional; and SSM document content
/// as a JSON string, which becomes the object it holds.
pub fn normalize(kind: &str, body: &mut Value) {
    let Some(props) = body.get_mut("Properties") else {
        return;
    };
    prune_empty(kind, props);
    let Some(p) = props.as_object_mut() else {
        return;
    };
    let one_of = |p: &mut Map<String, Value>, id: &str, name: &str| {
        if p.contains_key(id) {
            p.remove(name);
        }
    };
    match kind {
        "AWS::EC2::SecurityGroupIngress" => {
            one_of(p, "SourceSecurityGroupId", "SourceSecurityGroupName");
            one_of(p, "GroupId", "GroupName");
        }
        "AWS::EC2::SecurityGroupEgress" => one_of(p, "GroupId", "GroupName"),
        "AWS::EC2::SecurityGroup" => {
            for r in p
                .get_mut("SecurityGroupIngress")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
                .filter_map(Value::as_object_mut)
            {
                one_of(r, "SourceSecurityGroupId", "SourceSecurityGroupName");
            }
        }
        "AWS::EC2::Subnet" | "AWS::EC2::Volume" => {
            one_of(p, "AvailabilityZone", "AvailabilityZoneId");
        }
        // A distribution on the CloudFront domain name takes the default certificate
        // and no other certificate setting.
        "AWS::CloudFront::Distribution" => {
            if let Some(c) = p
                .get_mut("DistributionConfig")
                .and_then(|d| d.get_mut("ViewerCertificate"))
                .and_then(Value::as_object_mut)
                && c.get("CloudFrontDefaultCertificate") == Some(&json!(true))
            {
                c.retain(|k, _| k == "CloudFrontDefaultCertificate");
            }
        }
        "AWS::EC2::Instance" => {
            // The zone follows the subnet; an instance takes no zone ID.
            if p.contains_key("SubnetId") || p.contains_key("NetworkInterfaces") {
                p.remove("AvailabilityZoneId");
            }
            // With network interfaces, the instance's address, subnet and security groups
            // are the primary interface's: an attached interface has its own, and one the
            // launch creates takes the instance's subnet and groups.
            if p.get("NetworkInterfaces")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                // Literal addresses are the source subnet's.
                for k in ["PrivateIpAddress", "SecurityGroups", "Ipv6Addresses"] {
                    p.remove(k);
                }
                let subnet = p.remove("SubnetId");
                let groups = p.remove("SecurityGroupIds");
                let ipv6 = p.remove("Ipv6AddressCount");
                if let Some(primary) = p["NetworkInterfaces"]
                    .as_array_mut()
                    .and_then(|a| {
                        a.iter_mut().find(|i| {
                            i["DeviceIndex"] == json!("0") || i["DeviceIndex"] == json!(0)
                        })
                    })
                    .and_then(Value::as_object_mut)
                    .filter(|i| !i.contains_key("NetworkInterfaceId"))
                {
                    if let Some(s) = subnet {
                        primary.entry("SubnetId").or_insert(s);
                    }
                    if let Some(g) = groups {
                        primary.entry("GroupSet").or_insert(g);
                    }
                    if let Some(n) = ipv6 {
                        primary.entry("Ipv6AddressCount").or_insert(n);
                    }
                }
            }
            one_of(p, "AvailabilityZone", "AvailabilityZoneId");
            // An instance's block device mapping has no throughput; its volume does. Its
            // snapshot is the image's, which has another ID where the image is copied, and
            // the image supplies it where none is set.
            for m in p
                .get_mut("BlockDeviceMappings")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                if let Some(e) = m.get_mut("Ebs").and_then(Value::as_object_mut) {
                    e.remove("Throughput");
                    e.remove("SnapshotId");
                }
            }
        }
        // An association takes the allocation ID or the public IP, not both.
        "AWS::EC2::EIPAssociation" => one_of(p, "AllocationId", "EIP"),
        // The default the IaC generator reads back, which not every partition accepts.
        "AWS::IAM::Role" => {
            if p.get("MaxSigninSessionDuration").and_then(Value::as_i64) == Some(3600) {
                p.remove("MaxSigninSessionDuration");
            }
        }
        // Cognito creates the standard attributes itself; the IaC generator lists all of
        // them, and some names, such as `phone_number_verified`, exceed the 20
        // characters the property allows. A standard attribute stays where it is
        // required.
        "AWS::Cognito::UserPool" => {
            if let Some(s) = p.get_mut("Schema").and_then(Value::as_array_mut) {
                s.retain(|a| {
                    let n = a["Name"].as_str().unwrap_or_default();
                    !(STANDARD_ATTRIBUTES.contains(&n)
                        && (n == "sub"
                            || n == "identities"
                            || n.ends_with("_verified")
                            || a["Required"] != json!(true)))
                });
                if s.is_empty() {
                    p.remove("Schema");
                }
            }
            // Replaced by `TemporaryPasswordValidityDays`, which Cognito rejects it next to.
            if p.get("Policies")
                .and_then(|x| x.get("PasswordPolicy"))
                .and_then(|x| x.get("TemporaryPasswordValidityDays"))
                .is_some()
                && let Some(a) = p
                    .get_mut("AdminCreateUserConfig")
                    .and_then(Value::as_object_mut)
            {
                a.remove("UnusedAccountValidityDays");
            }
        }
        "AWS::Logs::DeliveryDestination" => {
            if p.get("DestinationResourceArn").and_then(Value::as_str) == Some("") {
                p.remove("DestinationResourceArn");
            }
        }
        "AWS::SSMQuickSetup::ConfigurationManager" => {
            if p.get("Name").and_then(Value::as_str) == Some("") {
                p.remove("Name");
            }
        }
        "AWS::SSM::Document" => {
            if let Some(c) = p.get_mut("Content")
                && let Some(text) = c.as_str()
                && let Ok(parsed) = serde_json::from_str::<Value>(text)
                && parsed.is_object()
            {
                *c = parsed;
            }
        }
        _ => {}
    }
}

/// The standard attributes of an Amazon Cognito user pool.
const STANDARD_ATTRIBUTES: &[&str] = &[
    "address",
    "birthdate",
    "email",
    "email_verified",
    "family_name",
    "gender",
    "given_name",
    "identities",
    "locale",
    "middle_name",
    "name",
    "nickname",
    "phone_number",
    "phone_number_verified",
    "picture",
    "preferred_username",
    "profile",
    "sub",
    "updated_at",
    "website",
    "zoneinfo",
];

/// Makes a template's Region-bound strings follow the Region it deploys to: each
/// Availability Zone name of the source Region, such as `eu-west-1b`, becomes the zone at
/// the same place among the deployment Region's zones, and an S3 domain name, such as
/// `<bucket>.s3.eu-west-1.amazonaws.com`, takes the deployment Region and its partition's
/// domain suffix, as a bucket's `RegionalDomainName` does.
pub fn own_region(v: &mut Value, region: &str) {
    if region.is_empty() {
        return;
    }
    let s3 = |s: &str| {
        let host = s.split('/').next().unwrap_or_default();
        (host.contains(".s3.") || host.contains(".s3-website")) && host.ends_with(".amazonaws.com")
    };
    let suffix = |s: &str| {
        let (host, path) = s.split_once('/').map_or((s, ""), |(h, p)| (h, p));
        // The bucket name before `.s3` stays as it is, even where it holds the Region.
        let at = host.rfind(".s3").unwrap_or(0);
        let (bucket, rest) = host.split_at(at);
        let host = format!(
            "{bucket}{}",
            rest.replace(region, "${AWS::Region}")
                .replace("amazonaws.com", "${AWS::URLSuffix}")
        );
        if path.is_empty() {
            host
        } else {
            format!("{host}/{path}")
        }
    };
    match v {
        Value::String(s) => {
            if let Some(rest) = s.strip_prefix(region)
                && let [c @ b'a'..=b'z'] = rest.as_bytes()
            {
                let i = c - b'a';
                *v = json!({ "Fn::Select": [i, { "Fn::GetAZs": "" }] });
            } else if s3(s) {
                *v = json!({ "Fn::Sub": suffix(&s.replace("${", "${!")) });
            }
        }
        Value::Object(o) => {
            if let Some(Value::String(s)) = o.get_mut("Fn::Sub")
                && s3(s)
            {
                *s = suffix(s);
                return;
            }
            for (k, x) in o.iter_mut() {
                if !matches!(
                    k.as_str(),
                    "Ref" | "Fn::GetAtt" | "DependsOn" | "Fn::ImportValue" | "Fn::Sub"
                ) {
                    own_region(x, region);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| own_region(x, region)),
        _ => {}
    }
}

/// Replaces the source account's ID in every string of `v` with `${AWS::AccountId}`, so a
/// template deployed to another account refers to its own resources there.
/// An `Fn::Sub` string with `account` replaced by `${AWS::AccountId}` outside its
/// variables: a variable names a logical ID or attribute, which can hold the digits too.
fn outside_vars(s: &str, account: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at].replace(account, "${AWS::AccountId}"));
        let end = rest[at..].find('}').map_or(rest.len(), |e| at + e + 1);
        out.push_str(&rest[at..end]);
        rest = &rest[end..];
    }
    out.push_str(&rest.replace(account, "${AWS::AccountId}"));
    out
}

pub fn own_account(v: &mut Value, account: &str) {
    if account.is_empty() {
        return;
    }
    match v {
        Value::String(s) if s.contains(account) => {
            let sub = s.replace("${", "${!").replace(account, "${AWS::AccountId}");
            *v = json!({ "Fn::Sub": sub });
        }
        Value::Object(o) => {
            if let Some(sub) = o.get_mut("Fn::Sub") {
                match sub {
                    Value::String(s) => *s = outside_vars(s, account),
                    Value::Array(a) => {
                        if let Some(Value::String(s)) = a.first_mut() {
                            *s = outside_vars(s, account);
                        }
                        for x in a.iter_mut().skip(1) {
                            own_account(x, account);
                        }
                    }
                    _ => {}
                }
                return;
            }
            // Logical IDs, condition and export names can hold the digits too.
            for (k, x) in o.iter_mut() {
                match k.as_str() {
                    "Ref" | "Fn::GetAtt" | "DependsOn" | "Fn::ImportValue" => {}
                    // A resource's condition name, not a policy's condition block.
                    "Condition" if x.is_string() => {}
                    "Fn::If" => {
                        if let Value::Array(a) = x {
                            a.iter_mut().skip(1).for_each(|y| own_account(y, account));
                        }
                    }
                    _ => own_account(x, account),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| own_account(x, account)),
        _ => {}
    }
}

/// Drops the empty objects, nulls and empty tag lists from a resource's properties,
/// outside free-form JSON documents. The IaC generator writes `{}` for settings that
/// are not set, which CloudFormation rejects where the object has required properties,
/// such as a CloudFront `ContentSecurityPolicy`. Other empty lists stay: some
/// properties require one, such as CORS header lists.
pub fn prune_empty(kind: &str, props: &mut Value) {
    use cdk_from_cfn::cdk::{Primitive, PropertyBag, Schema, TypeReference};
    let schema = Schema::builtin();
    // A JSON document by the specification's type, or by its name.
    fn json(t: &TypeReference) -> bool {
        match t {
            TypeReference::Primitive(Primitive::Json) => true,
            TypeReference::Union(u) => u.iter().any(json),
            _ => false,
        }
    }
    let document =
        |t: &Option<TypeReference>, k: &str| DOCUMENTS.contains(&k) || t.as_ref().is_some_and(json);
    fn prune(
        schema: &Schema,
        t: Option<&TypeReference>,
        v: &mut Value,
        document: &dyn Fn(&Option<TypeReference>, &str) -> bool,
    ) -> bool {
        match v {
            Value::Object(o) => {
                let fields = match t {
                    Some(TypeReference::Named(fqn)) => schema.type_named(fqn),
                    _ => None,
                };
                let values = match t {
                    Some(TypeReference::Map(item)) => Some((**item).clone()),
                    _ => None,
                };
                o.retain(|k, x| {
                    let tk = fields
                        .and_then(|f| f.property(k))
                        .map(|p| p.value_type)
                        .or_else(|| values.clone());
                    document(&tk, k) && !x.is_null()
                        || !(prune(schema, tk.as_ref(), x, document)
                            && (!x.is_array() || k == "Tags"))
                });
                o.is_empty()
            }
            Value::Array(a) => {
                let item = match t {
                    Some(TypeReference::List(item)) => Some((**item).clone()),
                    _ => None,
                };
                for x in a.iter_mut() {
                    prune(schema, item.as_ref(), x, document);
                }
                a.is_empty()
            }
            Value::Null => true,
            _ => false,
        }
    }
    let spec = schema.resource_type(kind);
    if let Some(o) = props.as_object_mut() {
        o.retain(|k, x| {
            let t = spec.and_then(|s| s.property(k)).map(|p| p.value_type);
            document(&t, k) && !x.is_null()
                || !(prune(schema, t.as_ref(), x, &document) && (!x.is_array() || k == "Tags"))
        });
    }
}

/// Replaces each `Ref` to a resource, and each `Fn::GetAtt` of one of its attributes,
/// with what `f` returns for its logical ID and the attribute.
fn cross_refs(v: &mut Value, f: &mut impl FnMut(&str, Option<&str>) -> Option<Value>) {
    match v {
        Value::Object(o) => {
            if o.len() == 1
                && let Some(Value::String(r)) = o.get("Ref")
                && !r.starts_with("AWS::")
            {
                if let Some(n) = f(&r.clone(), None) {
                    *v = n;
                }
                return;
            }
            if o.len() == 1
                && let Some(Value::Array(a)) = o.get("Fn::GetAtt")
                && let [Value::String(l), Value::String(at)] = a.as_slice()
            {
                if let Some(n) = f(&l.clone(), Some(&at.clone())) {
                    *v = n;
                }
                return;
            }
            o.values_mut().for_each(|x| cross_refs(x, f));
        }
        Value::Array(a) => a.iter_mut().for_each(|x| cross_refs(x, f)),
        _ => {}
    }
}

/// The literal that stands for a `Ref` (no `attr`) or an `Fn::GetAtt` of `u` where no
/// import can: its ID for a `Ref`, its ARN identifier for `Arn`, and none otherwise.
fn literal_of(u: &Unit, attr: Option<&str>) -> Option<Value> {
    match attr {
        None => u.ids.last().map(|v| json!(v)),
        Some("Arn") => u
            .ids
            .iter()
            .find(|v| v.starts_with("arn:"))
            .map(|v| json!(v)),
        Some(_) => None,
    }
}

/// The ARNs anywhere in `v`, as plain strings or as `Fn::Sub` strings.
fn sub_arns<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) if s.starts_with("arn:") => out.push(s),
        Value::Object(o) => {
            if let Some(Value::String(s)) = o.get("Fn::Sub")
                && s.starts_with("arn:")
            {
                out.push(s);
            }
            o.values().for_each(|x| sub_arns(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| sub_arns(x, out)),
        _ => {}
    }
}

/// Logical IDs an `Fn::GetAtt` in `v` names.
fn collect_getatts(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            if let Some(Value::Array(a)) = o.get("Fn::GetAtt")
                && let Some(Value::String(l)) = a.first()
            {
                out.insert(l.clone());
            }
            o.values().for_each(|x| collect_getatts(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| collect_getatts(x, out)),
        _ => {}
    }
}

/// Names a `Ref` in `v` points to.
fn collect_refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            if let Some(Value::String(r)) = o.get("Ref") {
                out.insert(r.clone());
            }
            o.values().for_each(|x| collect_refs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| collect_refs(x, out)),
        _ => {}
    }
}

/// Whether `leaf` is the ID AWS generated for `u`, which a template creates anew in the
/// target, so a reference to it must be a `Ref`: IDs of the shapes `is_generated_id`
/// knows, and those of API Gateway APIs and Amazon Cognito pools and clients, whose
/// shapes alone look like names.
fn generated(u: &Unit, leaf: &str) -> bool {
    // `Ref` returns a resource's own ID: its single identifier, or the part of a
    // composite one it stands for, which differs by type.
    let own = match u.kind.as_str() {
        "AWS::Cognito::UserPoolClient" | "AWS::ApiGateway::Resource" => {
            u.ids.len() > 1 && u.ids.last().is_some_and(|v| v == leaf)
        }
        "AWS::EC2::EIP" => leaf.starts_with("eipalloc-") && u.ids.iter().any(|v| v == leaf),
        _ => u.ids.len() == 1 && u.ids[0] == leaf,
    };
    if !own {
        return false;
    }
    let alnum = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_alphanumeric());
    is_generated_id(leaf)
        || match u.kind.as_str() {
            "AWS::ApiGateway::RestApi" | "AWS::ApiGatewayV2::Api" => {
                alnum(leaf, 10) && leaf.chars().all(|c| !c.is_ascii_uppercase())
            }
            "AWS::Cognito::UserPool" => leaf
                .split_once('_')
                .is_some_and(|(r, id)| r.contains('-') && id.len() >= 9 && alnum(id, id.len())),
            "AWS::Cognito::UserPoolClient" => {
                (20..=128).contains(&leaf.len()) && alnum(leaf, leaf.len())
            }
            "AWS::Cognito::IdentityPool" => leaf
                .split_once(':')
                .is_some_and(|(r, id)| r.contains('-') && is_generated_id(id)),
            // A resource ID, such as `abc123`, as part of its composite identifier.
            "AWS::ApiGateway::Resource" => {
                (6..=10).contains(&leaf.len()) && alnum(leaf, leaf.len())
            }
            // Such as `E1A2B3C4D5E6F7`.
            "AWS::CloudFront::Distribution"
            | "AWS::CloudFront::OriginAccessControl"
            | "AWS::CloudFront::CloudFrontOriginAccessIdentity" => {
                leaf.starts_with('E')
                    && (13..=14).contains(&leaf.len())
                    && alnum(leaf, leaf.len())
                    && leaf.chars().all(|c| !c.is_ascii_lowercase())
            }
            _ => false,
        }
}

/// An ID AWS generated, such as `vpc-0a1b2c3d` or a key ID; a template creates a new one
/// in the target, so a reference to it must be a `Ref`.
fn is_generated_id(s: &str) -> bool {
    let hex = |p: &str| p.len() >= 8 && p.chars().all(|c| c.is_ascii_hexdigit());
    if let Some((prefix, rest)) = s.rsplit_once('-')
        && hex(rest)
        && !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_lowercase() || c == '-')
    {
        return true;
    }
    // A UUID, such as a KMS key ID.
    let p: Vec<&str> = s.split('-').collect();
    p.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&p)
            .all(|(n, x)| x.len() == *n && hex(&format!("{x:0>8}")))
}

fn namespace(kind: &str) -> String {
    kind.split("::").nth(1).unwrap_or(kind).to_ascii_lowercase()
}

/// A file and stack name: letters, digits and `-`, at most 60 characters.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out: String = out.trim_matches('-').chars().take(60).collect();
    let out = out.trim_end_matches('-');
    if out.is_empty() {
        "workload".into()
    } else if reserved_on_windows(out) {
        format!("{out}-workload")
    } else {
        out.into()
    }
}

/// A name Windows reserves for a device, such as `CON` or `com1`, with any extension.
pub fn reserved_on_windows(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.ends_with(|c: char| ('1'..='9').contains(&c)))
}

fn unique(base: &str, taken: &mut BTreeSet<String>) -> String {
    let mut n = base.to_string();
    let mut i = 2;
    while !taken.insert(n.clone()) {
        n = format!("{base}-{i}");
        i += 1;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(logical: &str, kind: &str, ids: &[&str], props: Value) -> Unit {
        Unit {
            logical: logical.into(),
            kind: kind.into(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
            body: json!({ "Type": kind, "Properties": props }),
        }
    }

    fn account() -> Vec<Unit> {
        vec![
            unit(
                "Vpc",
                "AWS::EC2::VPC",
                &["vpc-0a1b2c3d4e"],
                json!({ "CidrBlock": "10.0.0.0/16" }),
            ),
            unit(
                "Subnet",
                "AWS::EC2::Subnet",
                &["subnet-0a1b2c3d4e"],
                json!({ "VpcId": "vpc-0a1b2c3d4e" }),
            ),
            unit("RoleA", "AWS::IAM::Role", &["role-a"], json!({})),
            unit("RoleB", "AWS::IAM::Role", &["role-b"], json!({})),
            unit(
                "FnA",
                "AWS::Lambda::Function",
                &["fn-a"],
                json!({ "Role": "arn:aws:iam::111122223333:role/role-a", "VpcConfig": { "SubnetIds": ["subnet-0a1b2c3d4e"] } }),
            ),
            unit(
                "FnB",
                "AWS::Lambda::Function",
                &["fn-b"],
                json!({ "Role": "arn:aws:iam::111122223333:role/role-b", "VpcConfig": { "SubnetIds": ["subnet-0a1b2c3d4e"] }, "Code": { "S3Key": { "Ref": "FnBCodeS3Key" } } }),
            ),
            unit(
                "LogA",
                "AWS::Logs::LogGroup",
                &["/aws/lambda/fn-a"],
                json!({}),
            ),
            unit(
                "Api",
                "AWS::ApiGateway::RestApi",
                &["a1b2c3d4e5"],
                json!({ "Name": "api" }),
            ),
            unit(
                "Stage",
                "AWS::ApiGateway::Stage",
                &["a1b2c3d4e5", "prod"],
                json!({}),
            ),
            unit(
                "Method",
                "AWS::ApiGateway::Method",
                &["a1b2c3d4e5", "r1", "GET"],
                json!({ "Integration": { "Uri": "arn:aws:apigateway:eu-central-1:lambda:path/2015-03-31/functions/arn:aws:lambda:eu-central-1:111122223333:function:fn-a/invocations" } }),
            ),
            unit("Lonely", "AWS::S3::Bucket", &["lonely-bucket"], json!({})),
        ]
    }

    #[test]
    fn resources_group_by_reference_and_shared_ones_are_imported() {
        let params = Map::from_iter([("FnBCodeS3Key".to_string(), json!({ "Type": "String" }))]);
        let ws = group(&account(), &params, |_| None);
        let names: BTreeMap<&str, &Workload> = ws.iter().map(|w| (w.name.as_str(), w)).collect();
        assert_eq!(
            names.keys().copied().collect::<Vec<_>>(),
            ["api", "fn-b", "shared", "standalone-s3"]
        );
        assert_eq!(
            names["api"].resources,
            ["RoleA", "FnA", "LogA", "Api", "Stage", "Method"]
        );
        assert_eq!(names["shared"].resources, ["Vpc", "Subnet"]);
        let fnb = &names["fn-b"].template;
        assert_eq!(
            fnb["Resources"]["FnB"]["Properties"]["VpcConfig"]["SubnetIds"][0],
            json!({ "Fn::ImportValue": "discovered-Subnet" })
        );
        assert_eq!(fnb["Resources"]["FnB"]["DependsOn"], json!(["RoleB"]));
        assert_eq!(fnb["Parameters"]["FnBCodeS3Key"]["Type"], "String");
        let shared = &names["shared"].template;
        assert_eq!(
            shared["Resources"]["Subnet"]["Properties"]["VpcId"],
            json!({ "Ref": "Vpc" })
        );
        assert_eq!(
            shared["Outputs"]["SubnetExport"]["Export"]["Name"],
            "discovered-Subnet"
        );
        assert!(names["fn-b"].imports.contains("shared"));
    }

    #[test]
    fn a_grouping_tag_merges_workloads() {
        let ws = group(&account(), &Map::new(), |u| {
            ["FnB", "Api", "Lonely"]
                .contains(&u.logical.as_str())
                .then(|| "orders".to_string())
        });
        // With one workload using the subnet, nothing is shared.
        let names: Vec<&str> = ws.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["orders"]);
    }

    #[test]
    fn references_both_ways_add_no_cycle() {
        let units = vec![
            unit(
                "Role",
                "AWS::IAM::Role",
                &["app-role"],
                json!({ "ManagedPolicyArns": ["arn:aws:iam::111122223333:policy/app-policy"] }),
            ),
            unit(
                "Policy",
                "AWS::IAM::ManagedPolicy",
                &["arn:aws:iam::111122223333:policy/app-policy"],
                json!({ "Roles": ["app-role"] }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        assert_eq!(ws[0].name, "app-role", "one unit, named by its leader");
        let r = &ws[0].template["Resources"];
        let both = r["Role"].get("DependsOn").is_some() && r["Policy"].get("DependsOn").is_some();
        assert!(!both, "{r}");
    }

    #[test]
    fn a_workload_over_the_quotas_splits_and_imports_from_earlier_pieces() {
        // An instance in 600 security groups of one VPC: one workload of 602 resources,
        // over the 500 resources and the 200 outputs of a template.
        let sg = |k: usize| format!("sg-{k:012x}");
        let mut units = vec![unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({}))];
        for k in 0..600 {
            units.push(unit(
                &format!("Sg{k}"),
                "AWS::EC2::SecurityGroup",
                &[&sg(k)],
                json!({ "VpcId": "vpc-0a1b2c3d4e" }),
            ));
        }
        units.push(unit(
            "Instance",
            "AWS::EC2::Instance",
            &["i-0a1b2c3d4e5f"],
            json!({ "SecurityGroupIds": (0..600).map(sg).collect::<Vec<_>>() }),
        ));
        let ws = group(&units, &Map::new(), |_| None);
        assert!(
            ws.len() >= 4,
            "{:?}",
            ws.iter().map(|w| &w.name).collect::<Vec<_>>()
        );
        assert_eq!(ws.iter().map(|w| w.resources.len()).sum::<usize>(), 602);
        let file_of: BTreeMap<&str, &Workload> = ws
            .iter()
            .flat_map(|w| w.resources.iter().map(move |r| (r.as_str(), w)))
            .collect();
        let mut literal = 0;
        for w in &ws {
            let t = &w.template;
            assert!(t["Resources"].as_object().unwrap().len() <= PER_STACK);
            assert!(
                t.get("Outputs")
                    .and_then(Value::as_object)
                    .is_none_or(|o| o.len() <= MAX_OUTPUTS)
            );
            for r in t["Resources"].as_object().unwrap().values() {
                literal += leaves(&r["Properties"]).len();
                let mut v = Vec::new();
                imports_in(&r["Properties"], &mut v);
                for target in v {
                    // Imported from an earlier piece, which exports it.
                    let from = file_of[target.as_str()];
                    assert!(w.imports.contains(&from.name), "{target}");
                    assert!(!from.imports.contains(&w.name), "no cycle");
                    assert!(
                        from.template["Outputs"]
                            .get(format!("{target}Export"))
                            .is_some()
                    );
                }
            }
        }
        assert_eq!(literal, 0, "every ID is a Ref or an import");
    }

    /// The logical IDs `v` imports by `Fn::ImportValue`.
    fn imports_in(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => {
                if let Some(Value::String(n)) = o.get("Fn::ImportValue") {
                    out.push(n.trim_start_matches("discovered-").to_string());
                }
                o.values().for_each(|x| imports_in(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| imports_in(x, out)),
            _ => {}
        }
    }

    #[test]
    fn generic_parts_of_a_composite_id_are_no_reference() {
        let units = vec![
            unit(
                "Api",
                "AWS::ApiGateway::RestApi",
                &["a1b2c3d4e5"],
                json!({ "Name": "api" }),
            ),
            unit(
                "Method",
                "AWS::ApiGateway::Method",
                &["a1b2c3d4e5", "r1", "GET"],
                json!({}),
            ),
            unit(
                "Cdn",
                "AWS::CloudFront::Distribution",
                &["E1ABCDEF"],
                json!({ "DistributionConfig": { "DefaultCacheBehavior": { "AllowedMethods": ["GET"] } } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let cdn = ws
            .iter()
            .find(|w| w.resources.contains(&"Cdn".to_string()))
            .unwrap();
        assert_eq!(cdn.resources, ["Cdn"]);
    }

    #[test]
    fn an_elastic_ip_is_referred_to_by_its_allocation_id() {
        let units = vec![
            unit("Eip", "AWS::EC2::EIP", &["eipalloc-0a1b2c3d4e"], json!({})),
            unit(
                "Nat",
                "AWS::EC2::NatGateway",
                &["nat-0a1b2c3d4e"],
                json!({ "AllocationId": "eipalloc-0a1b2c3d4e" }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(
            ws[0].template["Resources"]["Nat"]["Properties"]["AllocationId"],
            json!({ "Fn::GetAtt": ["Eip", "AllocationId"] })
        );
    }

    #[test]
    fn api_and_cognito_ids_are_wired_by_their_type() {
        let units = [
            unit(
                "Pool",
                "AWS::Cognito::UserPool",
                &["eu-central-1_AbCdEf123"],
                json!({ "UserPoolName": "users" }),
            ),
            unit(
                "Client",
                "AWS::Cognito::UserPoolClient",
                &["eu-central-1_AbCdEf123", "1h57kf5cpq17m0eml12exampl"],
                json!({ "UserPoolId": "eu-central-1_AbCdEf123" }),
            ),
            unit(
                "Api",
                "AWS::ApiGatewayV2::Api",
                &["a1bcdef2gh"],
                json!({ "Name": "http" }),
            ),
            unit(
                "Stage",
                "AWS::ApiGatewayV2::Stage",
                &["a1bcdef2gh", "prod"],
                json!({ "ApiId": "a1bcdef2gh", "StageName": "prod" }),
            ),
            // A name of the same shape as an API ID stays a name.
            unit("Bucket", "AWS::S3::Bucket", &["a1bcdef2gh"], json!({})),
        ];
        let by = |l: &str| units.iter().find(|u| u.logical == l).unwrap();
        assert!(generated(by("Pool"), "eu-central-1_AbCdEf123"));
        assert!(generated(by("Api"), "a1bcdef2gh"));
        assert!(!generated(by("Bucket"), "a1bcdef2gh"));
        assert!(!generated(by("Pool"), "a1bcdef2gh"), "not its ID");
        let ws = group(&units[..4], &Map::new(), |_| None);
        let all: Map<String, Value> = ws
            .iter()
            .flat_map(|w| w.template["Resources"].as_object().unwrap().clone())
            .collect();
        assert_eq!(
            all["Client"]["Properties"]["UserPoolId"],
            json!({ "Ref": "Pool" })
        );
        assert_eq!(all["Stage"]["Properties"]["ApiId"], json!({ "Ref": "Api" }));
    }

    #[test]
    fn workload_names_come_from_identifiers_not_logical_ids() {
        let u =
            |logical: &str, kind: &str, id: &str, props: Value| unit(logical, kind, &[id], props);
        let long = "OrdersServiceCertificatePolicyForTheTokenExchangeRoleAliasOfTheFleet";
        assert_eq!(
            display_name(&u("IoTPolicyHV", "AWS::IoT::Policy", long, json!({}))),
            &long[..50]
        );
        assert_eq!(
            display_name(&u(
                "GreengrassV2DeploymentXy",
                "AWS::GreengrassV2::Deployment",
                "1234abcd-12ab-34cd-56ef-1234567890ab",
                json!({})
            )),
            "greengrassv2-deployment-1234abcd"
        );
        assert_eq!(
            display_name(&u(
                "FnAb",
                "AWS::Lambda::Function",
                "arn:aws:lambda:eu-central-1:111122223333:function:0a1b2c3d4e5f",
                json!({ "FunctionName": "orders" })
            )),
            "orders"
        );
    }

    #[test]
    fn a_vpc_id_refers_to_the_vpc_not_to_resources_that_name_it_in_their_identifier() {
        let units = [
            unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d"], json!({})),
            unit(
                "Attachment",
                "AWS::EC2::VPCGatewayAttachment",
                &["IGW", "vpc-0a1b2c3d"],
                json!({ "VpcId": "vpc-0a1b2c3d" }),
            ),
            unit(
                "Cidr",
                "AWS::EC2::VPCCidrBlock",
                &["vpc-cidr-assoc-0a1b2c3d", "vpc-0a1b2c3d"],
                json!({ "VpcId": "vpc-0a1b2c3d", "CidrBlock": "172.31.0.0/16" }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        let r = &ws[0].template["Resources"];
        assert_eq!(
            r["Attachment"]["Properties"]["VpcId"],
            json!({ "Ref": "Vpc" })
        );
        assert_eq!(r["Cidr"]["Properties"]["VpcId"], json!({ "Ref": "Vpc" }));
    }

    #[test]
    fn empty_settings_are_dropped_outside_documents() {
        let mut p = json!({
            "ResponseHeadersPolicyConfig": { "SecurityHeadersConfig": {
                "ContentSecurityPolicy": {}, "FrameOptions": { "Override": false } } },
            "Tags": [],
            "Headers": [],
            "Definition": { "States": { "A": { "Parameters": {} } } },
            "Gone": null
        });
        prune_empty("AWS::Unknown::Thing", &mut p);
        assert_eq!(
            p,
            json!({
                "ResponseHeadersPolicyConfig": { "SecurityHeadersConfig": {
                    "FrameOptions": { "Override": false } } },
                "Headers": [],
                "Definition": { "States": { "A": { "Parameters": {} } } }
            })
        );
    }

    #[test]
    fn the_root_resource_of_an_api_is_its_root_resource_id() {
        let units = [
            unit(
                "Api",
                "AWS::ApiGateway::RestApi",
                &["a1bcdef2gh"],
                json!({ "Name": "orders" }),
            ),
            unit(
                "Root",
                "AWS::ApiGateway::Resource",
                &["a1bcdef2gh", "x1y2z3w4v5"],
                json!({ "RestApiId": "a1bcdef2gh" }),
            ),
            unit(
                "Items",
                "AWS::ApiGateway::Resource",
                &["a1bcdef2gh", "p9q8r7"],
                json!({ "RestApiId": "a1bcdef2gh", "ParentId": "x1y2z3w4v5", "PathPart": "items" }),
            ),
            unit(
                "Get",
                "AWS::ApiGateway::Method",
                &["a1bcdef2gh", "p9q8r7", "GET"],
                json!({ "RestApiId": "a1bcdef2gh", "ResourceId": "p9q8r7", "HttpMethod": "GET" }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        let r = &ws[0].template["Resources"];
        assert!(r.get("Root").is_none(), "{r}");
        assert_eq!(ws[0].resources, ["Api", "Items", "Get"]);
        assert_eq!(
            r["Items"]["Properties"]["ParentId"],
            json!({ "Fn::GetAtt": ["Api", "RootResourceId"] })
        );
        assert_eq!(
            r["Items"]["Properties"]["RestApiId"],
            json!({ "Ref": "Api" })
        );
        assert_eq!(
            r["Get"]["Properties"]["ResourceId"],
            json!({ "Ref": "Items" })
        );
    }

    #[test]
    fn json_documents_by_the_specification_keep_their_empty_objects() {
        let mut p = json!({
            "RepositoryPolicyText": { "Statement": [{ "Condition": {} }] },
            "ImageScanningConfiguration": {}
        });
        prune_empty("AWS::ECR::Repository", &mut p);
        assert_eq!(
            p,
            json!({ "RepositoryPolicyText": { "Statement": [{ "Condition": {} }] } })
        );
    }

    #[test]
    fn what_cloudformation_does_not_create_as_read_is_cleaned() {
        let mut b = json!({ "Properties": {
            "GroupId": "sg-1", "GroupName": "web",
            "SourceSecurityGroupId": "sg-2", "SourceSecurityGroupName": "db", "IpProtocol": "tcp" } });
        normalize("AWS::EC2::SecurityGroupIngress", &mut b);
        assert_eq!(
            b["Properties"],
            json!({ "GroupId": "sg-1", "SourceSecurityGroupId": "sg-2", "IpProtocol": "tcp" })
        );
        let mut b = json!({ "Properties": { "AvailabilityZone": "eu-central-1a", "AvailabilityZoneId": "euc1-az2" } });
        normalize("AWS::EC2::Subnet", &mut b);
        assert_eq!(
            b["Properties"],
            json!({ "AvailabilityZone": "eu-central-1a" })
        );
        let mut b = json!({ "Properties": { "DeliveryDestinationType": "XRAY", "DestinationResourceArn": "" } });
        normalize("AWS::Logs::DeliveryDestination", &mut b);
        assert_eq!(
            b["Properties"],
            json!({ "DeliveryDestinationType": "XRAY" })
        );
        let mut b = json!({ "Properties": { "Content": "{\"schemaVersion\":\"2.2\"}" } });
        normalize("AWS::SSM::Document", &mut b);
        assert_eq!(
            b["Properties"]["Content"],
            json!({ "schemaVersion": "2.2" })
        );
    }

    #[test]
    fn a_parameter_that_defaults_to_empty_makes_its_property_optional() {
        let params = Map::from_iter([
            (
                "Key".to_string(),
                json!({ "Type": "String", "Default": "" }),
            ),
            (
                "Pass".to_string(),
                json!({ "Type": "String", "NoEcho": "true" }),
            ),
        ]);
        let units = [unit(
            "Fn",
            "AWS::Lambda::Function",
            &["fn"],
            json!({ "Code": { "S3Key": { "Ref": "Key" } }, "Secret": { "Ref": "Pass" } }),
        )];
        let ws = group(&units, &params, |_| None);
        let t = &ws[0].template;
        assert_eq!(
            t["Resources"]["Fn"]["Properties"]["Code"]["S3Key"],
            json!({ "Fn::If": ["KeyGiven", { "Ref": "Key" }, { "Ref": "AWS::NoValue" }] })
        );
        assert_eq!(
            t["Resources"]["Fn"]["Properties"]["Secret"],
            json!({ "Ref": "Pass" })
        );
        assert_eq!(
            t["Conditions"]["KeyGiven"],
            json!({ "Fn::Not": [{ "Fn::Equals": [{ "Ref": "Key" }, ""] }] })
        );
    }

    #[test]
    fn a_rule_belongs_to_its_group_and_keeps_workloads_apart() {
        let mut units = vec![unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({}))];
        for k in 0..2 {
            let sg = format!("sg-0{k}a1b2c3d4");
            units.push(unit(
                &format!("Web{k}"),
                "AWS::EC2::Instance",
                &[&format!("i-0{k}a1b2c3d4e")],
                json!({ "SecurityGroupIds": [sg] }),
            ));
            units.push(unit(
                &format!("Sg{k}"),
                "AWS::EC2::SecurityGroup",
                &[&sg],
                json!({ "GroupName": format!("web{k}"), "VpcId": "vpc-0a1b2c3d4e" }),
            ));
            units.push(Unit {
                logical: format!("Sg{k}Ingress"),
                kind: "AWS::EC2::SecurityGroupIngress".into(),
                ids: Vec::new(),
                body: json!({ "Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
                    "GroupId": sg, "SourceSecurityGroupId": sg, "IpProtocol": "-1" } }),
            });
        }
        let ws = group(&units, &Map::new(), |_| None);
        let names: Vec<&str> = ws.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(
            names,
            ["ec2-instance-i00a1b2c", "ec2-instance-i01a1b2c", "shared"],
            "{names:?}"
        );
        let web0 = &ws[0];
        assert_eq!(web0.resources, ["Web0", "Sg0", "Sg0Ingress"]);
        assert_eq!(
            web0.template["Resources"]["Sg0Ingress"]["Properties"]["SourceSecurityGroupId"],
            json!({ "Ref": "Sg0" })
        );
    }

    #[test]
    fn a_default_group_rule_that_names_a_group_stays_with_that_group() {
        let units = [
            unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({})),
            unit(
                "Default",
                "AWS::EC2::SecurityGroup",
                &["sg-0d0d0d0d0d"],
                json!({ "GroupName": "default", "VpcId": "vpc-0a1b2c3d4e" }),
            ),
            unit(
                "App",
                "AWS::EC2::SecurityGroup",
                &["sg-0a0a0a0a0a"],
                json!({ "GroupName": "app", "VpcId": "vpc-0a1b2c3d4e" }),
            ),
            unit(
                "Inst",
                "AWS::EC2::Instance",
                &["i-0a1b2c3d4e"],
                json!({ "SecurityGroupIds": ["sg-0a0a0a0a0a"] }),
            ),
            // A second workload in the VPC, so the VPC is shared.
            unit(
                "Other",
                "AWS::EC2::SecurityGroup",
                &["sg-0b0b0b0b0b"],
                json!({ "GroupName": "other", "VpcId": "vpc-0a1b2c3d4e" }),
            ),
            unit(
                "Inst2",
                "AWS::EC2::Instance",
                &["i-0b1b2c3d4e"],
                json!({ "SecurityGroupIds": ["sg-0b0b0b0b0b"] }),
            ),
            Unit {
                logical: "DefaultIngress".into(),
                kind: "AWS::EC2::SecurityGroupIngress".into(),
                ids: Vec::new(),
                body: json!({ "Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
                    "GroupId": "sg-0d0d0d0d0d", "SourceSecurityGroupId": "sg-0a0a0a0a0a", "IpProtocol": "tcp" } }),
            },
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let by: BTreeMap<&str, &Workload> = ws.iter().map(|w| (w.name.as_str(), w)).collect();
        assert_eq!(
            by["shared"].resources,
            ["Vpc"],
            "{:?}",
            by.keys().collect::<Vec<_>>()
        );
        let inst = ws
            .iter()
            .find(|w| w.resources.contains(&"Inst".to_string()))
            .unwrap();
        assert!(
            inst.resources.contains(&"App".to_string())
                && inst.resources.contains(&"DefaultIngress".to_string())
        );
        assert_eq!(
            inst.template["Resources"]["DefaultIngress"]["Properties"]["GroupId"],
            json!({ "Fn::ImportValue": "discovered-Vpc-DefaultSecurityGroup" })
        );
    }

    #[test]
    fn a_default_security_group_is_its_vpcs_attribute() {
        let units = [
            unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({})),
            unit(
                "Default",
                "AWS::EC2::SecurityGroup",
                &["sg-0a1b2c3d4e"],
                json!({ "GroupName": "default", "VpcId": "vpc-0a1b2c3d4e", "GroupDescription": "default VPC security group" }),
            ),
            Unit {
                logical: "DefaultIngress".into(),
                kind: "AWS::EC2::SecurityGroupIngress".into(),
                ids: Vec::new(),
                body: json!({ "Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
                    "GroupId": "sg-0a1b2c3d4e", "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "10.0.0.0/8" } }),
            },
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        let r = &ws[0].template["Resources"];
        assert!(r.get("Default").is_none(), "{r}");
        assert_eq!(
            r["DefaultIngress"]["Properties"]["GroupId"],
            json!({ "Fn::GetAtt": ["Vpc", "DefaultSecurityGroup"] })
        );
    }

    #[test]
    fn a_split_api_imports_its_root_resource_id_from_the_earlier_piece() {
        let mut units = vec![unit(
            "Api",
            "AWS::ApiGateway::RestApi",
            &["a1bcdef2gh"],
            json!({ "Name": "big" }),
        )];
        units.push(unit(
            "Root",
            "AWS::ApiGateway::Resource",
            &["a1bcdef2gh", "x1y2z3w4v5"],
            json!({ "RestApiId": "a1bcdef2gh" }),
        ));
        for k in 0..600 {
            units.push(unit(
                &format!("R{k}"),
                "AWS::ApiGateway::Resource",
                &["a1bcdef2gh", &format!("r{k:05}")],
                json!({ "RestApiId": "a1bcdef2gh", "ParentId": "x1y2z3w4v5", "PathPart": format!("p{k}") }),
            ));
        }
        let ws = group(&units, &Map::new(), |_| None);
        assert!(ws.len() > 1);
        let mut imported = 0;
        for w in &ws {
            for r in w.template["Resources"].as_object().unwrap().values() {
                let parent = &r["Properties"]["ParentId"];
                assert!(!parent.is_string(), "a literal root ID stays: {parent}");
                if parent.get("Fn::ImportValue").is_some() {
                    imported += 1;
                    assert_eq!(parent["Fn::ImportValue"], "discovered-Api-RootResourceId");
                }
            }
        }
        assert!(imported > 0);
        let first = ws
            .iter()
            .find(|w| w.resources.contains(&"Api".to_string()))
            .unwrap();
        assert_eq!(
            first.template["Outputs"]["ApiRootResourceIdExport"]["Value"],
            json!({ "Fn::GetAtt": ["Api", "RootResourceId"] })
        );
    }

    #[test]
    fn a_ref_the_generator_wrote_across_workloads_becomes_an_import() {
        let units = [
            unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({})),
            unit(
                "A",
                "AWS::EC2::Subnet",
                &["subnet-0a1b2c3d4e"],
                json!({ "VpcId": { "Ref": "Vpc" } }),
            ),
            unit(
                "B",
                "AWS::EC2::Subnet",
                &["subnet-0b1b2c3d4e"],
                json!({ "VpcId": "vpc-0a1b2c3d4e" }),
            ),
            unit(
                "FnA",
                "AWS::Lambda::Function",
                &["fn-a"],
                json!({ "VpcConfig": { "SubnetIds": ["subnet-0a1b2c3d4e"] } }),
            ),
            unit(
                "FnB",
                "AWS::Lambda::Function",
                &["fn-b"],
                json!({ "VpcConfig": { "SubnetIds": ["subnet-0b1b2c3d4e"] } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let a = ws
            .iter()
            .find(|w| w.resources.contains(&"A".to_string()))
            .unwrap();
        assert!(
            !a.resources.contains(&"Vpc".to_string()),
            "{:?}",
            a.resources
        );
        assert_eq!(
            a.template["Resources"]["A"]["Properties"]["VpcId"],
            json!({ "Fn::ImportValue": "discovered-Vpc" })
        );
    }

    #[test]
    fn the_source_account_becomes_the_deployment_account() {
        let mut v = json!({
            "Role": "arn:aws:iam::111122223333:role/r",
            "Sub": { "Fn::Sub": "arn:${AWS::Partition}:kms:x:111122223333:key/k" },
            "Var": { "Fn::Sub": ["111122223333/${Key111122223333}", { "X": "111122223333" }] },
            "Ref": { "Ref": "Bucket111122223333" },
            "Att": { "Fn::GetAtt": ["Bucket111122223333", "Arn"] },
            "If": { "Fn::If": ["Has111122223333", "a-111122223333", "b"] },
            "Other": "444455556666",
            "Policy": { "Condition": { "StringEquals": { "kms:CallerAccount": "111122223333" } } }
        });
        own_account(&mut v, "111122223333");
        assert_eq!(
            v,
            json!({
                "Role": { "Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/r" },
                "Sub": { "Fn::Sub": "arn:${AWS::Partition}:kms:x:${AWS::AccountId}:key/k" },
                "Var": { "Fn::Sub": ["${AWS::AccountId}/${Key111122223333}",
                    { "X": { "Fn::Sub": "${AWS::AccountId}" } }] },
                "Ref": { "Ref": "Bucket111122223333" },
                "Att": { "Fn::GetAtt": ["Bucket111122223333", "Arn"] },
                "If": { "Fn::If": ["Has111122223333", { "Fn::Sub": "a-${AWS::AccountId}" }, "b"] },
                "Other": "444455556666",
                "Policy": { "Condition": { "StringEquals": { "kms:CallerAccount": { "Fn::Sub": "${AWS::AccountId}" } } } }
            })
        );
    }

    #[test]
    fn what_the_iac_generator_reads_back_but_cloudformation_rejects_is_dropped() {
        let mut b = json!({ "Properties": { "AllocationId": "eipalloc-1", "EIP": "1.2.3.4" } });
        normalize("AWS::EC2::EIPAssociation", &mut b);
        assert_eq!(b["Properties"], json!({ "AllocationId": "eipalloc-1" }));
        let mut b = json!({ "Properties": { "RoleName": "r", "MaxSigninSessionDuration": 3600 } });
        normalize("AWS::IAM::Role", &mut b);
        assert_eq!(b["Properties"], json!({ "RoleName": "r" }));
        let mut b = json!({ "Properties": { "AvailabilityZone": "eu-west-1a", "AvailabilityZoneId": "euw1-az1",
            "BlockDeviceMappings": [{ "DeviceName": "/dev/xvda", "Ebs": { "VolumeSize": 8, "Throughput": 125 } }] } });
        normalize("AWS::EC2::Instance", &mut b);
        assert_eq!(
            b["Properties"],
            json!({ "AvailabilityZone": "eu-west-1a",
            "BlockDeviceMappings": [{ "DeviceName": "/dev/xvda", "Ebs": { "VolumeSize": 8 } }] })
        );
        let mut b = json!({ "Properties": { "Schema": [
            { "Name": "email", "Required": true }, { "Name": "phone_number_verified" },
            { "Name": "sub", "Required": true }, { "Name": "custom:tier" } ] } });
        normalize("AWS::Cognito::UserPool", &mut b);
        assert_eq!(
            b["Properties"]["Schema"],
            json!([{ "Name": "email", "Required": true }, { "Name": "custom:tier" }])
        );
    }

    #[test]
    fn a_permission_belongs_to_its_function_by_arn() {
        let arn = "arn:aws:lambda:eu-west-1:111122223333:function:cron-fn";
        let units = [
            unit(
                "Rule",
                "AWS::Events::Rule",
                &["cron-rule"],
                json!({ "Targets": [{ "Arn": arn }] }),
            ),
            unit(
                "Fn",
                "AWS::Lambda::Function",
                &["cron-fn"],
                json!({ "Role": "arn:aws:iam::111122223333:role/r" }),
            ),
            unit(
                "Perm",
                "AWS::Lambda::Permission",
                &[arn, "cron-rule-perm"],
                json!({ "FunctionName": arn, "SourceArn": "arn:aws:events:eu-west-1:111122223333:rule/cron-rule" }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let names: Vec<(&str, &Vec<String>)> =
            ws.iter().map(|w| (w.name.as_str(), &w.resources)).collect();
        assert_eq!(ws.len(), 1, "{names:?}");
    }

    #[test]
    fn an_instance_with_network_interfaces_leaves_address_subnet_and_groups_to_them() {
        let mut attached = json!({ "Properties": {
            "NetworkInterfaces": [{ "DeviceIndex": "0", "NetworkInterfaceId": { "Ref": "Eni" } }],
            "PrivateIpAddress": "10.0.0.5", "SecurityGroupIds": [{ "Ref": "Sg" }],
            "SubnetId": "subnet-0a1b2c3d" } });
        normalize("AWS::EC2::Instance", &mut attached);
        assert_eq!(
            attached["Properties"],
            json!({ "NetworkInterfaces": [{ "DeviceIndex": "0", "NetworkInterfaceId": { "Ref": "Eni" } }] })
        );
        let mut created = json!({ "Properties": {
            "NetworkInterfaces": [{ "DeviceIndex": "0", "AssociatePublicIpAddress": true }],
            "SecurityGroupIds": ["sg-0a1b2c3d"], "SubnetId": "subnet-0a1b2c3d",
            "Ipv6AddressCount": 1 } });
        normalize("AWS::EC2::Instance", &mut created);
        assert_eq!(
            created["Properties"],
            json!({ "NetworkInterfaces": [{ "DeviceIndex": "0", "AssociatePublicIpAddress": true,
                "GroupSet": ["sg-0a1b2c3d"], "SubnetId": "subnet-0a1b2c3d", "Ipv6AddressCount": 1 }] })
        );
    }

    #[test]
    fn a_permission_of_a_function_alias_belongs_to_the_function_not_a_namesake() {
        let arn = "arn:aws:lambda:eu-west-1:111122223333:function:cron-fn:live";
        let units = [
            unit("Fn", "AWS::Lambda::Function", &["cron-fn"], json!({})),
            unit("Param", "AWS::SSM::Parameter", &["live"], json!({})),
            unit(
                "Perm",
                "AWS::Lambda::Permission",
                &[arn, "perm-1"],
                json!({ "FunctionName": arn }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let with_fn = ws
            .iter()
            .find(|w| w.resources.iter().any(|r| r == "Fn"))
            .expect("the function's workload");
        assert!(
            with_fn.resources.iter().any(|r| r == "Perm"),
            "{:?}",
            with_fn.resources
        );
        assert!(!with_fn.resources.iter().any(|r| r == "Param"));
    }

    #[test]
    fn a_reference_another_template_creates_later_is_its_literal_only_where_one_is_right() {
        let topic = unit(
            "Topic",
            "AWS::SNS::Topic",
            &["arn:aws:sns:eu-west-1:111122223333:t"],
            json!({}),
        );
        let role = unit("Role", "AWS::IAM::Role", &["r"], json!({}));
        assert_eq!(
            literal_of(&topic, None),
            Some(json!("arn:aws:sns:eu-west-1:111122223333:t"))
        );
        assert_eq!(
            literal_of(&topic, Some("Arn")),
            Some(json!("arn:aws:sns:eu-west-1:111122223333:t"))
        );
        assert_eq!(literal_of(&topic, Some("TopicName")), None);
        assert_eq!(
            literal_of(&role, Some("Arn")),
            None,
            "a role's ID is its name, not its ARN"
        );
    }

    #[test]
    fn ids_inside_arns_take_variables_and_names_that_hold_one_stay() {
        let units = [
            unit("Eip", "AWS::EC2::EIP", &["eipalloc-0a1b2c3d4e"], json!({})),
            unit(
                "Sg",
                "AWS::EC2::SecurityGroup",
                &["sg-0a1b2c3d4e"],
                json!({
                "GroupName": "web/vpc-0a1b2c3d4e" }),
            ),
            unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({})),
            unit(
                "Policy",
                "AWS::IAM::ManagedPolicy",
                &["arn:aws:iam::111122223333:policy/p"],
                json!({
                "PolicyDocument": { "Statement": [{ "Resource": [
                    "arn:aws:ec2:eu-west-1:111122223333:elastic-ip/eipalloc-0a1b2c3d4e",
                    "arn:aws:ec2:eu-west-1:111122223333:security-group/sg-0a1b2c3d4e/${aws:username}",
                    { "Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc/vpc-0a1b2c3d4e" }
                ] }] } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let w = ws
            .iter()
            .find(|w| w.resources.iter().any(|r| r == "Policy"))
            .unwrap();
        // The policy refers to all three by the IDs in its ARNs, also the `Fn::Sub` one.
        for r in ["Eip", "Sg", "Vpc"] {
            assert!(w.resources.iter().any(|x| x == r), "{r}: {:?}", w.resources);
        }
        let res = &w.template["Resources"]["Policy"]["Properties"]["PolicyDocument"]["Statement"]
            [0]["Resource"];
        assert_eq!(
            res[0],
            json!({ "Fn::Sub": ["arn:aws:ec2:eu-west-1:111122223333:elastic-ip/${Id1}",
                { "Id1": { "Fn::GetAtt": ["Eip", "AllocationId"] } }] })
        );
        // A policy variable in a plain string stays literal text.
        assert_eq!(
            res[1],
            json!({ "Fn::Sub": "arn:aws:ec2:eu-west-1:111122223333:security-group/${Sg}/${!aws:username}" })
        );
        assert_eq!(
            res[2],
            json!({ "Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc/${Vpc}" })
        );
        // A name that holds an ID is not an ARN, and stays.
        assert_eq!(
            w.template["Resources"]["Sg"]["Properties"]["GroupName"],
            json!("web/vpc-0a1b2c3d4e")
        );
        // The variables make the dependencies implicit: no `DependsOn` next to them.
        assert!(
            w.template["Resources"]["Policy"].get("DependsOn").is_none(),
            "{}",
            w.template["Resources"]["Policy"]
        );
    }

    #[test]
    fn a_resource_a_get_att_names_needs_no_depends_on_for_its_literal_name() {
        let units = [
            unit("Role", "AWS::IAM::Role", &["fn-role"], json!({})),
            unit("Other", "AWS::IAM::Role", &["other-role"], json!({})),
            unit(
                "Fn",
                "AWS::Lambda::Function",
                &["fn-a"],
                json!({
                "Role": { "Fn::GetAtt": ["Role", "Arn"] },
                "Environment": { "Variables": {
                    "ROLE": "fn-role", "OTHER": "other-role",
                    "REGION": { "Ref": "AWS::Region" } } } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let w = ws
            .iter()
            .find(|w| w.resources.iter().any(|r| r == "Fn"))
            .unwrap();
        assert_eq!(w.template["Resources"]["Fn"]["DependsOn"], json!(["Other"]));
    }

    #[test]
    fn ids_inside_plain_arns_count_as_exports() {
        // One root naming more VPCs than a template can export, each in a plain ARN of
        // another template's policy: the workload splits by its outputs.
        let mut units: Vec<Unit> = (0..MAX_OUTPUTS + 1)
            .map(|k| {
                let id = format!("vpc-0a1b{k:06x}");
                unit(
                    &format!("Vpc{k}"),
                    "AWS::EC2::VPC",
                    &[id.as_str()],
                    json!({}),
                )
            })
            .collect();
        let arns: Vec<Value> = (0..MAX_OUTPUTS + 1)
            .map(|k| {
                json!(format!(
                    "arn:aws:ec2:eu-west-1:111122223333:vpc/vpc-0a1b{k:06x}"
                ))
            })
            .collect();
        units.push(unit(
            "Policy",
            "AWS::IAM::ManagedPolicy",
            &["arn:aws:iam::111122223333:policy/p"],
            json!({
            "PolicyDocument": { "Statement": [{ "Resource": arns }] } }),
        ));
        let ws = group(&units, &Map::new(), |_| None);
        assert!(
            ws.len() > 1,
            "{:?}",
            ws.iter().map(|w| &w.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_id_inside_an_arn_imports_from_the_shared_template_or_gets_a_note() {
        let arn = "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc/vpc-0a1b2c3d4e";
        let units = [
            unit("Vpc", "AWS::EC2::VPC", &["vpc-0a1b2c3d4e"], json!({})),
            unit(
                "P1",
                "AWS::SNS::Topic",
                &["t1"],
                json!({ "Note": { "Fn::Sub": arn } }),
            ),
            unit(
                "P2",
                "AWS::SQS::Queue",
                &["q2"],
                json!({ "Note": { "Fn::Sub": arn } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        let shared = ws.iter().find(|w| w.shared).expect("the VPC is shared");
        assert!(shared.resources.iter().any(|r| r == "Vpc"));
        assert!(
            shared.template["Outputs"]
                .as_object()
                .unwrap()
                .values()
                .any(|o| o["Export"]["Name"] == json!("discovered-Vpc"))
        );
        let p1 = ws
            .iter()
            .find(|w| w.resources.iter().any(|r| r == "P1"))
            .unwrap();
        assert_eq!(
            p1.template["Resources"]["P1"]["Properties"]["Note"],
            json!({ "Fn::Sub": [
                "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:vpc/${Id1}",
                { "Id1": { "Fn::ImportValue": "discovered-Vpc" } }] })
        );
        // Two resources that name each other inside ARNs: one keeps the ID, with a note.
        let units = [
            unit(
                "Vpc",
                "AWS::EC2::VPC",
                &["vpc-0a1b2c3d4e"],
                json!({
                "Note": ["arn:aws:ec2:eu-west-1:111122223333:security-group/sg-0a1b2c3d4e", "arn:aws:ec2:eu-west-1:111122223333:security-group/sg-0a1b2c3d4e"] }),
            ),
            unit(
                "Sg",
                "AWS::EC2::SecurityGroup",
                &["sg-0a1b2c3d4e"],
                json!({
                "Note": "arn:aws:ec2:eu-west-1:111122223333:vpc/vpc-0a1b2c3d4e" }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        let notes: Vec<&String> = ws[0]
            .notes
            .iter()
            .filter(|n| n.contains("would close a cycle"))
            .collect();
        assert_eq!(notes.len(), 1, "{:?}", ws[0].notes);
    }

    #[test]
    fn an_arn_with_a_qualifier_refers_to_its_own_service_first() {
        let units = [
            unit("Fn", "AWS::Lambda::Function", &["cron-fn"], json!({})),
            unit("Param", "AWS::SSM::Parameter", &["live"], json!({})),
        ];
        let index = index(&units);
        let arn = "arn:aws:lambda:eu-west-1:111122223333:function:cron-fn:live";
        assert_eq!(referred(&units, &index, arn), [0]);
        // A service whose ARN name differs from its type's still finds its resource.
        let units = [unit(
            "Sm",
            "AWS::StepFunctions::StateMachine",
            &["flow"],
            json!({}),
        )];
        let index = super::index(&units);
        let arn = "arn:aws:states:eu-west-1:111122223333:stateMachine:flow";
        assert_eq!(referred(&units, &index, arn), [0]);
    }

    #[test]
    fn a_get_att_keeps_a_function_with_its_role() {
        let units = [
            unit("Role", "AWS::IAM::Role", &["fn-role"], json!({})),
            unit(
                "Fn",
                "AWS::Lambda::Function",
                &["fn-a"],
                json!({
                "Role": { "Fn::GetAtt": ["Role", "Arn"] } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(
            ws.len(),
            1,
            "{:?}",
            ws.iter().map(|w| &w.name).collect::<Vec<_>>()
        );
        assert_eq!(
            ws[0].template["Resources"]["Fn"]["Properties"]["Role"],
            json!({ "Fn::GetAtt": ["Role", "Arn"] })
        );
    }

    #[test]
    fn a_volume_takes_one_zone_and_a_default_certificate_no_other_setting() {
        let mut v = json!({ "Properties": {
            "AvailabilityZone": "eu-west-1a", "AvailabilityZoneId": "euw1-az1", "Size": 8 } });
        normalize("AWS::EC2::Volume", &mut v);
        assert_eq!(
            v["Properties"],
            json!({ "AvailabilityZone": "eu-west-1a", "Size": 8 })
        );
        let mut d = json!({ "Properties": { "DistributionConfig": { "ViewerCertificate": {
            "CloudFrontDefaultCertificate": true, "MinimumProtocolVersion": "TLSv1",
            "SslSupportMethod": "vip" } } } });
        normalize("AWS::CloudFront::Distribution", &mut d);
        assert_eq!(
            d["Properties"]["DistributionConfig"]["ViewerCertificate"],
            json!({ "CloudFrontDefaultCertificate": true })
        );
    }

    #[test]
    fn a_distribution_refers_to_its_bucket_by_domain_and_its_access_control_by_id() {
        let units = [
            unit("Site", "AWS::S3::Bucket", &["site-bucket"], json!({})),
            unit(
                "Oac",
                "AWS::CloudFront::OriginAccessControl",
                &["E3EXAMPLEOAC01"],
                json!({}),
            ),
            unit(
                "Dist",
                "AWS::CloudFront::Distribution",
                &["E1A2B3C4D5E6F7"],
                json!({
                "DistributionConfig": { "Origins": [{
                    "DomainName": { "Fn::Sub": "site-bucket.s3.${AWS::Region}.amazonaws.com" },
                    "OriginAccessControlId": "E3EXAMPLEOAC01" }] } }),
            ),
            unit(
                "Policy",
                "AWS::S3::BucketPolicy",
                &["site-bucket"],
                json!({ "Bucket": "site-bucket", "PolicyDocument": { "Statement": [{
                    "Condition": { "StringEquals": {
                        "AWS:SourceArn": { "Fn::Sub": "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/E1A2B3C4D5E6F7" },
                        "Plain": "arn:aws:cloudfront::111122223333:distribution/E1A2B3C4D5E6F7" } } }] } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        let c = &ws[0].template["Resources"]["Policy"]["Properties"]["PolicyDocument"]["Statement"]
            [0]["Condition"]["StringEquals"];
        assert_eq!(
            c["AWS:SourceArn"],
            json!({ "Fn::Sub": "arn:${AWS::Partition}:cloudfront::${AWS::AccountId}:distribution/${Dist}" })
        );
        assert_eq!(
            c["Plain"],
            json!({ "Fn::Sub": "arn:aws:cloudfront::111122223333:distribution/${Dist}" })
        );
        let o =
            &ws[0].template["Resources"]["Dist"]["Properties"]["DistributionConfig"]["Origins"][0];
        assert_eq!(
            o["DomainName"],
            json!({ "Fn::GetAtt": ["Site", "RegionalDomainName"] })
        );
        assert_eq!(o["OriginAccessControlId"], json!({ "Ref": "Oac" }));
    }

    #[test]
    fn a_policy_names_an_origin_access_identity_of_the_templates_by_ref() {
        let user = "arn:${AWS::Partition}:iam::cloudfront:user/CloudFront Origin Access Identity E1OAI0000001";
        let units = [
            unit("Site", "AWS::S3::Bucket", &["site-bucket"], json!({})),
            unit(
                "Oai",
                "AWS::CloudFront::CloudFrontOriginAccessIdentity",
                &["E1OAI0000001"],
                json!({}),
            ),
            unit(
                "Policy",
                "AWS::S3::BucketPolicy",
                &["site-bucket"],
                json!({
                "Bucket": "site-bucket",
                "PolicyDocument": { "Statement": [
                    { "Principal": { "AWS": { "Fn::Sub": user } } },
                    { "Principal": { "AWS": user.replace("${AWS::Partition}", "aws") } }] } }),
            ),
        ];
        let ws = group(&units, &Map::new(), |_| None);
        assert_eq!(ws.len(), 1);
        // Also a principal with a literal partition takes the template's.
        for k in 0..2 {
            let p = &ws[0].template["Resources"]["Policy"]["Properties"]["PolicyDocument"]["Statement"]
                [k]["Principal"]["AWS"];
            assert_eq!(
                *p,
                json!({ "Fn::Join": ["", [
                    { "Fn::Sub": "arn:${AWS::Partition}:iam::cloudfront:user/CloudFront Origin Access Identity " },
                    { "Ref": "Oai" } ]] }),
                "{k}"
            );
        }
    }

    #[test]
    fn zones_and_s3_domain_names_follow_the_deployment_region() {
        let mut v = json!({
            "AvailabilityZone": "eu-west-1b",
            "Name": "eu-west-1-logs",
            "Origin": "b.s3.eu-west-1.amazonaws.com",
            "Logs": "logs-eu-west-1.s3.eu-west-1.amazonaws.com",
            "Sub": { "Fn::Sub": "b.s3.${AWS::Region}.amazonaws.com" },
            "Policy": { "Condition": { "StringLike": { "aws:SourceVpce": "s3.*.amazonaws.com" } } },
            "Ref": "eu-west-1a"
        });
        own_region(&mut v, "eu-west-1");
        assert_eq!(
            v,
            json!({
                "AvailabilityZone": { "Fn::Select": [1, { "Fn::GetAZs": "" }] },
                "Name": "eu-west-1-logs",
                "Origin": { "Fn::Sub": "b.s3.${AWS::Region}.${AWS::URLSuffix}" },
                "Logs": { "Fn::Sub": "logs-eu-west-1.s3.${AWS::Region}.${AWS::URLSuffix}" },
                "Sub": { "Fn::Sub": "b.s3.${AWS::Region}.${AWS::URLSuffix}" },
                "Policy": { "Condition": { "StringLike": { "aws:SourceVpce": "s3.*.amazonaws.com" } } },
                "Ref": "eu-west-1a"
            })
        );
    }

    #[test]
    fn generated_ids() {
        for s in [
            "vpc-0a1b2c3d4e",
            "sg-12345678",
            "1234abcd-12ab-34cd-56ef-1234567890ab",
        ] {
            assert!(is_generated_id(s), "{s}");
        }
        for s in ["role-a", "my-bucket-2024", "prod"] {
            assert!(!is_generated_id(s), "{s}");
        }
    }
}
