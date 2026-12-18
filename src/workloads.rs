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
}

/// Prefix of the export names of the shared template.
pub const EXPORT_PREFIX: &str = "discovered";
/// CloudFormation quotas of a template: 500 resources, 200 outputs and 200 parameters.
const PER_STACK: usize = 500;
const MAX_OUTPUTS: usize = 200;
const MAX_PARAMETERS: usize = 200;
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
    // Owner of each resource: itself, or the resource its identifier names.
    let owner: Vec<usize> = (0..n)
        .map(|i| owner_of(units, &index, i).unwrap_or(i))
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
    for (i, u) in units.iter().enumerate() {
        for leaf in leaves(u.body.get("Properties").unwrap_or(&Value::Null)) {
            for j in referred(&index, leaf) {
                if j != i {
                    refs[i].insert(j);
                    exportable[j] |=
                        is_generated_id(leaf) && units[j].ids.iter().any(|v| v == leaf);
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
                export: exportable[i],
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
    let file_of: BTreeMap<usize, String> = built
        .iter()
        .flat_map(|(f, _, is)| is.iter().map(move |&i| (i, f.clone())))
        .collect();
    let mut out_list = Vec::new();
    for (file, name, is) in &built {
        let mut resources = Map::new();
        let mut wired = 0;
        let mut imports = BTreeSet::new();
        let mut used_params = BTreeSet::new();
        // Dependencies within the template, `Ref` and `DependsOn`: one that would close a
        // cycle is left out, and the literal stays.
        let mut deps: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &i in is {
            let mut body = units[i].body.clone();
            let mut depends = BTreeSet::new();
            if let Some(props) = body.get_mut("Properties") {
                wire(props, &mut |leaf: &str| {
                    let j = *referred(&index, leaf).first()?;
                    if j == i {
                        return None;
                    }
                    let generated = is_generated_id(leaf) && units[j].ids.iter().any(|v| v == leaf);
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
                collect_refs(props, &mut used_params);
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
        if !params.is_empty() {
            t.insert("Parameters".into(), Value::Object(params));
        }
        t.insert("Resources".into(), Value::Object(resources));
        out_list.push(Workload {
            name: file.clone(),
            shared: name == "shared",
            template: Value::Object(t),
            resources: is.iter().map(|&i| units[i].logical.clone()).collect(),
            wired,
            imports,
        });
    }
    // Outputs of the templates others import from.
    let by_logical: BTreeMap<&str, &Unit> = units.iter().map(|u| (u.logical.as_str(), u)).collect();
    for w in &mut out_list {
        if let Some(logicals) = exports.get(&w.name) {
            let outputs: Map<String, Value> = logicals
                .iter()
                .map(|l| {
                    (
                        format!("{l}Export"),
                        json!({ "Value": id_value(by_logical[l.as_str()]), "Export": { "Name": export_name(l) } }),
                    )
                })
                .collect();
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
    if last.len() < 3
        || last.len() > 50
        || is_generated_id(last)
        || last.chars().all(|c| c.is_ascii_hexdigit())
    {
        u.logical.clone()
    } else {
        last.to_string()
    }
}

fn export_name(logical: &str) -> String {
    format!("{EXPORT_PREFIX}-{logical}")
}

/// What a resource adds to a template.
struct Cost {
    bytes: usize,
    params: BTreeSet<String>,
    /// Whether another template may import its ID, which takes an output.
    export: bool,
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
                || exports + usize::from(c.export) > MAX_OUTPUTS
                || params.len() + more > MAX_PARAMETERS)
        {
            out.push(std::mem::take(&mut cur));
            (bytes, exports) = (0, 0);
            params.clear();
        }
        cur.push(i);
        bytes += c.bytes;
        exports += usize::from(c.export);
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
        for v in distinctive(&u.ids) {
            if v.len() >= 3 {
                m.entry(v.as_str()).or_default().push(i);
            }
        }
    }
    m
}

/// The resources a string value names: by identifier, or as an ARN whose resource part
/// ends with an identifier.
fn referred(index: &BTreeMap<&str, Vec<usize>>, leaf: &str) -> Vec<usize> {
    if let Some(v) = index.get(leaf) {
        return v.clone();
    }
    if leaf.starts_with("arn:") {
        let resource = leaf.splitn(6, ':').nth(5).unwrap_or_default();
        let parts: Vec<&str> = resource.split(['/', ':']).collect();
        // The first part names the resource type when there are several.
        for p in parts.iter().skip(usize::from(parts.len() > 1)).rev() {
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
    // A composite identifier: one part is the parent's identifier.
    if own.len() > 1 {
        for v in own {
            if let Some(js) = index.get(v.as_str())
                && let Some(&j) = js.iter().find(|&&j| j != i && units[j].ids.len() == 1)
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
            Value::Object(o) => o
                .iter()
                .filter(|(k, _)| !k.starts_with("Fn::") && *k != "Ref")
                .for_each(|(_, x)| walk(x, out)),
            _ => {}
        }
    }
    walk(v, &mut out);
    out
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
        Value::Object(o) => o
            .iter_mut()
            .filter(|(k, _)| !k.starts_with("Fn::") && *k != "Ref")
            .for_each(|(_, x)| wire(x, f)),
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
                json!({}),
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
                json!({}),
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
