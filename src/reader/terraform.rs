//! Terraform plan JSON (`terraform show -json <plan>`), format version 1.x.
//!
//! Planned values already have modules, `count` and `for_each` resolved. Values known
//! only after apply are absent, so they can never produce a hazard.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::error::{Result, ScanError};
use crate::model::{DeployEnv, OUTPUT_TYPE, Origin, OutOfScope, Resource, SourceFormat, Template};

pub fn is_plan(doc: &Value) -> bool {
    doc.get("format_version").is_some() && doc.get("planned_values").is_some()
}

pub fn from_value(doc: &Value) -> Result<Template> {
    let version = doc["format_version"].as_str().unwrap_or_default();
    if version.split('.').next() != Some("1") {
        return Err(ScanError::Input(format!(
            "unsupported Terraform plan format_version {version:?}"
        )));
    }
    let mut t = Template {
        format: SourceFormat::TerraformPlan,
        ..Template::default()
    };
    let state = doc.pointer("/prior_state/values/root_module");
    let mut typed_arns = BTreeSet::new();
    arn_arguments(&doc["configuration"]["root_module"], "", &mut typed_arns);
    let env = DeployEnv {
        region: plan_region(doc).or_else(|| main_region(doc)),
        account: state
            .and_then(caller_account)
            .or_else(|| state.and_then(|s| state_account(s, &typed_arns))),
    };
    // Resources the state holds that the plan keeps: their planned values include every
    // attribute the provider computed, which a first apply does not know yet.
    // A deposed object, left by a failed `create_before_destroy`, shares the address of
    // the current one, which the plan may create.
    for c in doc["resource_changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["mode"] == "managed" && c.get("deposed").is_none())
    {
        let actions = strings(&c["change"]["actions"]);
        if !actions.is_empty()
            && !actions.iter().any(|a| a == "create")
            && let Some(a) = c["address"].as_str()
        {
            t.existing.insert(a.to_string());
            if c["change"]["before"].is_object() {
                t.before
                    .insert(a.to_string(), c["change"]["before"].clone());
            }
        }
    }
    if let Some(root) = doc.pointer("/planned_values/root_module") {
        let mut named = BTreeSet::new();
        walk(root, &env, &typed_arns, &mut named, &mut t);
        provider_accounts(
            &doc["configuration"]["root_module"],
            &named,
            env.account.as_deref(),
            &mut t,
        );
    }
    // Root outputs are read by other configurations (`terraform_remote_state`) and
    // scripts. Sensitive outputs are skipped so their values never reach the report.
    for (name, o) in doc
        .pointer("/planned_values/outputs")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, o)| o["sensitive"] != true)
    {
        let id = format!("Outputs/{name}");
        t.outputs.insert(
            id.clone(),
            Resource {
                logical_id: id,
                resource_type: OUTPUT_TYPE.into(),
                properties: o.get("value").cloned().unwrap_or(Value::Null),
                origin: Origin::TfAws,
                env: (env != DeployEnv::default()).then(|| env.clone()),
                cdk_path: None,
                deployed: None,
            },
        );
    }
    // Not `provider_config`: its region is the plan's environment, which every
    // resolved value of that Region would otherwise match as typed by hand.
    constants(
        &doc["configuration"]["root_module"],
        false,
        &mut t.constants,
    );
    t.plan_partition = doc
        .pointer("/prior_state/values/root_module")
        .and_then(partition_read);
    t.out_of_scope.sort();
    references(&doc["configuration"]["root_module"], &mut t);
    variable_accounts(doc, &mut t);
    policy_documents(doc, &mut t);
    module_sources(
        &doc["configuration"]["root_module"],
        "",
        &mut t.module_sources,
    );
    Ok(t)
}

/// The accounts typed into root variables (in `.tfvars`, `-var` or a default), by the
/// arguments whose expressions reference those variables, directly or through module
/// inputs. The plan's environment account looks the same in a resolved value, so these
/// are the ones still typed by hand. Locals are not in the plan and are not followed.
fn variable_accounts(doc: &Value, t: &mut Template) {
    fn accounts(v: &Value, out: &mut BTreeSet<String>) {
        match v {
            Value::String(s) => {
                let digits: Vec<&str> = s.split(|c: char| !c.is_ascii_digit()).collect();
                out.extend(
                    digits
                        .into_iter()
                        .filter(|d| crate::extractor::is_account_id(d))
                        .map(str::to_string),
                );
            }
            Value::Array(a) => a.iter().for_each(|x| accounts(x, out)),
            Value::Object(m) => m.values().for_each(|x| accounts(x, out)),
            _ => {}
        }
    }
    // The accounts each expression's variable references bring in.
    fn brought(e: &Value, vars: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
        let mut refs = Vec::new();
        collect(e, &mut refs);
        refs.iter()
            .filter_map(|r| r.strip_prefix("var."))
            .filter_map(|r| vars.get(r.split(['.', '[']).next().unwrap_or(r)))
            .flatten()
            .cloned()
            .collect()
    }
    fn module(
        m: &Value,
        prefix: &str,
        vars: &BTreeMap<String, BTreeSet<String>>,
        out: &mut BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    ) {
        for r in m["resources"].as_array().into_iter().flatten() {
            let Some(address) = r["address"].as_str().filter(|_| r["mode"] == "managed") else {
                continue;
            };
            for (arg, e) in r["expressions"].as_object().into_iter().flatten() {
                let found = brought(e, vars);
                if !found.is_empty() {
                    out.entry(format!("{prefix}{address}"))
                        .or_default()
                        .entry(arg.clone())
                        .or_default()
                        .extend(found);
                }
            }
        }
        for (name, call) in m["module_calls"].as_object().into_iter().flatten() {
            let inner: BTreeMap<String, BTreeSet<String>> = call["expressions"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(var, e)| (var.clone(), brought(e, vars)))
                .filter(|(_, a)| !a.is_empty())
                .collect();
            if !inner.is_empty() {
                module(
                    &call["module"],
                    &format!("{prefix}module.{name}."),
                    &inner,
                    out,
                );
            }
        }
    }
    let vars: BTreeMap<String, BTreeSet<String>> = doc["variables"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, v)| {
            let mut a = BTreeSet::new();
            accounts(&v["value"], &mut a);
            (name.clone(), a)
        })
        .filter(|(_, a)| !a.is_empty())
        .collect();
    if vars.is_empty() {
        return;
    }
    let mut by_base = BTreeMap::new();
    module(
        &doc["configuration"]["root_module"],
        "",
        &vars,
        &mut by_base,
    );
    for address in t.resources.keys() {
        if let Some(args) = by_base.get(&base(address)) {
            t.variable_accounts.insert(address.clone(), args.clone());
        }
    }
}

/// Each module call's `source` as written, by module address.
fn module_sources(module: &Value, prefix: &str, out: &mut BTreeMap<String, String>) {
    for (name, call) in module["module_calls"].as_object().into_iter().flatten() {
        let address = format!("{prefix}module.{name}");
        if let Some(s) = call["source"].as_str() {
            out.insert(address.clone(), s.to_string());
        }
        module_sources(&call["module"], &format!("{address}."), out);
    }
}

/// A policy argument set from an `aws_iam_policy_document` data source is unknown in
/// the plan when the data source is read at apply time. The data source's own
/// statements are known then, so they take the argument's place for the checks.
/// A document or argument the plan marks sensitive stays out, like every other secret.
fn policy_documents(doc: &Value, t: &mut Template) {
    // `None` for a document marked sensitive, so no other copy of it fills in.
    let mut docs: BTreeMap<String, Option<String>> = Default::default();
    fn read(module: &Value, docs: &mut BTreeMap<String, Option<String>>) {
        for r in module["resources"].as_array().into_iter().flatten() {
            if r["mode"] == "data"
                && r["type"] == "aws_iam_policy_document"
                && let Some(address) = r["address"].as_str()
            {
                docs.insert(
                    base(address),
                    document(&r["values"], &r["sensitive_values"]),
                );
            }
        }
        for child in module["child_modules"].as_array().into_iter().flatten() {
            read(child, docs);
        }
    }
    read(&doc["prior_state"]["values"]["root_module"], &mut docs);
    for c in doc["resource_changes"].as_array().into_iter().flatten() {
        if c["mode"] == "data"
            && c["type"] == "aws_iam_policy_document"
            && let Some(address) = c["address"].as_str()
        {
            let found = document(&c["change"]["after"], &c["change"]["after_sensitive"]);
            match docs.entry(base(address)) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(found);
                }
                std::collections::btree_map::Entry::Occupied(mut e) if found.is_none() => {
                    e.insert(None);
                }
                std::collections::btree_map::Entry::Occupied(_) => {}
            }
        }
    }
    if docs.is_empty() {
        return;
    }
    let mut uses: Vec<(String, String, String)> = Vec::new();
    fn walk_config(module: &Value, prefix: &str, out: &mut Vec<(String, String, String)>) {
        for r in module["resources"].as_array().into_iter().flatten() {
            let Some(address) = r["address"].as_str() else {
                continue;
            };
            for (arg, e) in r["expressions"].as_object().into_iter().flatten() {
                for reference in e["references"].as_array().into_iter().flatten() {
                    if let Some(d) = reference
                        .as_str()
                        .and_then(|s| s.strip_suffix(".json"))
                        .filter(|s| s.starts_with("data.aws_iam_policy_document."))
                    {
                        out.push((
                            format!("{prefix}{address}"),
                            arg.clone(),
                            format!("{prefix}{}", strip_index(d)),
                        ));
                    }
                }
            }
        }
        for (name, call) in module["module_calls"].as_object().into_iter().flatten() {
            walk_config(&call["module"], &format!("{prefix}module.{name}."), out);
        }
    }
    walk_config(&doc["configuration"]["root_module"], "", &mut uses);
    // `redact` leaves a sensitive argument null, which must not read as unknown here.
    let mut masks: BTreeMap<String, Value> = BTreeMap::new();
    fn sensitive(module: &Value, masks: &mut BTreeMap<String, Value>) {
        for r in module["resources"].as_array().into_iter().flatten() {
            if let Some(address) = r["address"].as_str() {
                masks.insert(address.to_string(), r["sensitive_values"].clone());
            }
        }
        for child in module["child_modules"].as_array().into_iter().flatten() {
            sensitive(child, masks);
        }
    }
    sensitive(&doc["planned_values"]["root_module"], &mut masks);
    for r in t.resources.values_mut() {
        let b = base(&r.logical_id);
        let mask = masks.get(&r.logical_id).unwrap_or(&Value::Null);
        for (_, arg, d) in uses.iter().filter(|(a, ..)| *a == b) {
            let (Some(Some(text)), Some(props)) = (docs.get(d), r.properties.as_object_mut())
            else {
                continue;
            };
            if is_marked(mask, arg) {
                continue;
            }
            if props.get(arg).is_none_or(Value::is_null) {
                props.insert(arg.clone(), Value::String(text.clone()));
            }
        }
    }
}

/// `mask` (a `sensitive_values` object) marks `key`, the whole value, or anything in `key`.
fn is_marked(mask: &Value, key: &str) -> bool {
    fn any(m: &Value) -> bool {
        match m {
            Value::Bool(b) => *b,
            Value::Array(a) => a.iter().any(any),
            Value::Object(o) => o.values().any(any),
            _ => false,
        }
    }
    *mask == true || mask.get(key).is_some_and(any)
}

/// The rendered JSON when the plan has it, else the statements as written; `None` when
/// the plan marks it sensitive.
fn document(values: &Value, mask: &Value) -> Option<String> {
    if is_marked(mask, "json") {
        return None;
    }
    Some(match values["json"].as_str() {
        Some(json) => json.to_string(),
        None => {
            let statement = redact(&values["statement"], &mask["statement"]);
            serde_json::json!({ "statement": statement }).to_string()
        }
    })
}

/// Each resource's dependencies, from the references in the configuration's
/// expressions and `depends_on`, followed through data sources, module inputs and
/// outputs, and a module's `depends_on`. Also records the arguments each resource sets.
fn references(root: &Value, t: &mut Template) {
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    config(root, "", &BTreeMap::new(), &[], &mut deps, &mut set);
    let planned: Vec<(String, String)> = t.resources.keys().map(|a| (a.clone(), base(a))).collect();
    for (address, b) in &planned {
        if let Some(args) = set.get(b) {
            t.configured.insert(address.clone(), args.clone());
        }
        let mut targets = BTreeSet::new();
        resolve(b, &deps, &mut BTreeSet::new(), &mut targets);
        let found: Vec<String> = planned
            .iter()
            .filter(|(other, ob)| {
                other != address
                    && targets
                        .iter()
                        .any(|d| ob == d || (d.ends_with('.') && ob.starts_with(d.as_str())))
            })
            .map(|(other, _)| other.clone())
            .collect();
        if !found.is_empty() {
            t.depends_on.insert(address.clone(), found);
        }
    }
}

/// What `key` depends on, with data sources replaced by what they depend on.
fn resolve(
    key: &str,
    deps: &BTreeMap<String, Vec<String>>,
    seen: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    for d in deps.get(key).into_iter().flatten() {
        if is_data(d) || d.contains("out:") {
            if seen.insert(d.clone()) {
                resolve(d, deps, seen, out);
            }
        } else {
            out.insert(d.clone());
        }
    }
}

fn is_data(address: &str) -> bool {
    address.starts_with("data.") || address.contains(".data.")
}

/// Walks one module of the configuration. `inputs` maps the module's variables to
/// what the calling expressions depend on; `after` is the module call's `depends_on`.
fn config(
    module: &Value,
    prefix: &str,
    inputs: &BTreeMap<String, Vec<String>>,
    after: &[String],
    out: &mut BTreeMap<String, Vec<String>>,
    set: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let targets_of = |refs: &[String]| -> Vec<String> {
        let mut t: Vec<String> = Vec::new();
        // `module.x.out` comes with a bare `module.x`; the output is the precise one.
        let module_of = |r: &str| -> Option<(String, usize)> {
            let p: Vec<&str> = r.split('.').collect();
            (p[0] == "module" && p.len() >= 2).then(|| (strip_index(p[1]).to_string(), p.len()))
        };
        let outputs: BTreeSet<String> = refs
            .iter()
            .filter_map(|r| module_of(r).filter(|(_, n)| *n >= 3).map(|(m, _)| m))
            .collect();
        let bare = |r: &str| module_of(r).is_some_and(|(m, n)| n == 2 && outputs.contains(&m));
        for reference in refs.iter().filter(|r| !bare(r)) {
            match reference.strip_prefix("var.") {
                Some(rest) => {
                    let name = rest.split('.').next().unwrap_or(rest);
                    t.extend(inputs.get(name).into_iter().flatten().cloned());
                }
                None => t.extend(target(reference, prefix)),
            }
        }
        t.sort();
        t.dedup();
        t
    };
    for r in module["resources"].as_array().into_iter().flatten() {
        let Some(address) = r["address"].as_str() else {
            continue;
        };
        let mut refs = Vec::new();
        collect(&r["expressions"], &mut refs);
        let mut targets = targets_of(&refs);
        // `depends_on = [module.m]` means the whole module, beside any output of it.
        for d in strings(&r["depends_on"]) {
            targets.extend(target(&d, prefix));
        }
        targets.extend(after.iter().cloned());
        let key = format!("{prefix}{address}");
        if r["mode"] == "managed" {
            set.insert(
                key.clone(),
                r["expressions"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| k.clone())
                    .collect(),
            );
        }
        if !targets.is_empty() {
            out.entry(key).or_default().extend(targets);
        }
    }
    for (name, call) in module["module_calls"].as_object().into_iter().flatten() {
        let mut inner = BTreeMap::new();
        for (var, e) in call["expressions"].as_object().into_iter().flatten() {
            let mut refs = Vec::new();
            collect(e, &mut refs);
            inner.insert(var.clone(), targets_of(&refs));
        }
        let mut later = targets_of(&strings(&call["depends_on"]));
        later.extend(after.iter().cloned());
        config(
            &call["module"],
            &format!("{prefix}module.{name}."),
            &inner,
            &later,
            out,
            set,
        );
    }
    // A module output depends on what its expression references. Locals are not in
    // the plan, so an output that goes through one depends on the whole module.
    for (name, o) in module["outputs"].as_object().into_iter().flatten() {
        let mut refs = Vec::new();
        collect(&o["expression"], &mut refs);
        let mut targets = targets_of(&refs);
        if refs.iter().any(|r| r.starts_with("local.")) && !prefix.is_empty() {
            targets.push(prefix.to_string());
        }
        if !targets.is_empty() {
            out.insert(format!("{prefix}out:{name}"), targets);
        }
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

/// `aws_vpc.main.id` -> `aws_vpc.main`; `data.aws_iam_policy_document.d.json` ->
/// `data.aws_iam_policy_document.d`; `module.net.subnet_ids` -> the output
/// `module.net.out:subnet_ids`, resolved to what it references; `module.net` -> every
/// resource of the module.
/// Locals and meta references name no resource.
fn target(reference: &str, prefix: &str) -> Option<String> {
    let parts: Vec<&str> = reference.split('.').collect();
    match parts.as_slice() {
        ["module", name, output, ..] => Some(format!(
            "{prefix}module.{}.out:{}",
            strip_index(name),
            strip_index(output)
        )),
        ["module", name] => Some(format!("{prefix}module.{}.", strip_index(name))),
        ["data", ty, name, ..] => Some(format!("{prefix}data.{ty}.{}", strip_index(name))),
        [first, ..]
            if ["var", "local", "path", "count", "each", "self", "terraform"].contains(first) =>
        {
            None
        }
        [ty, name, ..] => Some(format!("{prefix}{ty}.{}", strip_index(name))),
        _ => None,
    }
}

fn collect(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "references" {
                    out.extend(
                        x.as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(String::from),
                    );
                } else {
                    collect(x, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
        _ => {}
    }
}

fn strip_index(s: &str) -> &str {
    s.split('[').next().unwrap_or(s)
}

/// A planned address without `count` and `for_each` indexes:
/// `module.net[0].aws_subnet.a["x"]` -> `module.net.aws_subnet.a`.
fn base(address: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in address.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// The aws provider writes its region into every resource, which also covers aliased
/// providers and regions set from expressions the plan does not evaluate.
fn walk(
    module: &Value,
    base: &DeployEnv,
    typed: &BTreeSet<String>,
    named: &mut BTreeSet<String>,
    t: &mut Template,
) {
    for r in module["resources"].as_array().into_iter().flatten() {
        if r["mode"] != "managed" {
            continue;
        }
        let address = r["address"].as_str().unwrap_or_default().to_string();
        let resource_type = r["type"].as_str().unwrap_or_default().to_string();
        let provider = r["provider_name"].as_str().unwrap_or_default();
        let origin = match provider.strip_prefix("registry.terraform.io/") {
            Some("hashicorp/aws") => Origin::TfAws,
            Some("hashicorp/awscc") => Origin::TfAwscc,
            _ => {
                t.out_of_scope.push(OutOfScope {
                    address,
                    resource_type,
                    provider: provider.to_string(),
                });
                continue;
            }
        };
        let env = DeployEnv {
            region: r["values"]["region"]
                .as_str()
                .map(str::to_string)
                .or_else(|| base.region.clone()),
            // A resource the state holds names its own account, which an aliased
            // provider can make another than the plan's.
            account: match t
                .existing
                .contains(&address)
                .then(|| own_account(r, typed))
                .flatten()
            {
                Some(a) => {
                    named.insert(address.clone());
                    Some(a)
                }
                None => base.account.clone(),
            },
        };
        t.resources.insert(
            address.clone(),
            Resource {
                logical_id: address,
                resource_type,
                properties: redact(&r["values"], &r["sensitive_values"]),
                origin,
                env: (env != DeployEnv::default()).then_some(env),
                cdk_path: None,
                deployed: None,
            },
        );
    }
    for child in module["child_modules"].as_array().into_iter().flatten() {
        walk(child, base, typed, named, t);
    }
}

/// `values` with every attribute that `sensitive_values` marks `true` replaced by
/// null, so secrets are never scanned and never reach the report. The mask mirrors
/// the shape of `values`.
fn redact(values: &Value, mask: &Value) -> Value {
    match (values, mask) {
        (_, Value::Bool(true)) => Value::Null,
        (Value::Object(v), Value::Object(m)) => Value::Object(
            v.iter()
                .map(|(k, x)| {
                    (
                        k.clone(),
                        m.get(k).map_or_else(|| x.clone(), |mk| redact(x, mk)),
                    )
                })
                .collect(),
        ),
        (Value::Array(v), Value::Array(m)) => Value::Array(
            v.iter()
                .enumerate()
                .map(|(i, x)| m.get(i).map_or_else(|| x.clone(), |mk| redact(x, mk)))
                .collect(),
        ),
        _ => values.clone(),
    }
}

fn constants(v: &Value, inside: bool, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::String(s) if inside => {
            out.insert(s.clone());
        }
        Value::Array(a) => a.iter().for_each(|x| constants(x, inside, out)),
        Value::Object(m) => {
            for (k, x) in m {
                constants(x, inside || k == "constant_value", out);
            }
        }
        _ => {}
    }
}

/// The most common resource region, for resources of global services, which carry none.
fn main_region(doc: &Value) -> Option<String> {
    fn count<'a>(m: &'a Value, out: &mut std::collections::BTreeMap<&'a str, usize>) {
        for r in m["resources"].as_array().into_iter().flatten() {
            if let Some(region) = r["values"]["region"].as_str() {
                *out.entry(region).or_default() += 1;
            }
        }
        for c in m["child_modules"].as_array().into_iter().flatten() {
            count(c, out);
        }
    }
    let mut regions = std::collections::BTreeMap::new();
    count(doc.pointer("/planned_values/root_module")?, &mut regions);
    // Ties go to the first region by name, so the result is deterministic.
    let max = *regions.values().max()?;
    regions
        .into_iter()
        .find(|(_, n)| *n == max)
        .map(|(r, _)| r.to_string())
}

/// The planning account, from an `aws_caller_identity` data source if the plan read one.
fn caller_account(module: &Value) -> Option<String> {
    let own = module["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|r| {
            (r["type"] == "aws_caller_identity")
                .then(|| r["values"]["account_id"].as_str().map(str::to_string))
                .flatten()
        });
    own.or_else(|| {
        module["child_modules"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(caller_account)
    })
}

/// The account a state resource lives in: its identity's, else its own ARN's. An `arn`
/// the configuration sets, such as an event target's, names another resource, which can
/// be in another account, so it says nothing about this one; `typed` holds the base
/// addresses that set one.
fn own_account(r: &Value, typed: &BTreeSet<String>) -> Option<String> {
    let address = r["address"].as_str().unwrap_or_default();
    r["identity"]["account_id"]
        .as_str()
        .map(str::to_string)
        .or_else(|| {
            if typed.contains(&base(address)) {
                return None;
            }
            let arn = r["values"]["arn"].as_str()?;
            Some(arn.split(':').nth(4)?.to_string())
        })
        .filter(|a| crate::extractor::is_account_id(a))
}

/// Gives each resource that names no account of its own, whether the plan creates it or
/// keeps it, such as an S3 bucket, whose ARN has none, the account most of the kept
/// resources of the same provider configuration name: an aliased provider can deploy
/// into another account than the plan's. `named` holds the kept resources that name
/// their own account. A tie goes to the plan's account, `plan`.
fn provider_accounts(root: &Value, named: &BTreeSet<String>, plan: Option<&str>, t: &mut Template) {
    fn keys(module: &Value, prefix: &str, out: &mut BTreeMap<String, String>) {
        for r in module["resources"].as_array().into_iter().flatten() {
            if let (Some(a), Some(k)) = (r["address"].as_str(), r["provider_config_key"].as_str()) {
                out.insert(format!("{prefix}{a}"), k.to_string());
            }
        }
        for (name, call) in module["module_calls"].as_object().into_iter().flatten() {
            keys(&call["module"], &format!("{prefix}module.{name}."), out);
        }
    }
    let mut key_of = BTreeMap::new();
    keys(root, "", &mut key_of);
    let mut counts: BTreeMap<&str, BTreeMap<String, usize>> = BTreeMap::new();
    for (address, r) in &t.resources {
        let account = r.env.as_ref().and_then(|e| e.account.clone());
        if let (true, Some(k), Some(a)) =
            (named.contains(address), key_of.get(&base(address)), account)
        {
            *counts.entry(k.as_str()).or_default().entry(a).or_default() += 1;
        }
    }
    let account_of: BTreeMap<&str, String> = counts
        .into_iter()
        .filter_map(|(k, n)| {
            let max = *n.values().max()?;
            let top: Vec<String> = n
                .into_iter()
                .filter(|(_, c)| *c == max)
                .map(|(a, _)| a)
                .collect();
            let a = top
                .iter()
                .find(|a| Some(a.as_str()) == plan)
                .unwrap_or(&top[0]);
            Some((k, a.clone()))
        })
        .collect();
    for (address, r) in t.resources.iter_mut() {
        if named.contains(address) {
            continue;
        }
        if let (Some(a), Some(env)) = (
            key_of
                .get(&base(address))
                .and_then(|k| account_of.get(k.as_str())),
            r.env.as_mut(),
        ) {
            env.account = Some(a.clone());
        }
    }
}

/// The base addresses of the managed resources whose configuration sets `arn`.
fn arn_arguments(module: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    for r in module["resources"].as_array().into_iter().flatten() {
        if r["mode"] == "managed"
            && r["expressions"].get("arn").is_some()
            && let Some(a) = r["address"].as_str()
        {
            out.insert(format!("{prefix}{a}"));
        }
    }
    for (name, call) in module["module_calls"].as_object().into_iter().flatten() {
        arn_arguments(&call["module"], &format!("{prefix}module.{name}."), out);
    }
}

/// The account the state's aws resources live in: the one their identities, or else
/// their own ARNs, name most often. The plan resolves every reference to them with it.
fn state_account(module: &Value, typed: &BTreeSet<String>) -> Option<String> {
    fn count(m: &Value, typed: &BTreeSet<String>, out: &mut BTreeMap<String, usize>) {
        for r in m["resources"].as_array().into_iter().flatten() {
            let aws = r["provider_name"]
                .as_str()
                .is_some_and(|p| p.ends_with("hashicorp/aws"));
            if r["mode"] != "managed" || !aws {
                continue;
            }
            if let Some(a) = own_account(r, typed) {
                *out.entry(a).or_default() += 1;
            }
        }
        for c in m["child_modules"].as_array().into_iter().flatten() {
            count(c, typed, out);
        }
    }
    let mut n = BTreeMap::new();
    count(module, typed, &mut n);
    let max = *n.values().max()?;
    n.into_iter().find(|(_, c)| *c == max).map(|(a, _)| a)
}

/// The partition an `aws_partition` data source of the plan read.
fn partition_read(module: &Value) -> Option<String> {
    let own = module["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|r| {
            (r["mode"] == "data" && r["type"] == "aws_partition")
                .then(|| r["values"]["partition"].as_str().map(str::to_string))
                .flatten()
        });
    own.or_else(|| {
        module["child_modules"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(partition_read)
    })
}

/// The default aws provider's region, as a constant or a root variable reference.
fn plan_region(doc: &Value) -> Option<String> {
    let expr = doc.pointer("/configuration/provider_config/aws/expressions/region")?;
    if let Some(c) = expr["constant_value"].as_str() {
        return Some(c.to_string());
    }
    let var = expr["references"][0].as_str()?.strip_prefix("var.")?;
    doc["variables"][var]["value"].as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Template {
        crate::reader::parse_text(include_str!("../../tests/fixtures/tf-plan.json")).unwrap()
    }

    #[test]
    fn reads_managed_resources_across_modules() {
        let t = fixture();
        assert_eq!(t.format, SourceFormat::TerraformPlan);
        let env = t.resources["aws_lb.this"].env.clone().unwrap();
        assert_eq!(env.region.as_deref(), Some("eusc-de-east-1"));
        assert_eq!(t.resources.len(), 15);
        assert!(t.resources.contains_key("module.net.aws_subnet.private[2]"));
        assert!(!t.resources.keys().any(|k| k.contains(".data.")));
        assert_eq!(t.resources["aws_lb.this"].origin, Origin::TfAws);
    }

    #[test]
    fn other_providers_are_out_of_scope() {
        let t = fixture();
        assert_eq!(t.out_of_scope.len(), 1);
        assert_eq!(t.out_of_scope[0].resource_type, "random_id");
    }

    #[test]
    fn reads_root_outputs_but_not_sensitive_ones() {
        let doc = json!({
            "format_version": "1.2",
            "planned_values": {"outputs": {
                "role_arn": {"sensitive": false, "value": "arn:aws:iam::444455556666:role/app"},
                "token": {"sensitive": true, "value": "arn:aws:secret"},
                "later": {"sensitive": false}
            }}
        });
        let t = from_value(&doc).unwrap();
        assert_eq!(
            t.outputs.keys().collect::<Vec<_>>(),
            ["Outputs/later", "Outputs/role_arn"]
        );
        assert_eq!(t.outputs["Outputs/later"].properties, Value::Null);
        assert!(t.resources.is_empty(), "outputs are not resources");
    }

    #[test]
    fn sensitive_attributes_are_not_scanned() {
        let doc = json!({
            "format_version": "1.2",
            "planned_values": {"root_module": {"resources": [{
                "address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "values": {"password": "x:123456789012:y", "tags": {"k": "v", "s": "a:210987654321:b"},
                           "arn": "arn:aws:rds:eu-central-1:111122223333:db:x"},
                "sensitive_values": {"password": true, "tags": {"s": true}}
            }]}}
        });
        let r = &from_value(&doc).unwrap().resources["aws_db_instance.db"];
        assert_eq!(r.properties["password"], Value::Null);
        assert_eq!(r.properties["tags"], json!({"k": "v", "s": null}));
        assert!(r.properties["arn"].is_string(), "non-sensitive values stay");
    }

    #[test]
    fn sensitive_policy_documents_are_not_filled_in() {
        let plan = |doc_mask: Value, policy_mask: Value| {
            json!({"format_version": "1.2",
              "planned_values": {"root_module": {"resources": [{
                "address": "aws_iam_policy.p", "mode": "managed", "type": "aws_iam_policy",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "values": {"name": "p", "policy": null}, "sensitive_values": policy_mask}]}},
              "prior_state": {"values": {"root_module": {"resources": [{
                "address": "data.aws_iam_policy_document.d", "mode": "data",
                "type": "aws_iam_policy_document",
                "values": {"json": "{\"Resource\":\"arn:aws:s3:::secret-999988887777\"}"},
                "sensitive_values": doc_mask}]}}},
              "configuration": {"root_module": {"resources": [{
                "address": "aws_iam_policy.p", "mode": "managed", "type": "aws_iam_policy",
                "expressions": {"policy": {"references": ["data.aws_iam_policy_document.d.json"]}}}]}}})
        };
        let policy = |doc: Value| {
            from_value(&doc).unwrap().resources["aws_iam_policy.p"].properties["policy"].clone()
        };
        assert!(policy(plan(json!({}), json!({}))).is_string(), "filled in");
        assert_eq!(policy(plan(json!({"json": true}), json!({}))), Value::Null);
        assert_eq!(
            policy(plan(json!({}), json!({"policy": true}))),
            Value::Null,
            "redacted"
        );
    }

    /// The state's account is the planning account even without an
    /// `aws_caller_identity` data source, and what the plan keeps is marked existing.
    #[test]
    fn an_update_plan_names_its_state_account_and_existing_resources() {
        let t = crate::reader::parse_text(include_str!("../../tests/fixtures/tf-update-plan.json"))
            .unwrap();
        let env = t.resources["aws_vpc.this"].env.clone().unwrap();
        assert_eq!(env.account.as_deref(), Some("111122223333"));
        assert!(t.existing.contains("aws_vpc.this"));
        assert!(t.existing.contains("aws_iam_role_policy.app"), "an update");
        assert!(
            !t.existing.contains("aws_instance.app"),
            "replaced: created again"
        );
        // A deposed object left at the address does not make the new one existing.
        let mut plan: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/tf-update-plan.json")).unwrap();
        plan["resource_changes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
            "address": "aws_instance.app", "mode": "managed", "type": "aws_instance",
            "deposed": "0a1b2c3d", "change": {"actions": ["delete"]}}));
        assert!(
            !from_value(&plan)
                .unwrap()
                .existing
                .contains("aws_instance.app")
        );
        let first = crate::reader::parse_text(include_str!(
            "../../tests/fixtures/tf-first-plan-typed.json"
        ))
        .unwrap();
        assert!(first.existing.is_empty());
        assert!(
            first.resources["aws_vpc.this"]
                .env
                .as_ref()
                .unwrap()
                .account
                .is_none()
        );
    }

    /// A resource the plan creates under an aliased provider for another account takes
    /// that account from the kept resources of the same provider.
    #[test]
    fn a_new_resource_takes_its_providers_account() {
        let mut plan: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/tf-update-plan.json")).unwrap();
        let topic = "arn:aws:sns:eu-west-1:444455556666:central";
        let add = |plan: &mut Value, at: &str, v: Value| {
            plan.pointer_mut(at)
                .unwrap()
                .as_array_mut()
                .unwrap()
                .push(v);
        };
        let res = |address: &str, ty: &str, values: Value| {
            serde_json::json!({ "address": address, "mode": "managed", "type": ty,
                "name": "central", "provider_name": "registry.terraform.io/hashicorp/aws",
                "values": values })
        };
        let kept = res(
            "aws_sns_topic.central",
            "aws_sns_topic",
            serde_json::json!({ "arn": topic }),
        );
        let new = res(
            "aws_sqs_queue.central",
            "aws_sqs_queue",
            serde_json::json!({ "name": "q" }),
        );
        add(
            &mut plan,
            "/planned_values/root_module/resources",
            kept.clone(),
        );
        add(&mut plan, "/planned_values/root_module/resources", new);
        add(&mut plan, "/prior_state/values/root_module/resources", kept);
        // Kept resources that name no account of their own, as an S3 bucket's ARN does
        // not, take their provider's instead of outvoting it.
        let mut pairs = vec![
            ("aws_sns_topic.central", "no-op"),
            ("aws_sqs_queue.central", "create"),
        ];
        for name in ["aws_s3_bucket_versioning.a", "aws_s3_bucket_versioning.b"] {
            let v = res(
                name,
                "aws_s3_bucket_versioning",
                serde_json::json!({ "bucket": "b" }),
            );
            add(
                &mut plan,
                "/planned_values/root_module/resources",
                v.clone(),
            );
            add(&mut plan, "/prior_state/values/root_module/resources", v);
            pairs.push((name, "no-op"));
        }
        for (address, action) in pairs {
            add(
                &mut plan,
                "/resource_changes",
                serde_json::json!({ "address": address,
                "mode": "managed", "change": { "actions": [action] } }),
            );
            add(
                &mut plan,
                "/configuration/root_module/resources",
                serde_json::json!({
                "address": address, "mode": "managed", "provider_config_key": "aws.central",
                "expressions": {} }),
            );
        }
        let t = from_value(&plan).unwrap();
        let account = |a: &str| {
            t.resources[a]
                .env
                .as_ref()
                .unwrap()
                .account
                .clone()
                .unwrap()
        };
        assert_eq!(account("aws_sns_topic.central"), "444455556666");
        assert_eq!(account("aws_sqs_queue.central"), "444455556666");
        assert_eq!(account("aws_s3_bucket_versioning.a"), "444455556666");
        // A tie between the provider's accounts goes to the plan's.
        let mut tied = plan.clone();
        let other = res(
            "aws_sns_topic.other",
            "aws_sns_topic",
            serde_json::json!({ "arn": "arn:aws:sns:eu-west-1:111122223333:other" }),
        );
        // A lower account in the tie too, so the lowest one is not the plan's by chance.
        let zero = res(
            "aws_sns_topic.zero",
            "aws_sns_topic",
            serde_json::json!({ "arn": "arn:aws:sns:eu-west-1:000000000000:zero" }),
        );
        for (address, v) in [("aws_sns_topic.other", other), ("aws_sns_topic.zero", zero)] {
            add(
                &mut tied,
                "/planned_values/root_module/resources",
                v.clone(),
            );
            add(&mut tied, "/prior_state/values/root_module/resources", v);
            add(
                &mut tied,
                "/resource_changes",
                serde_json::json!({ "address": address,
                "mode": "managed", "change": { "actions": ["no-op"] } }),
            );
            add(
                &mut tied,
                "/configuration/root_module/resources",
                serde_json::json!({
                "address": address, "mode": "managed",
                "provider_config_key": "aws.central", "expressions": {} }),
            );
        }
        let t = from_value(&tied).unwrap();
        let queue = t.resources["aws_sqs_queue.central"].env.as_ref().unwrap();
        assert_eq!(queue.account.as_deref(), Some("111122223333"));
        assert_eq!(account("aws_vpc.this"), "111122223333");
        assert_eq!(
            account("aws_instance.app"),
            "111122223333",
            "the default provider's"
        );
    }

    #[test]
    fn unknown_after_apply_values_are_absent() {
        let lb = &fixture().resources["aws_lb.this"].properties;
        assert!(lb.get("arn").is_none());
        assert_eq!(lb["load_balancer_type"], "application");
    }

    #[test]
    fn region_from_variable_reference() {
        let doc = json!({
            "format_version": "1.2",
            "planned_values": {},
            "variables": {"region": {"value": "eusc-de-east-1"}},
            "configuration": {"provider_config": {"aws": {"expressions": {
                "region": {"references": ["var.region"]}}}}}
        });
        assert_eq!(plan_region(&doc).as_deref(), Some("eusc-de-east-1"));
    }

    #[test]
    fn each_resource_keeps_its_own_region() {
        let r = |a: &str, region: &str| {
            json!({"address": a, "mode": "managed", "type": "aws_s3_bucket",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "values": {"region": region}})
        };
        let doc = json!({"format_version": "1.2", "planned_values": {"root_module": {
            "resources": [r("a", "eu-west-1"), r("b", "eu-central-1"), r("c", "eu-west-1"),
                json!({"address": "g", "mode": "managed", "type": "aws_iam_role",
                    "provider_name": "registry.terraform.io/hashicorp/aws", "values": {}})]}}});
        let t = from_value(&doc).unwrap();
        let region = |a: &str| t.resources[a].env.clone().unwrap().region.unwrap();
        // A global resource takes the plan's main region.
        assert_eq!(region("g"), "eu-west-1");
        assert_eq!(
            (region("a"), region("b")),
            ("eu-west-1".into(), "eu-central-1".into())
        );
    }

    #[test]
    fn configuration_constants_are_collected() {
        let doc = json!({"configuration": {"root_module": {"resources": [{"expressions": {
            "policy_arn": {"constant_value": "arn:aws:iam::aws:policy/P"},
            "name": {"references": ["var.name"]}}}]}}});
        let mut c = std::collections::BTreeSet::new();
        constants(&doc["configuration"], false, &mut c);
        assert_eq!(
            c.into_iter().collect::<Vec<_>>(),
            ["arn:aws:iam::aws:policy/P"]
        );
    }

    #[test]
    fn the_provider_region_is_the_environment_not_a_constant() {
        let t = crate::reader::parse_text(
            r#"{"format_version":"1.2","planned_values":{"root_module":{"resources":[]}},
            "configuration":{"provider_config":{"aws":{"expressions":{"region":{"constant_value":"eu-central-1"}}}},
            "root_module":{"resources":[{"expressions":{"name":{"constant_value":"q-eu-central-1"}}}]}}}"#,
        )
        .unwrap();
        assert_eq!(
            t.constants.into_iter().collect::<Vec<_>>(),
            ["q-eu-central-1"]
        );
    }

    #[test]
    fn account_from_caller_identity_in_a_module() {
        let state = json!({"child_modules": [{"resources": [
            {"type": "aws_caller_identity", "values": {"account_id": "111122223333"}}]}]});
        assert_eq!(caller_account(&state).as_deref(), Some("111122223333"));
    }

    #[test]
    fn rejects_unknown_major_version() {
        let doc = json!({"format_version": "2.0", "planned_values": {}});
        assert_eq!(from_value(&doc).unwrap_err().exit_code(), 1);
    }
}
