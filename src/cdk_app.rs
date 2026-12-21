//! A TypeScript AWS CDK app from the workload templates `discover` writes: one stack per
//! template, of L1 constructs, converted with cdk-from-cfn. A property newer than the
//! converter's resource specification is kept as an `addPropertyOverride`, so the app
//! synthesizes the same template.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use cdk_from_cfn::CloudformationParseTree;
use cdk_from_cfn::cdk::{PropertyBag, Schema, TypeReference};
use cdk_from_cfn::ir::CloudformationProgramIr;
use cdk_from_cfn::synthesizer::ClassType;

use crate::error::{Result, ScanError};

#[derive(Debug, Default, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct CdkApp {
    pub dir: String,
    pub stacks: Vec<CdkStack>,
    /// Templates that could not be converted, with the reason; they stay CloudFormation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_converted: Vec<crate::account_iac::Unread>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct CdkStack {
    pub stack: String,
    pub file: String,
    /// Properties kept as `addPropertyOverride`, by logical id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, Vec<String>>,
    /// Stack props without a default, which `cdk synth` reads from the context, such as
    /// write-only values.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<String>,
}

/// A workload to convert: its stack name, template, and the stacks it imports from.
pub struct Input<'a> {
    pub name: &'a str,
    pub template: &'a Value,
    pub imports: &'a [String],
}

/// Writes the app to `dir`.
pub fn write(dir: &Path, inputs: &[Input]) -> Result<CdkApp> {
    let mut app = CdkApp {
        dir: dir.display().to_string(),
        ..CdkApp::default()
    };
    let mut converted = Vec::new();
    // Class names by workload, unique: `api-2` and `api2` would both be `Api2Stack`.
    let mut classes: BTreeMap<&str, String> = BTreeMap::new();
    let mut taken = std::collections::BTreeSet::new();
    for i in inputs {
        let base = class_name(i.name);
        let mut class = base.clone();
        let mut k = 2;
        while !taken.insert(class.clone()) {
            class = format!("{}{k}Stack", base.trim_end_matches("Stack"));
            k += 1;
        }
        classes.insert(i.name, class.clone());
    }
    for i in inputs {
        let class = classes[i.name].clone();
        match convert(i.template, &class) {
            Ok((ts, overrides)) => {
                let file = format!("lib/{}-stack.ts", i.name);
                put(&dir.join(&file), &ts)?;
                let context = required_props(&ts, &class);
                converted.push((i, class.clone(), context.clone()));
                app.stacks.push(CdkStack {
                    stack: class,
                    file,
                    overrides,
                    context,
                });
            }
            Err(e) => app.not_converted.push(crate::account_iac::Unread {
                stack: i.name.to_string(),
                reason: e,
            }),
        }
    }
    let mut bin = String::from("#!/usr/bin/env node\nimport * as cdk from 'aws-cdk-lib';\n");
    for (i, class, _) in &converted {
        bin.push_str(&format!(
            "import {{ {class} }} from '../lib/{}-stack';\n",
            i.name
        ));
    }
    bin.push_str("\nconst app = new cdk.App();\n");
    // Each stack after the stacks it imports from, so their exports exist.
    let names: Vec<&str> = converted.iter().map(|(i, ..)| i.name).collect();
    let mut order: Vec<usize> = Vec::new();
    let mut placed = vec![false; converted.len()];
    while order.len() < converted.len() {
        let before = order.len();
        for k in 0..converted.len() {
            let ready = converted[k]
                .0
                .imports
                .iter()
                .filter_map(|x| names.iter().position(|n| n == x))
                .all(|d| placed[d]);
            if !placed[k] && ready {
                placed[k] = true;
                order.push(k);
            }
        }
        if order.len() == before {
            // A cycle, which `discover` does not write; keep the rest in order.
            order.extend((0..converted.len()).filter(|&k| !placed[k]));
            break;
        }
    }
    for k in order {
        let (i, class, context) = &converted[k];
        let var = var_name(class);
        let props: Vec<String> = context
            .iter()
            .map(|p| format!("  {p}: app.node.getContext('{}.{p}'),", i.name))
            .collect();
        bin.push_str(&format!(
            "const {var} = new {class}(app, '{class}', {{\n{}}});\n",
            if props.is_empty() {
                String::new()
            } else {
                props.join("\n") + "\n"
            }
        ));
        for imp in i.imports.iter().filter(|x| names.contains(&x.as_str())) {
            bin.push_str(&format!(
                "{var}.addStackDependency({});\n",
                var_name(&classes[imp.as_str()])
            ));
        }
    }
    put(&dir.join("bin/app.ts"), &bin)?;
    put(&dir.join("package.json"), PACKAGE_JSON)?;
    put(&dir.join("tsconfig.json"), TSCONFIG)?;
    put(&dir.join("cdk.json"), CDK_JSON)?;
    put(
        &dir.join(".gitignore"),
        "node_modules\ncdk.out\n*.js\n*.d.ts\n",
    )?;
    Ok(app)
}

const PACKAGE_JSON: &str = r#"{
  "name": "discovered",
  "version": "0.1.0",
  "private": true,
  "bin": { "app": "bin/app.js" },
  "scripts": { "build": "tsc", "synth": "cdk synth" },
  "dependencies": { "aws-cdk-lib": "^2", "constructs": "^10" },
  "devDependencies": { "aws-cdk": "^2", "typescript": "~5.6", "ts-node": "^10", "@types/node": "^22" }
}
"#;
const TSCONFIG: &str = r#"{
  "compilerOptions": {
    "target": "ES2022", "module": "commonjs", "lib": ["es2022"], "strict": true,
    "noEmit": true, "skipLibCheck": true, "esModuleInterop": true
  },
  "include": ["bin", "lib"]
}
"#;
const CDK_JSON: &str = "{ \"app\": \"npx ts-node bin/app.ts\" }\n";

fn put(p: &Path, text: &str) -> Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)
            .map_err(|e| ScanError::Input(format!("cannot create {}: {e}", d.display())))?;
    }
    std::fs::write(p, text)
        .map_err(|e| ScanError::Input(format!("cannot write {}: {e}", p.display())))
}

/// The stack's TypeScript, and the properties moved to overrides by logical id.
pub fn convert(
    template: &Value,
    class: &str,
) -> std::result::Result<(String, BTreeMap<String, Vec<String>>), String> {
    let mut doc = template.clone();
    normalize(&mut doc);
    let mut moved: Vec<(String, String, Value)> = Vec::new();
    // A property whose nested settings are newer than the specification converts,
    // but its CDK type rejects them; it is kept whole as an override.
    let schema = Schema::builtin();
    if let Some(resources) = doc.get_mut("Resources").and_then(Value::as_object_mut) {
        for (id, r) in resources.iter_mut() {
            let kind = r["Type"].as_str().unwrap_or_default().to_string();
            let Some(spec) = schema.resource_type(&kind) else {
                continue;
            };
            let Some(props) = r.get_mut("Properties").and_then(Value::as_object_mut) else {
                continue;
            };
            let newer: Vec<String> = props
                .iter()
                .filter(|(k, v)| {
                    spec.property(k)
                        .is_some_and(|p| unknown_inside(schema, &p.value_type, v))
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in newer {
                let v = props.remove(&k).expect("listed");
                moved.push((id.clone(), k, v));
            }
        }
    }
    // Each round moves one property the converter rejects; a template has a few at most.
    for _ in 0..1000 {
        let text = serde_json::to_string(&doc).expect("serializable");
        let tree: CloudformationParseTree =
            serde_yaml::from_str(&text).map_err(|e| format!("cannot read the template: {e}"))?;
        match CloudformationProgramIr::from(tree, Schema::builtin()) {
            Ok(ir) => {
                let mut out = Vec::new();
                ir.synthesize("typescript", &mut out, class, ClassType::Stack)
                    .map_err(|e| e.to_string())?;
                let mut ts = String::from_utf8(out).map_err(|e| e.to_string())?;
                ts = deploy_time_conditions(&ts);
                if regex_lite::Regex::new(r"const \w+Given\d* = !\(|\w+Given\d*\s*\?\s*props\.")
                    .expect("valid")
                    .is_match(&ts)
                {
                    return Err(
                        "a parameter that may stay empty would be set when the app synthesizes"
                            .into(),
                    );
                }
                let mut overrides: BTreeMap<String, Vec<String>> = BTreeMap::new();
                if !moved.is_empty() {
                    let lines: Vec<String> = moved
                        .iter()
                        .map(|(id, prop, v)| {
                            overrides.entry(id.clone()).or_default().push(prop.clone());
                            format!(
                                "    (this.node.findChild('{id}') as cdk.CfnResource).addPropertyOverride('{prop}', {});",
                                serde_json::to_string(v).expect("serializable")
                            )
                        })
                        .collect();
                    let at = ts.rfind("\n  }\n}").ok_or("unexpected converter output")?;
                    ts.insert_str(
                        at,
                        &format!(
                            "\n\n    // Properties newer than the converter's resource specification.\n{}",
                            lines.join("\n")
                        ),
                    );
                }
                return Ok((ts, overrides));
            }
            Err(e) => {
                let msg = e.to_string();
                let (prop, id) = rejected(&msg).ok_or(msg.clone())?;
                let props = doc["Resources"][&id]
                    .get_mut("Properties")
                    .and_then(|p| p.as_object_mut())
                    .ok_or(msg.clone())?;
                let v = props.remove(&prop).ok_or(msg)?;
                moved.push((id, prop, v));
            }
        }
    }
    Err("too many properties the converter does not know".into())
}

/// The converter evaluates a condition when the app synthesizes, but a parameter's
/// value is known only at deployment, so a setting a parameter may leave empty would
/// always be set. Each `<Parameter>Given` condition `discover` writes becomes a
/// `CfnCondition` and each use of it an `Fn::If`, as in the workload template.
fn deploy_time_conditions(ts: &str) -> String {
    let param =
        regex_lite::Regex::new(r"(\w+): new cdk\.CfnParameter\(this, '(\w+)'").expect("valid");
    let names: BTreeMap<&str, &str> = param
        .captures_iter(ts)
        .filter_map(|c| Some((c.get(1)?.as_str(), c.get(2)?.as_str())))
        .collect();
    let cond =
        regex_lite::Regex::new(r"const (\w+Given\d*) = !\(props\.(\w+)! === ''\);").expect("valid");
    let mut out = ts.to_string();
    for c in cond.captures_iter(ts) {
        let (var, prop) = (&c[1], &c[2]);
        let Some(cfn) = names.get(prop) else {
            continue;
        };
        out = out.replace(
            &c[0],
            &format!(
                "const {var} = new cdk.CfnCondition(this, '{}', {{\n      expression: cdk.Fn.conditionNot(cdk.Fn.conditionEquals(props.{prop}!, '')),\n    }});",
                condition_name(var, cfn)
            ),
        );
        out = out.replace(
            &format!("{var} ? props.{prop}! : undefined"),
            &format!(
                "cdk.Fn.conditionIf({var}.logicalId, props.{prop}!, cdk.Aws.NO_VALUE).toString()"
            ),
        );
    }
    out
}

/// The template's condition name for the TypeScript variable `var` of parameter `cfn`:
/// `<cfn>Given`, with the number `var` ends with, if any.
fn condition_name(var: &str, cfn: &str) -> String {
    let n = var.rsplit_once("Given").map_or("", |(_, n)| n);
    format!("{cfn}Given{n}")
}

/// Whether `v` holds a setting that the type `t` of the specification does not declare.
fn unknown_inside(schema: &Schema, t: &TypeReference, v: &Value) -> bool {
    let intrinsic = |o: &serde_json::Map<String, Value>| {
        o.len() == 1 && o.keys().all(|k| k == "Ref" || k.starts_with("Fn::"))
    };
    match (t, v) {
        (TypeReference::Named(fqn), Value::Object(o)) if !intrinsic(o) => {
            let Some(dt) = schema.type_named(fqn) else {
                return false;
            };
            o.iter().any(|(k, x)| match dt.property(k) {
                None => true,
                Some(p) => unknown_inside(schema, &p.value_type, x),
            })
        }
        (TypeReference::List(item), Value::Array(a)) => {
            a.iter().any(|x| unknown_inside(schema, item, x))
        }
        (TypeReference::Map(item), Value::Object(o)) if !intrinsic(o) => {
            o.values().any(|x| unknown_inside(schema, item, x))
        }
        _ => false,
    }
}

/// The property and logical id of "`P` is not a valid property for resource `R` of type".
fn rejected(msg: &str) -> Option<(String, String)> {
    let (prop, rest) = msg.split_once(" is not a valid property for resource ")?;
    let id = rest.split(" of type").next()?;
    Some((prop.rsplit(' ').next()?.to_string(), id.to_string()))
}

/// Drops empty objects and empty tag lists as the workload templates do, and reads
/// JSON strings the CDK types as objects, such as SSM document content.
fn normalize(doc: &mut Value) {
    let Some(resources) = doc.get_mut("Resources").and_then(|r| r.as_object_mut()) else {
        return;
    };
    for r in resources.values_mut() {
        let kind = r
            .get("Type")
            .and_then(|t| t.as_str())
            .unwrap_or_default()
            .to_string();
        crate::workloads::normalize(&kind, r);
    }
}

/// Required fields of the stack's props interface.
fn required_props(ts: &str, class: &str) -> Vec<String> {
    let start = format!("export interface {class}Props extends cdk.StackProps {{");
    let Some(i) = ts.find(&start) else {
        return Vec::new();
    };
    let body = &ts[i + start.len()..];
    let body = &body[..body.find("\n}").unwrap_or(body.len())];
    body.lines()
        .filter_map(|l| l.trim().strip_prefix("readonly "))
        .filter_map(|l| {
            let (name, _) = l.split_once(':')?;
            (!name.ends_with('?')).then(|| name.trim().to_string())
        })
        .collect()
}

/// `orders-api` -> `OrdersApiStack`.
pub fn class_name(name: &str) -> String {
    let mut out: String = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect();
    if out.chars().next().is_none_or(|c| c.is_ascii_digit()) {
        out.insert(0, 'W');
    }
    out + "Stack"
}

/// `OrdersApiStack` -> `ordersApiStack`.
fn var_name(class: &str) -> String {
    let mut ch = class.chars();
    ch.next()
        .map(|f| f.to_ascii_lowercase().to_string() + ch.as_str())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_property_the_converter_does_not_know_becomes_an_override() {
        let t = json!({ "Resources": {
            "Role": { "Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": { "Version": "2012-10-17" },
                "NotARealProperty": 3600, "Tags": [] } },
            "Doc": { "Type": "AWS::SSM::Document", "Properties": { "Content": "{\"schemaVersion\":\"2.2\"}" } }
        }});
        let (ts, o) = convert(&t, "AppStack").unwrap();
        assert_eq!(o["Role"], ["NotARealProperty"]);
        assert!(ts.contains("addPropertyOverride('NotARealProperty', 3600)"));
        assert!(!ts.contains("tags"), "empty tags are dropped");
        assert!(ts.contains("schemaVersion: '2.2'"), "{ts}");
    }

    #[test]
    fn the_app_passes_required_props_from_the_context_and_orders_imports() {
        let dir = std::env::temp_dir().join(format!("preflight-cli-cdk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let shared = json!({ "Resources": { "Vpc": { "Type": "AWS::EC2::VPC", "Properties": { "CidrBlock": "10.0.0.0/16" } } } });
        let api = json!({
            "Parameters": { "CodeKey": { "Type": "String" } },
            "Resources": { "B": { "Type": "AWS::S3::Bucket", "Properties": { "BucketName": { "Ref": "CodeKey" } } } }
        });
        let imports = vec!["shared".to_string()];
        let app = write(
            &dir,
            &[
                Input {
                    name: "orders-api",
                    template: &api,
                    imports: &imports,
                },
                Input {
                    name: "shared",
                    template: &shared,
                    imports: &[],
                },
            ],
        )
        .unwrap();
        assert_eq!(app.stacks[0].context, ["codeKey"]);
        let bin = std::fs::read_to_string(dir.join("bin/app.ts")).unwrap();
        assert!(
            bin.find("new SharedStack").unwrap() < bin.find("new OrdersApiStack").unwrap(),
            "{bin}"
        );
        assert!(bin.contains("codeKey: app.node.getContext('orders-api.codeKey')"));
        assert!(bin.contains("ordersApiStack.addStackDependency(sharedStack);"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stacks_follow_what_they_import_and_class_names_stay_unique() {
        let dir =
            std::env::temp_dir().join(format!("preflight-cli-cdk-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = json!({ "Resources": { "Vpc": { "Type": "AWS::EC2::VPC", "Properties": { "CidrBlock": "10.0.0.0/16" } } } });
        let (one, two) = (vec!["api-1".to_string()], vec!["api2".to_string()]);
        let input = |name, imports| Input {
            name,
            template: &t,
            imports,
        };
        let app = write(
            &dir,
            &[
                input("api2", &one),
                input("api-2", &two),
                input("api-1", &[]),
            ],
        )
        .unwrap();
        let classes: Vec<&str> = app.stacks.iter().map(|s| s.stack.as_str()).collect();
        assert_eq!(classes, ["Api2Stack", "Api22Stack", "Api1Stack"]);
        let bin = std::fs::read_to_string(dir.join("bin/app.ts")).unwrap();
        let at = |c: &str| bin.find(&format!("new {c}(")).unwrap();
        assert!(
            at("Api1Stack") < at("Api2Stack") && at("Api2Stack") < at("Api22Stack"),
            "{bin}"
        );
        assert!(
            bin.contains("api22Stack.addStackDependency(api2Stack);"),
            "{bin}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_nested_setting_the_converter_does_not_know_keeps_its_property_as_an_override() {
        let t = json!({ "Resources": { "I": { "Type": "AWS::EC2::Instance", "Properties": {
            "ImageId": "ami-0a1b2c3d",
            "BlockDeviceMappings": [{ "DeviceName": "/dev/xvda",
                "Ebs": { "VolumeSize": 8, "NotARealSetting": 125 } }] } } } });
        let (ts, o) = convert(&t, "AppStack").unwrap();
        assert_eq!(o["I"], ["BlockDeviceMappings"]);
        assert!(
            ts.contains("addPropertyOverride('BlockDeviceMappings'"),
            "{ts}"
        );
        let t = json!({ "Resources": { "I": { "Type": "AWS::EC2::Instance", "Properties": {
            "BlockDeviceMappings": [{ "DeviceName": "/dev/xvda", "Ebs": { "VolumeSize": 8 } }] } } } });
        let (_, o) = convert(&t, "AppStack").unwrap();
        assert!(o.is_empty(), "known settings convert");
    }

    #[test]
    fn a_parameter_that_may_stay_empty_is_checked_at_deployment() {
        let t = json!({
            "Parameters": { "Key": { "Type": "String", "Default": "", "NoEcho": "true" } },
            "Conditions": { "KeyGiven": { "Fn::Not": [{ "Fn::Equals": [{ "Ref": "Key" }, ""] }] } },
            "Resources": { "Fn": { "Type": "AWS::Lambda::Function", "Properties": {
                "Role": "arn:aws:iam::111122223333:role/r", "Handler": "index.handler", "Runtime": "python3.12",
                "Code": { "S3Bucket": "b", "S3Key": { "Fn::If": ["KeyGiven", { "Ref": "Key" }, { "Ref": "AWS::NoValue" }] } } } } }
        });
        let (ts, _) = convert(&t, "AppStack").unwrap();
        assert!(ts.contains("new cdk.CfnCondition(this, 'KeyGiven'"), "{ts}");
        assert!(
            ts.contains("cdk.Fn.conditionIf(keyGiven.logicalId, props.key!, cdk.Aws.NO_VALUE)"),
            "{ts}"
        );
        assert!(!ts.contains("keyGiven ?"), "{ts}");
    }

    #[test]
    fn a_numbered_condition_keeps_its_number_in_the_cdk_app() {
        assert_eq!(condition_name("keyGiven2", "Key"), "KeyGiven2");
        assert_eq!(condition_name("keyGiven", "Key"), "KeyGiven");
        let t = json!({
            "Parameters": { "Key": { "Type": "String", "Default": "", "NoEcho": "true" } },
            "Conditions": { "KeyGiven2": { "Fn::Not": [{ "Fn::Equals": [{ "Ref": "Key" }, ""] }] } },
            "Resources": {
                "KeyGiven": { "Type": "AWS::SNS::Topic", "Properties": {} },
                "Fn": { "Type": "AWS::Lambda::Function", "Properties": {
                    "Role": "arn:aws:iam::111122223333:role/r", "Handler": "index.handler", "Runtime": "python3.12",
                    "Code": { "S3Bucket": "b", "S3Key": { "Fn::If": ["KeyGiven2", { "Ref": "Key" }, { "Ref": "AWS::NoValue" }] } } } } }
        });
        let (ts, _) = convert(&t, "AppStack").unwrap();
        assert!(
            ts.contains("new cdk.CfnCondition(this, 'KeyGiven2'"),
            "{ts}"
        );
    }

    #[test]
    fn names() {
        assert_eq!(class_name("orders-api"), "OrdersApiStack");
        assert_eq!(class_name("1-x"), "W1XStack");
        assert_eq!(var_name("StandaloneS3Stack"), "standaloneS3Stack");
    }
}
