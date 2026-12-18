//! A TypeScript AWS CDK app from the workload templates `discover` writes: one stack per
//! template, of L1 constructs, converted with cdk-from-cfn. A property newer than the
//! converter's resource specification is kept as an `addPropertyOverride`, so the app
//! synthesizes the same template.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use cdk_from_cfn::CloudformationParseTree;
use cdk_from_cfn::cdk::Schema;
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
                "{var}.addDependency({});\n",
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

/// The property and logical id of "`P` is not a valid property for resource `R` of type".
fn rejected(msg: &str) -> Option<(String, String)> {
    let (prop, rest) = msg.split_once(" is not a valid property for resource ")?;
    let id = rest.split(" of type").next()?;
    Some((prop.rsplit(' ').next()?.to_string(), id.to_string()))
}

/// Drops empty objects and empty tag lists, which CDK types reject or leave out, and
/// reads JSON strings the CDK types as objects, such as SSM document content. Empty
/// lists stay: some properties require one, such as CORS header lists.
fn normalize(doc: &mut Value) {
    fn prune(v: &mut Value) -> bool {
        match v {
            Value::Object(o) => {
                o.retain(|k, x| !(prune(x) && (!x.is_array() || k == "Tags")));
                o.is_empty()
            }
            Value::Array(a) => {
                for x in a.iter_mut() {
                    prune(x);
                }
                a.is_empty()
            }
            Value::Null => true,
            _ => false,
        }
    }
    let Some(resources) = doc.get_mut("Resources").and_then(|r| r.as_object_mut()) else {
        return;
    };
    for r in resources.values_mut() {
        let kind = r
            .get("Type")
            .and_then(|t| t.as_str())
            .unwrap_or_default()
            .to_string();
        if let Some(props) = r.get_mut("Properties") {
            if let Some(o) = props.as_object_mut() {
                o.retain(|_, x| !prune(x));
            }
            if kind == "AWS::SSM::Document"
                && let Some(c) = props.get_mut("Content")
                && let Some(text) = c.as_str()
                && let Ok(parsed) = serde_json::from_str::<Value>(text)
                && parsed.is_object()
            {
                *c = parsed;
            }
        }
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
        assert!(bin.contains("ordersApiStack.addDependency(sharedStack);"));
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
            bin.contains("api22Stack.addDependency(api2Stack);"),
            "{bin}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names() {
        assert_eq!(class_name("orders-api"), "OrdersApiStack");
        assert_eq!(class_name("1-x"), "W1XStack");
        assert_eq!(var_name("StandaloneS3Stack"), "standaloneS3Stack");
    }
}
