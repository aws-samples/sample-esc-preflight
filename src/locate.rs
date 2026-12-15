//! Where each required change is in the input: the template file and line of its
//! resource and values, or for Terraform the module the resource is in. Read from the
//! input text after the scan, so the scan itself is unchanged; a value that cannot be
//! found keeps no line.

use std::collections::BTreeMap;
use std::path::Path;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};

use crate::model::{SourceFormat, Template};
use crate::output::{ChangeGroup, Location};

/// Adds a location to every target of `groups` that the input allows.
pub fn annotate(groups: &mut [ChangeGroup], t: &Template) {
    if t.format == SourceFormat::TerraformPlan {
        for target in groups.iter_mut().flat_map(|g| g.targets.iter_mut()) {
            target.location = module_location(&target.logical_id, &t.module_sources);
        }
        return;
    }
    let mut texts: BTreeMap<&str, Option<String>> = BTreeMap::new();
    for target in groups.iter_mut().flat_map(|g| g.targets.iter_mut()) {
        let Some((stack, local)) = split_id(&target.logical_id) else {
            continue;
        };
        let Some(file) = t.sources.get(stack) else {
            continue;
        };
        let text = texts.entry(file.as_str()).or_insert_with(|| read(file));
        let Some(text) = text.as_deref() else {
            continue;
        };
        let Ok(docs) = MarkedYaml::load_from_str(text) else {
            continue;
        };
        let Some(root) = docs.first() else { continue };
        let (section, name) = section_of(local);
        target.location = Some(Location {
            file: Some(shown(file)),
            line: key_line(root, section, name),
            ..Location::default()
        });
        // Span indexes count characters. The line is counted from the span's start,
        // which for a value under a short-form tag is the tag.
        let line_starts: Vec<usize> = std::iter::once(0)
            .chain(
                text.chars()
                    .enumerate()
                    .filter(|(_, c)| *c == '\n')
                    .map(|(i, _)| i + 1),
            )
            .collect();
        for place in &mut target.places {
            place.line = crate::fix::full_path(local, &place.path)
                .and_then(|p| crate::fix::locate(root, &p))
                .map(|found| line_starts.partition_point(|&s| s <= found.span.0));
        }
    }
}

/// The file relative to the working directory when it is inside it.
fn shown(file: &str) -> String {
    std::env::current_dir()
        .ok()
        .and_then(|d| {
            Path::new(file)
                .strip_prefix(d)
                .ok()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| file.to_string())
}

/// The template text, loosened as the scan read it; `None` when it cannot be read.
fn read(file: &str) -> Option<String> {
    let text = crate::reader::read_bounded(Path::new(file), crate::reader::MAX_INPUT_BYTES).ok()?;
    if MarkedYaml::load_from_str(&text).is_ok() {
        return Some(text);
    }
    // Loosening only inserts spaces, so lines stay.
    crate::reader::loosen(&text).or(Some(text))
}

/// The stack prefix and the id within the stack: `Stack/Nested/Bucket` is
/// (`Stack/Nested`, `Bucket`), `Stack/Outputs/Url` is (`Stack`, `Outputs/Url`), a
/// single template's `Bucket` is (``, `Bucket`). `*` (the whole input) has none.
fn split_id(id: &str) -> Option<(&str, &str)> {
    if id == "*" {
        return None;
    }
    for marker in ["Outputs/", "Globals/", "Parameters/"] {
        if let Some(i) = id.find(marker)
            && (i == 0 || id[..i].ends_with('/'))
        {
            return Some((id[..i].trim_end_matches('/'), &id[i..]));
        }
    }
    Some(match id.rfind('/') {
        Some(i) => (&id[..i], &id[i + 1..]),
        None => ("", id),
    })
}

/// The top-level section and key of an id within a stack.
fn section_of(local: &str) -> (&str, &str) {
    for (prefix, section) in [
        ("Outputs/", "Outputs"),
        ("Globals/", "Globals"),
        ("Parameters/", "Parameters"),
    ] {
        if let Some(name) = local.strip_prefix(prefix) {
            return (section, name);
        }
    }
    ("Resources", local)
}

/// The line of `name`'s key in the top-level mapping `section`.
fn key_line(root: &MarkedYaml<'_>, section: &str, name: &str) -> Option<usize> {
    let (_, sec) = mapping(root)?
        .into_iter()
        .find(|(k, _)| is_key(k, section))?;
    let (key, _) = mapping(sec)?.into_iter().find(|(k, _)| is_key(k, name))?;
    Some(key.span.start.line())
}

fn mapping<'a>(node: &'a MarkedYaml<'a>) -> Option<Vec<(&'a MarkedYaml<'a>, &'a MarkedYaml<'a>)>> {
    match &node.data {
        YamlData::Mapping(m) => Some(m.iter().collect()),
        _ => None,
    }
}

fn is_key(node: &MarkedYaml<'_>, name: &str) -> bool {
    matches!(&node.data, YamlData::Value(Scalar::String(k)) if k.as_ref() == name)
}

/// The module part of a Terraform address and its source.
fn module_location(address: &str, sources: &BTreeMap<String, String>) -> Option<Location> {
    let mut end = 0;
    let mut rest = address;
    while let Some(after) = rest.strip_prefix("module.") {
        // A module name can carry an index: `module.a["x"]` or `module.a[0]`.
        let name_end = after.find(['.', '[']).unwrap_or(after.len());
        let mut used = "module.".len() + name_end;
        if after[name_end..].starts_with('[') {
            used += after[name_end..].find(']')? + 1;
        }
        end += used;
        rest = &address[end..];
        match rest.strip_prefix('.') {
            Some(r) => {
                rest = r;
                end += 1;
            }
            None => break,
        }
    }
    let module = address[..end].trim_end_matches('.');
    if module.is_empty() {
        return None;
    }
    // Sources are keyed without indexes.
    let key = strip_indexes(module);
    Some(Location {
        module: Some(module.to_string()),
        module_source: sources.get(&key).cloned(),
        ..Location::default()
    })
}

fn strip_indexes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0;
    for c in s.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_split_into_stack_and_local_part() {
        assert_eq!(split_id("Bucket"), Some(("", "Bucket")));
        assert_eq!(split_id("App/Bucket"), Some(("App", "Bucket")));
        assert_eq!(
            split_id("App/Nested/Bucket"),
            Some(("App/Nested", "Bucket"))
        );
        assert_eq!(split_id("App/Outputs/Url"), Some(("App", "Outputs/Url")));
        assert_eq!(split_id("Outputs/Url"), Some(("", "Outputs/Url")));
        assert_eq!(split_id("Globals/Function"), Some(("", "Globals/Function")));
        assert_eq!(split_id("*"), None);
    }

    #[test]
    fn a_terraform_address_names_its_module_and_source() {
        let sources = BTreeMap::from([
            (
                "module.eks".to_string(),
                "terraform-aws-modules/eks/aws".to_string(),
            ),
            (
                "module.eks.module.kms".to_string(),
                "terraform-aws-modules/kms/aws".to_string(),
            ),
        ]);
        assert_eq!(module_location("aws_s3_bucket.b", &sources), None);
        let l = module_location("module.eks.aws_eks_cluster.this[0]", &sources).unwrap();
        assert_eq!(l.module.as_deref(), Some("module.eks"));
        assert_eq!(
            l.module_source.as_deref(),
            Some("terraform-aws-modules/eks/aws")
        );
        let l =
            module_location(r#"module.eks.module.kms.aws_kms_key.this["a.b"]"#, &sources).unwrap();
        assert_eq!(l.module.as_deref(), Some("module.eks.module.kms"));
        assert_eq!(
            l.module_source.as_deref(),
            Some("terraform-aws-modules/kms/aws")
        );
        let l = module_location(r#"module.n["x"].aws_iam_role.r"#, &sources).unwrap();
        assert_eq!(l.module.as_deref(), Some(r#"module.n["x"]"#));
        assert_eq!(l.module_source, None);
    }

    #[test]
    fn keys_and_values_are_found_in_yaml_and_json() {
        let yaml = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      Arn: arn:aws:s3:::x\nOutputs:\n  Url:\n    Value: x\n";
        let docs = MarkedYaml::load_from_str(yaml).unwrap();
        assert_eq!(key_line(&docs[0], "Resources", "B"), Some(2));
        assert_eq!(key_line(&docs[0], "Outputs", "Url"), Some(7));
        let p = crate::fix::full_path("B", "Properties.Arn").unwrap();
        let v = crate::fix::locate(&docs[0], &p).unwrap();
        assert_eq!(v.node.span.start.line(), 5);
        let json = "{\n \"Resources\": {\n  \"B\": {\n   \"Type\": \"AWS::S3::Bucket\",\n   \"Properties\": {\"Arn\": \"arn:aws:s3:::x\"}\n  }\n }\n}\n";
        let docs = MarkedYaml::load_from_str(json).unwrap();
        assert_eq!(key_line(&docs[0], "Resources", "B"), Some(3));
        let v = crate::fix::locate(&docs[0], &p).unwrap();
        assert_eq!(v.node.span.start.line(), 5);
    }
}
