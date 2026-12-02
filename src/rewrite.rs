//! `rewrite`: write a new version of a CloudFormation or AWS SAM template with the
//! scan's `fix` edits applied. The input is never modified.
//!
//! Only `fix` changes are applied: the edits the report names with `path`, `find` and
//! `replace`. The edit is a text splice on the span of the string value, so comments,
//! key order and the formatting of the rest of the file stay as they are. Nothing here
//! calls a model or the network; the rescan of the output is the caller's job.

use std::collections::BTreeMap;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};

use crate::error::{Result, ScanError};
use crate::remediation::{Cause, Edit, RequiredChange, Tier};
use crate::report::Report;

/// An edit that was made.
#[derive(Debug)]
pub struct Applied {
    pub logical_id: String,
    pub cdk_path: Option<String>,
    pub path: String,
    pub cause: Cause,
    pub change: String,
    pub before: String,
    pub after: String,
}

/// An edit that was not made, and why.
#[derive(Debug)]
pub struct Skipped {
    pub logical_id: String,
    pub cdk_path: Option<String>,
    pub path: String,
    pub cause: Cause,
    pub change: String,
    pub find: String,
    pub reason: String,
    /// The value cannot be edited in the template at all, so the owner decides: it
    /// is reported as a flag, not as a skipped edit.
    pub flag: bool,
}

/// The new text and what happened to each edit.
#[derive(Debug)]
pub struct Rewritten {
    pub text: String,
    pub applied: Vec<Applied>,
    pub skipped: Vec<Skipped>,
}

/// A whole `rewrite` run: the scan of the input, the edits, and the scan of the output.
pub struct Rewrite {
    /// The input as the user named it.
    pub input: String,
    /// Where the new template went.
    pub out: String,
    /// The scan of the input.
    pub report: Report,
    /// The scan of the new template.
    pub after: Report,
    pub applied: Vec<Applied>,
    pub skipped: Vec<Skipped>,
}

impl Rewrite {
    /// What the new template still needs: the `propose` and `flag` changes of its scan.
    pub fn left(&self) -> impl Iterator<Item = &RequiredChange> {
        self.after
            .required_changes
            .iter()
            .filter(|c| c.tier != Tier::Fix)
    }
}

/// One edit with the change it came from and the text that replaces `find`.
struct Planned<'a> {
    change: &'a RequiredChange,
    edit: &'a Edit,
    with: &'a str,
}

impl Planned<'_> {
    fn skipped(&self, reason: &str) -> Skipped {
        Skipped {
            logical_id: self.change.logical_id.clone(),
            cdk_path: self.change.cdk_path.clone(),
            path: self.edit.path.clone(),
            cause: self.change.cause.clone(),
            change: self.change.change.clone(),
            find: self.edit.find.clone(),
            reason: reason.into(),
            flag: false,
        }
    }

    fn flagged(&self, reason: &str) -> Skipped {
        Skipped {
            flag: true,
            ..self.skipped(reason)
        }
    }

    fn applied(&self) -> Applied {
        Applied {
            logical_id: self.change.logical_id.clone(),
            cdk_path: self.change.cdk_path.clone(),
            path: self.edit.path.clone(),
            cause: self.change.cause.clone(),
            change: self.change.change.clone(),
            before: self.edit.find.clone(),
            after: self.with.into(),
        }
    }
}

/// Applies the `fix` edits of `changes` to `text`, a CloudFormation or AWS SAM
/// template in JSON or YAML.
pub fn apply(original: &str, changes: &[RequiredChange]) -> Result<Rewritten> {
    let json = serde_json::from_str::<serde_json::Value>(original).is_ok();
    // A template the strict YAML parser rejects only for its flow continuation lines
    // is edited with those lines indented one column deeper.
    let loosened;
    let text = if !json && MarkedYaml::load_from_str(original).is_err() {
        match crate::reader::indent_flow_continuations(original) {
            Some(fixed) => {
                loosened = fixed;
                loosened.as_str()
            }
            None => original,
        }
    } else {
        original
    };
    let docs = MarkedYaml::load_from_str(text)
        .map_err(|e| ScanError::Input(format!("cannot locate values in the template: {e}")))?;
    let root = docs
        .first()
        .ok_or_else(|| ScanError::Input("empty template".into()))?;
    // Span indexes count characters.
    let mut offsets: Vec<usize> = text.char_indices().map(|(b, _)| b).collect();
    offsets.push(text.len());

    let mut out = Rewritten {
        text: String::new(),
        applied: Vec::new(),
        skipped: Vec::new(),
    };
    // Edits of one value are applied together: keyed by the value's start offset.
    let mut by_node: BTreeMap<usize, (Located<'_>, Vec<Planned<'_>>)> = BTreeMap::new();
    for c in changes.iter().filter(|c| c.tier == Tier::Fix) {
        for e in &c.edits {
            let Some(r) = &e.replace else {
                let p = Planned {
                    change: c,
                    edit: e,
                    with: "",
                };
                out.skipped
                    .push(p.skipped("the owner decides the replacement"));
                continue;
            };
            let p = Planned {
                change: c,
                edit: e,
                with: &r.cloudformation,
            };
            let Some(full) = full_path(&c.logical_id, &e.path) else {
                out.skipped.push(p.skipped(
                    "the path is not a resource, output or Globals section of the template",
                ));
                continue;
            };
            if segments(&full).any(|s| s == "Description") {
                out.skipped.push(p.skipped("free text"));
                continue;
            }
            if let Some((why, flag)) = why_not_sub(&full) {
                out.skipped
                    .push(if flag { p.flagged(why) } else { p.skipped(why) });
                continue;
            }
            let Some(found) = locate(root, &full) else {
                out.skipped.push(p.skipped(
                    "the value is not at this path in the file (for example a generated or merged value)",
                ));
                continue;
            };
            let start = offsets[found.span.0];
            by_node
                .entry(start)
                .or_insert_with(|| (found, Vec::new()))
                .1
                .push(p);
        }
    }

    let mut splices: Vec<(usize, usize, String)> = Vec::new();
    for (start, (found, planned)) in by_node {
        let end = offsets[found.span.1];
        let raw = &text[start..end];
        let skip_all = |reason: &str, out: &mut Rewritten| {
            out.skipped
                .extend(planned.iter().map(|p| p.skipped(reason)));
        };
        let YamlData::Value(Scalar::String(value)) = &found.node.data else {
            skip_all("the value is not a plain string", &mut out);
            continue;
        };
        if raw.contains('\n') || raw.starts_with('|') || raw.starts_with('>') {
            skip_all("block scalar or multi-line value", &mut out);
            continue;
        }
        let Spliced { new_text, used } = splice(value, &planned, found.in_sub, json);
        for p in &planned {
            if used.contains(&p.edit.find) {
                out.applied.push(p.applied());
            } else {
                out.skipped
                    .push(p.skipped(&format!("`{}` is not in the value", p.edit.find)));
            }
        }
        if !used.is_empty() {
            let new_text = match &found.tag {
                Some(tag) => format!("{tag} {new_text}"),
                None => new_text,
            };
            splices.push((start, end, new_text));
        }
    }
    splices.sort_by_key(|s| std::cmp::Reverse(s.0));
    // Nothing to write: the output is the input, byte for byte.
    if splices.is_empty() {
        out.text = original.to_string();
        return Ok(out);
    }
    let mut text = text.to_string();
    for (s, e, new) in splices {
        text.replace_range(s..e, &new);
    }
    out.text = text;
    Ok(out)
}

/// The replacement text and the `find` strings that matched.
struct Spliced {
    new_text: String,
    used: Vec<String>,
}

/// The text that replaces the value's span.
fn splice(value: &str, planned: &[Planned<'_>], in_sub: bool, json: bool) -> Spliced {
    let used: Vec<String> = planned
        .iter()
        .filter(|p| value.contains(&p.edit.find))
        .map(|p| p.edit.find.clone())
        .collect();
    let wrap = !in_sub
        && planned
            .iter()
            .any(|p| used.contains(&p.edit.find) && p.with.contains("${"));
    // Fn::Sub reads `${` as a variable: an existing one is escaped when the value
    // becomes a Fn::Sub.
    let mut v = if wrap {
        value.replace("${", "${!")
    } else {
        value.to_string()
    };
    for p in planned {
        if used.contains(&p.edit.find) {
            v = v.replace(&p.edit.find, p.with);
        }
    }
    let quoted = serde_json::to_string(&v).unwrap_or_else(|_| format!("\"{v}\""));
    let new_text = match (wrap, json) {
        (false, _) => quoted,
        (true, true) => format!("{{\"Fn::Sub\": {quoted}}}"),
        (true, false) => format!("!Sub {quoted}"),
    };
    Spliced { new_text, used }
}

/// `Properties.A.B[0]` of a resource, `Value.X` of an output, `Globals.Function.X` of
/// a SAM Globals section, as a path from the root.
fn full_path(logical_id: &str, path: &str) -> Option<String> {
    if let Some(name) = logical_id.strip_prefix("Outputs/") {
        path.starts_with("Value")
            .then(|| format!("Outputs.{name}.{path}"))
    } else if logical_id.starts_with("Globals/") {
        path.starts_with("Globals.").then(|| path.to_string())
    } else {
        path.starts_with("Properties")
            .then(|| format!("Resources.{logical_id}.{path}"))
    }
}

/// The keys and indexes of a path. shortcut: a key that contains a dot splits into
/// several segments; the checks below then see a part of it, so a key such as
/// `a.Description` counts as free text. Upgrade when a real template needs it.
fn segments(path: &str) -> impl Iterator<Item = &str> {
    path.split(['.', '[', ']']).filter(|s| !s.is_empty())
}

/// Why Fn::Sub cannot stand at `path`, if it cannot, and whether the owner decides
/// (no edit in the template works there): a function takes a name, an attribute or a
/// literal string there. `Condition` is a function only as the last
/// segment: above other keys it is an IAM policy's `Condition` block, whose values
/// take Fn::Sub.
fn why_not_sub(path: &str) -> Option<(&'static str, bool)> {
    let segs: Vec<&str> = segments(path).collect();
    if segs
        .iter()
        .any(|s| ["Ref", "Fn::GetAtt", "Fn::FindInMap"].contains(s))
    {
        return Some((
            "the value sits in Ref, Fn::GetAtt or Fn::FindInMap, which do not take Fn::Sub",
            true,
        ));
    }
    if segs.last() == Some(&"Condition") {
        return Some((
            "the value is a Condition name, which does not take Fn::Sub",
            true,
        ));
    }
    match segs.as_slice() {
        [.., "Fn::Join" | "Fn::Split", "0"] => Some((
            "the value is the delimiter of Fn::Join or Fn::Split, which takes a literal string",
            true,
        )),
        _ => None,
    }
}

struct Located<'a> {
    node: &'a MarkedYaml<'a>,
    /// Character range to replace: the node, or the tag and the node of `!Sub "x"`.
    span: (usize, usize),
    /// The short-form tag in front of the value, such as `!Sub`.
    tag: Option<String>,
    /// The string is the template of an `Fn::Sub` already.
    in_sub: bool,
}

fn locate<'a>(root: &'a MarkedYaml<'a>, path: &str) -> Option<Located<'a>> {
    walk(root, path, false, None)
}

/// Follows `path` (`.key`, `key`, `[i]`). Keys can contain dots, so every key that
/// fits is tried.
fn walk<'a>(
    node: &'a MarkedYaml<'a>,
    rest: &str,
    in_sub: bool,
    tagged: Option<((usize, usize), String)>,
) -> Option<Located<'a>> {
    if rest.is_empty() {
        let (span, tag) = match tagged {
            Some((span, tag)) => (span, Some(tag)),
            None => ((node.span.start.index(), node.span.end.index()), None),
        };
        return Some(Located {
            node,
            span,
            tag,
            in_sub,
        });
    }
    // A short-form tag (`!Sub x`) is the key `Fn::Sub` in the path.
    if let YamlData::Tagged(tag, inner) = &node.data {
        let key = match tag.suffix.as_str() {
            "Ref" | "Condition" => tag.suffix.clone(),
            s => format!("Fn::{s}"),
        };
        let r = rest.strip_prefix('.').unwrap_or(rest);
        let after = r.strip_prefix(key.as_str())?;
        let outer = (node.span.start.index(), node.span.end.index());
        return walk(
            inner,
            after,
            key == "Fn::Sub",
            Some((outer, format!("!{}", tag.suffix))),
        );
    }
    if let Some(r) = rest.strip_prefix('[') {
        let (idx, after) = r.split_once(']')?;
        let i: usize = idx.parse().ok()?;
        let YamlData::Sequence(items) = &node.data else {
            return None;
        };
        // `Fn::Sub: [template, vars]`: only the template is a Sub string.
        return walk(items.get(i)?, after, in_sub && i == 0, None);
    }
    let r = rest.strip_prefix('.').unwrap_or(rest);
    let YamlData::Mapping(map) = &node.data else {
        return None;
    };
    for (k, v) in map {
        let YamlData::Value(Scalar::String(key)) = &k.data else {
            continue;
        };
        if let Some(after) = r.strip_prefix(key.as_ref())
            && (after.is_empty() || after.starts_with('.') || after.starts_with('['))
            && let Some(found) = walk(v, after, key == "Fn::Sub", None)
        {
            return Some(found);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remediation::{CauseType, Replacement, brief};

    fn change(id: &str, path: &str, find: &str, cf: &str) -> RequiredChange {
        let mut c = RequiredChange::new(
            id,
            Tier::Fix,
            Cause::new(CauseType::Hazard, ["x".to_string()]),
            "r".into(),
            "c".into(),
            brief("w", "a"),
        );
        c.edits.push(Edit {
            path: path.into(),
            find: find.into(),
            replace: Some(Replacement {
                cloudformation: cf.into(),
                cdk: String::new(),
                terraform: String::new(),
            }),
            within: None,
        });
        c
    }

    fn arn(id: &str, path: &str) -> RequiredChange {
        change(id, path, "arn:aws:", "arn:${AWS::Partition}:")
    }

    const YAML: &str = "\
# keep me
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/Foo   # trailing comment
        - !Sub \"arn:aws:iam::${AWS::AccountId}:policy/Bar\"
      Path: \"/ok/\"
";

    #[test]
    fn yaml_value_becomes_a_sub_and_formatting_stays() {
        let cs = [
            arn("Role", "Properties.ManagedPolicyArns[0]"),
            arn("Role", "Properties.ManagedPolicyArns[1].Fn::Sub"),
        ];
        let t = apply(YAML, &cs).unwrap();
        assert!(t.skipped.is_empty(), "{:?}", t.skipped);
        assert!(t.text.contains("# keep me"));
        assert!(
            t.text.contains(
                "!Sub \"arn:${AWS::Partition}:iam::aws:policy/Foo\"   # trailing comment"
            ),
            "{}",
            t.text
        );
        assert!(
            t.text
                .contains("!Sub \"arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Bar\""),
            "{}",
            t.text
        );
        assert_eq!(t.applied.len(), 2);
    }

    #[test]
    fn a_json_template_stays_json() {
        let src = "{\n  \"Resources\": {\n    \"F\": {\n      \"Type\": \"AWS::Lambda::Function\",\n      \"Properties\": {\n        \"Env\": \"sqs.eu-central-1.amazonaws.com/x\"\n      }\n    }\n  }\n}\n";
        let cs = [
            change("F", "Properties.Env", "amazonaws.com", "${AWS::URLSuffix}"),
            change("F", "Properties.Env", "eu-central-1", "${AWS::Region}"),
        ];
        let t = apply(src, &cs).unwrap();
        assert!(
            t.text
                .contains("{\"Fn::Sub\": \"sqs.${AWS::Region}.${AWS::URLSuffix}/x\"}"),
            "{}",
            t.text
        );
        serde_json::from_str::<serde_json::Value>(&t.text).unwrap();
        assert_eq!(t.applied.len(), 2, "two edits on one value");
    }

    #[test]
    fn a_sam_template_is_rewritten_like_any_other() {
        let src = "\
Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    Environment:
      Variables:
        TABLE_ARN: arn:aws:dynamodb:eu-central-1:111122223333:table/t
Resources:
  Fn:
    Type: AWS::Serverless::Function
    Properties:
      Policies:
        - arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess
";
        let cs = [
            arn("Fn", "Properties.Policies[0]"),
            arn(
                "Globals/Function",
                "Globals.Function.Environment.Variables.TABLE_ARN",
            ),
        ];
        let t = apply(src, &cs).unwrap();
        assert!(t.skipped.is_empty(), "{:?}", t.skipped);
        assert!(
            t.text.contains(
                "- !Sub \"arn:${AWS::Partition}:iam::aws:policy/AmazonS3ReadOnlyAccess\""
            ),
            "{}",
            t.text
        );
        assert!(
            t.text
                .contains("TABLE_ARN: !Sub \"arn:${AWS::Partition}:dynamodb:"),
            "{}",
            t.text
        );
    }

    #[test]
    fn a_value_with_an_existing_sub_variable_is_escaped_when_wrapped() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: \"arn:aws:s3:::${literal}\"\n";
        let t = apply(src, &[arn("R", "Properties.A")]).unwrap();
        assert!(
            t.text
                .contains("A: !Sub \"arn:${AWS::Partition}:s3:::${!literal}\""),
            "{}",
            t.text
        );
    }

    #[test]
    fn existing_sub_is_edited_in_place_and_plain_replacement_does_not_wrap() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: !Sub \"x.eu-central-1.${Foo}\"\n      B: svc.amazonaws.com.cn\n";
        let cs = [
            change(
                "R",
                "Properties.A.Fn::Sub",
                "eu-central-1",
                "${AWS::Region}",
            ),
            change("R", "Properties.B", "amazonaws.com.cn", "amazonaws.com"),
        ];
        let t = apply(src, &cs).unwrap();
        assert!(
            t.text.contains("A: !Sub \"x.${AWS::Region}.${Foo}\""),
            "{}",
            t.text
        );
        assert!(t.text.contains("B: \"svc.amazonaws.com\""), "{}", t.text);
    }

    #[test]
    fn only_the_fix_tier_is_applied() {
        let mut c = arn("Role", "Properties.Path");
        c.tier = Tier::Propose;
        let t = apply(YAML, &[c]).unwrap();
        assert_eq!(t.text, YAML);
        assert!(t.applied.is_empty() && t.skipped.is_empty());
    }

    #[test]
    fn an_edit_without_a_replacement_is_left_to_the_owner() {
        let mut c = arn("Role", "Properties.Path");
        c.edits[0].replace = None;
        let t = apply(YAML, &[c]).unwrap();
        assert_eq!(t.text, YAML);
        assert_eq!(t.skipped.len(), 1);
        assert_eq!(t.skipped[0].reason, "the owner decides the replacement");
    }

    #[test]
    fn values_under_ref_and_description_are_skipped() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A:\n        Ref: arn:aws:thing\n      Description: Uses arn:aws:thing\n      B:\n        Description: arn:aws:other\n";
        let cs = [
            arn("R", "Properties.A.Ref"),
            arn("R", "Properties.Description"),
            arn("R", "Properties.B.Description"),
        ];
        let t = apply(src, &cs).unwrap();
        assert_eq!(t.text, src);
        assert_eq!(t.skipped.len(), 3, "{:?}", t.skipped);
        assert!(t.skipped[0].reason.contains("Ref"));
        assert!(
            t.skipped[0].flag,
            "no edit works in a Ref, the owner decides"
        );
        assert!(!t.skipped[1].flag, "free text is only skipped");
        assert_eq!(t.skipped[1].reason, "free text");
        assert_eq!(t.skipped[2].reason, "free text");
    }

    #[test]
    fn an_iam_condition_block_is_edited_but_a_condition_name_is_not() {
        let src = "Resources:\n  P:\n    Type: T\n    Properties:\n      Doc:\n        Condition:\n          ArnLike:\n            aws:SourceArn: arn:aws:s3:::b\n      Name:\n        Condition: arn:aws:thing\n";
        let cs = [
            arn("P", "Properties.Doc.Condition.ArnLike.aws:SourceArn"),
            arn("P", "Properties.Name.Condition"),
        ];
        let t = apply(src, &cs).unwrap();
        assert_eq!(t.applied.len(), 1, "{:?}", t.skipped);
        assert!(
            t.text
                .contains("aws:SourceArn: !Sub \"arn:${AWS::Partition}:s3:::b\"")
        );
        assert!(t.skipped[0].reason.contains("Condition"));
        assert!(t.skipped[0].flag);
    }

    #[test]
    fn the_delimiter_of_a_join_is_skipped_and_its_parts_are_not() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A:\n        Fn::Join:\n          - \",arn:aws:s3:::\"\n          - - arn:aws:s3:::b\n";
        let cs = [
            arn("R", "Properties.A.Fn::Join[0]"),
            arn("R", "Properties.A.Fn::Join[1][0]"),
        ];
        let t = apply(src, &cs).unwrap();
        assert_eq!(t.applied.len(), 1);
        assert!(t.skipped[0].reason.contains("delimiter"), "{:?}", t.skipped);
        assert!(t.skipped[0].flag, "a delimiter is a flag for the owner");
    }

    #[test]
    fn a_template_with_flow_continuations_at_the_key_indentation_is_edited() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      Tags: {\n      Key: v,\n      }\n      Arn: arn:aws:s3:::b # keep\n";
        let t = apply(src, &[arn("R", "Properties.Arn")]).unwrap();
        assert_eq!(t.applied.len(), 1, "{:?}", t.skipped);
        assert!(
            t.text
                .contains("Arn: !Sub \"arn:${AWS::Partition}:s3:::b\" # keep")
        );
        assert!(crate::reader::parse_text(&t.text).is_ok(), "{}", t.text);
        // No edit: the output is the input, even if the parser needed help.
        let same = apply(src, &[]).unwrap();
        assert_eq!(same.text, src);
    }

    #[test]
    fn a_block_scalar_is_skipped() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: |\n        arn:aws:s3:::x\n      B: >-\n        arn:aws:s3:::y\n";
        let t = apply(src, &[arn("R", "Properties.A"), arn("R", "Properties.B")]).unwrap();
        assert_eq!(t.text, src);
        assert_eq!(t.skipped.len(), 2, "{:?}", t.skipped);
        assert!(t.skipped.iter().all(|s| s.reason.contains("block scalar")));
    }

    #[test]
    fn a_missing_find_or_path_is_skipped_with_a_reason() {
        let cs = [
            change("Role", "Properties.Path", "nope", "x"),
            change("Missing", "Properties.Path", "a", "b"),
            change("Role", "Metadata.Path", "a", "b"),
        ];
        let t = apply(YAML, &cs).unwrap();
        assert_eq!(t.text, YAML);
        assert_eq!(t.skipped.len(), 3, "{:?}", t.skipped);
    }

    #[test]
    fn outputs_are_reached_through_the_outputs_section() {
        let src = "Outputs:\n  Url:\n    Value: x.amazonaws.com\n";
        let cs = [change(
            "Outputs/Url",
            "Value",
            "amazonaws.com",
            "${AWS::URLSuffix}",
        )];
        let t = apply(src, &cs).unwrap();
        assert!(
            t.text.contains("Value: !Sub \"x.${AWS::URLSuffix}\""),
            "{}",
            t.text
        );
    }
}
