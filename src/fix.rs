//! `scan --fix`: the scan's `fix` edits applied to a CloudFormation or AWS SAM
//! template.
//!
//! Only `fix` changes are applied: the edits the report names with `path`, `find` and
//! `replace`. The edit is a text splice on the span of the string value, so comments,
//! key order and the formatting of the rest of the file stay as they are. Nothing here
//! calls a model or the network; the rescan of the new text is the caller's job.

use std::collections::BTreeMap;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};

use crate::error::{Result, ScanError};
use crate::remediation::{Edit, RequiredChange, Tier};

/// An edit that was made.
#[derive(Debug)]
pub struct Applied {
    pub logical_id: String,
    pub path: String,
    pub before: String,
}

/// An edit that was not made, and why.
#[derive(Debug)]
pub struct Skipped {
    pub logical_id: String,
    pub path: String,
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

/// One edit with the change it came from and the text that replaces `find`.
struct Planned<'a> {
    change: &'a RequiredChange,
    edit: &'a Edit,
    with: &'a str,
    /// The path from the root of the template.
    full: String,
}

impl Planned<'_> {
    fn skipped(&self, reason: &str) -> Skipped {
        Skipped {
            logical_id: self.change.logical_id.clone(),
            path: self.edit.path.clone(),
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
            path: self.edit.path.clone(),
            before: self.edit.find.clone(),
        }
    }
}

/// Applies the `fix` edits of `changes` to `text`, a CloudFormation or AWS SAM
/// template in JSON or YAML.
pub fn apply(original: &str, changes: &[RequiredChange]) -> Result<Rewritten> {
    let json = serde_json::from_str::<serde_json::Value>(original).is_ok();
    // A template the strict YAML parser rejects only for continuation lines that are not
    // indented past their key is edited as the scan read it, with those lines indented.
    let loosened;
    let text = if !json && MarkedYaml::load_from_str(original).is_err() {
        match crate::reader::loosen(original) {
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
                    full: String::new(),
                };
                out.skipped
                    .push(p.skipped("the owner decides the replacement"));
                continue;
            };
            let Some(full) = full_path(&c.logical_id, &e.path) else {
                let p = Planned {
                    change: c,
                    edit: e,
                    with: &r.cloudformation,
                    full: String::new(),
                };
                out.skipped.push(p.skipped(
                    "the path is not a resource, output or Globals section of the template",
                ));
                continue;
            };
            let p = Planned {
                change: c,
                edit: e,
                with: &r.cloudformation,
                full,
            };
            if let Some((why, flag)) = why_not_sub(&p.full) {
                out.skipped
                    .push(if flag { p.flagged(why) } else { p.skipped(why) });
                continue;
            }
            let Some(found) = locate(root, &p.full) else {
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

    let mut splices: Vec<Splice> = Vec::new();
    for (start, (found, planned)) in by_node {
        let spanned = &text[start..offsets[found.span.1]];
        // The span of a quoted or tagged value runs to the end of the line: a comment
        // after it is not part of the value.
        let end = start + token_end(spanned);
        let raw = &text[start..end];
        let skip_all = |reason: &str, flag: bool, out: &mut Rewritten| {
            out.skipped.extend(planned.iter().map(|p| {
                if flag {
                    p.flagged(reason)
                } else {
                    p.skipped(reason)
                }
            }));
        };
        let YamlData::Value(Scalar::String(value)) = &found.node.data else {
            skip_all("the value is not a plain string", false, &mut out);
            continue;
        };
        if spanned.contains('\n') || raw.starts_with('|') || raw.starts_with('>') {
            skip_all("block scalar or multi-line value", false, &mut out);
            continue;
        }
        let Spliced { new_text, used } = match splice(value, &planned, &found, json) {
            Ok(s) => s,
            Err((reason, flag)) => {
                skip_all(reason, flag, &mut out);
                continue;
            }
        };
        let mut applied = Vec::new();
        for p in &planned {
            if used.contains(&p.edit.find) {
                applied.push(p.applied());
            } else {
                out.skipped
                    .push(p.skipped(&format!("`{}` is not in the value", p.edit.find)));
            }
        }
        if !used.is_empty() {
            splices.push(Splice {
                start,
                end,
                text: new_text,
                applied,
            });
        }
    }
    // Nothing to write: the output is the input, byte for byte.
    if splices.is_empty() {
        out.text = original.to_string();
        return Ok(out);
    }
    // The splices go into the text as written; the indented copy only located them.
    if text.len() != original.len() {
        match offsets_in(original, text) {
            Some(map) => {
                for s in &mut splices {
                    s.start = map[s.start];
                    s.end = map[s.end];
                }
            }
            None => {
                out.skipped
                    .extend(splices.into_iter().flat_map(|s| s.applied).map(|a| {
                        unapplied(
                            a,
                            "the value cannot be edited without changing the indentation",
                        )
                    }));
                out.text = original.to_string();
                return Ok(out);
            }
        }
    }
    write_parsing(original, splices, &mut out);
    Ok(out)
}

/// Writes the splices into `out`. One edit that breaks the template is skipped; the
/// others are still applied.
fn write_parsing(text: &str, splices: Vec<Splice>, out: &mut Rewritten) {
    let all = write_splices(text, splices.iter());
    if crate::reader::parse_text(&all).is_ok() {
        out.applied = splices.into_iter().flat_map(|s| s.applied).collect();
        out.text = all;
        return;
    }
    let (kept, dropped): (Vec<_>, Vec<_>) = splices
        .into_iter()
        .partition(|s| crate::reader::parse_text(&write_splices(text, [s])).is_ok());
    for a in dropped.into_iter().flat_map(|s| s.applied) {
        out.skipped
            .push(unapplied(a, "the edited value does not parse"));
    }
    out.text = write_splices(text, kept.iter());
    out.applied = kept.into_iter().flat_map(|s| s.applied).collect();
}

/// An edit that was planned but not written.
fn unapplied(a: Applied, reason: &str) -> Skipped {
    Skipped {
        logical_id: a.logical_id,
        path: a.path,
        find: a.before,
        reason: reason.into(),
        flag: false,
    }
}

/// For each byte offset of `indented`, the offset in `original`, when `indented` is
/// `original` with only blanks added.
fn offsets_in(original: &str, indented: &str) -> Option<Vec<usize>> {
    let o = original.as_bytes();
    let mut map = Vec::with_capacity(indented.len() + 1);
    let mut j = 0;
    for &b in indented.as_bytes() {
        map.push(j);
        if j < o.len() && o[j] == b {
            j += 1;
        } else if b != b' ' {
            return None;
        }
    }
    map.push(j);
    (j == o.len()).then_some(map)
}

/// A unified diff of `old` and `new`, which have the same lines but for values edited
/// in place, with three lines of context.
pub fn diff(path: &str, old: &str, new: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (
        old.split_inclusive('\n').collect(),
        new.split_inclusive('\n').collect(),
    );
    if a.len() != b.len() || a == b {
        return String::new();
    }
    let changed: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    // Git's `a/` and `b/` prefixes for a relative path, so `git apply` takes it; an
    // absolute path as it is, for `patch -p0`.
    let rel = path.trim_start_matches("./");
    let mut out = if rel.starts_with('/') {
        format!("--- {rel}\n+++ {rel}\n")
    } else {
        format!("--- a/{rel}\n+++ b/{rel}\n")
    };
    let mut i = 0;
    while i < changed.len() {
        let start = changed[i].saturating_sub(3);
        let mut last = changed[i];
        while i + 1 < changed.len() && changed[i + 1] <= last + 7 {
            i += 1;
            last = changed[i];
        }
        let end = (last + 4).min(a.len());
        let n = end - start;
        out.push_str(&format!("@@ -{},{n} +{},{n} @@\n", start + 1, start + 1));
        for k in start..end {
            let line = |s: &str| {
                let mut l = s.to_string();
                if !l.ends_with('\n') {
                    l.push_str("\n\\ No newline at end of file\n");
                }
                l
            };
            if a[k] == b[k] {
                out.push_str(&format!(" {}", line(a[k])));
            } else {
                out.push_str(&format!("-{}+{}", line(a[k]), line(b[k])));
            }
        }
        i += 1;
    }
    out
}

/// A change to the text: the span `start..end` becomes `text`.
struct Splice {
    start: usize,
    end: usize,
    text: String,
    applied: Vec<Applied>,
}

/// `text` with the splices applied; they do not overlap.
fn write_splices<'a>(text: &str, splices: impl IntoIterator<Item = &'a Splice>) -> String {
    let mut spans: Vec<_> = splices.into_iter().collect();
    spans.sort_by_key(|s| std::cmp::Reverse(s.start));
    let mut out = text.to_string();
    for s in spans {
        out.replace_range(s.start..s.end, &s.text);
    }
    out
}

/// Where the value in `raw` ends: its last character, before blanks and a comment.
fn token_end(raw: &str) -> usize {
    let mut v = 0;
    if raw.starts_with('!') {
        v = raw.find(char::is_whitespace).unwrap_or(raw.len());
        v += raw[v..].len() - raw[v..].trim_start().len();
    }
    let rest = &raw[v..];
    let mut chars = rest.char_indices();
    match chars.next() {
        Some((_, q @ ('"' | '\''))) => {
            while let Some((i, c)) = chars.next() {
                if q == '"' && c == '\\' {
                    chars.next();
                } else if c == q {
                    if q == '\'' && rest[i + 1..].starts_with('\'') {
                        chars.next();
                    } else {
                        return v + i + 1;
                    }
                }
            }
            raw.len()
        }
        _ => {
            let cut = rest
                .match_indices('#')
                .find(|(i, _)| *i > 0 && rest[..*i].ends_with(char::is_whitespace))
                .map_or(rest.len(), |(i, _)| i);
            v + rest[..cut].trim_end().len()
        }
    }
}

/// The replacement text and the `find` strings that matched.
struct Spliced {
    new_text: String,
    used: Vec<String>,
}

/// The text that replaces the value's span, with the tag the value carries. The error
/// is why no edit works there, and whether the owner decides.
fn splice(
    value: &str,
    planned: &[Planned<'_>],
    found: &Located<'_>,
    json: bool,
) -> std::result::Result<Spliced, (&'static str, bool)> {
    let used: Vec<String> = planned
        .iter()
        .filter(|p| value.contains(&p.edit.find))
        .map(|p| p.edit.find.clone())
        .collect();
    let wrap = !found.in_sub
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
    let tag = found.tag.as_deref();
    let tagged = |text: &str| tag.map_or_else(|| text.to_string(), |t| format!("{t} {text}"));
    let last = planned
        .first()
        .and_then(|p| segments(&p.full).last())
        .unwrap_or_default();
    let new_text = if !wrap || used.is_empty() {
        tagged(&quoted)
    } else if last == "Fn::GetAZs" {
        // Fn::GetAZs takes a Region name or `Ref`, not Fn::Sub. The empty string means
        // the Region of the stack, as `Ref: AWS::Region` does.
        if v != REGION {
            return Err(("Fn::GetAZs takes a Region name, not a Fn::Sub", false));
        }
        tagged("\"\"")
    } else if planned
        .first()
        .is_some_and(|p| segments(&p.full).any(|s| s == "CodeUri"))
    {
        return Err((
            "AWS SAM cannot read an intrinsic function in CodeUri, so the value stays as written",
            true,
        ));
    } else {
        match (tag, json) {
            (None, true) if v == REGION => "{\"Ref\": \"AWS::Region\"}".into(),
            (None, true) => format!("{{\"Fn::Sub\": {quoted}}}"),
            (None, false) if v == REGION => "!Ref AWS::Region".into(),
            (None, false) => format!("!Sub {quoted}"),
            // A value has one tag: the long form takes the Fn::Sub.
            (Some("!ImportValue" | "!Base64"), _) => {
                let name = tag.map_or("", |t| &t[1..]);
                format!("{{\"Fn::{name}\": !Sub {quoted}}}")
            }
            _ => {
                return Err((
                    "the short-form function takes the value as it is, so Fn::Sub cannot stand in it",
                    false,
                ));
            }
        }
    };
    Ok(Spliced { new_text, used })
}

/// The Region of the stack as a template string.
const REGION: &str = "${AWS::Region}";

/// `Properties.A.B[0]` of a resource, `Value.X` of an output, `Globals.Function.X` of
/// a SAM Globals section, as a path from the root.
pub(crate) fn full_path(logical_id: &str, path: &str) -> Option<String> {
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
/// several segments, so a key such as `a.Ref` counts as `Ref`. Upgrade when a real
/// template needs it.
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

pub(crate) struct Located<'a> {
    pub(crate) node: &'a MarkedYaml<'a>,
    /// Character range to replace: the node, or the tag and the node of `!Sub "x"`.
    pub(crate) span: (usize, usize),
    /// The short-form tag in front of the value, such as `!Sub`.
    tag: Option<String>,
    /// The string is the template of an `Fn::Sub` already.
    in_sub: bool,
}

pub(crate) fn locate<'a>(root: &'a MarkedYaml<'a>, path: &str) -> Option<Located<'a>> {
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
    use crate::remediation::{Cause, CauseType, Replacement, brief};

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
    fn values_under_ref_are_flagged_and_a_description_key_is_edited_like_any_other() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A:\n        Ref: arn:aws:thing\n      Env:\n        Description: arn:aws:other\n";
        let cs = [
            arn("R", "Properties.A.Ref"),
            arn("R", "Properties.Env.Description"),
        ];
        let t = apply(src, &cs).unwrap();
        assert_eq!(t.skipped.len(), 1, "{:?}", t.skipped);
        assert!(t.skipped[0].reason.contains("Ref"));
        assert!(
            t.skipped[0].flag,
            "no edit works in a Ref, the owner decides"
        );
        assert!(
            t.text
                .contains("Description: !Sub \"arn:${AWS::Partition}:other\""),
            "{}",
            t.text
        );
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
        let src = "Resources:\n  R:\n    Type: T\nOutputs:\n  Url:\n    Value: x.amazonaws.com\n";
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

    fn one(src: &str, c: RequiredChange) -> Rewritten {
        let t = apply(src, &[c]).unwrap();
        crate::reader::parse_text(&t.text).unwrap();
        t
    }

    #[test]
    fn a_comment_after_a_quoted_or_tagged_value_stays() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: \"arn:aws:s3:::a\" # c1\n      B: 'arn:aws:s3:::b'   # it's c2\n      C: !Sub \"arn:aws:s3:::${X}\" # c3 \"q\"\n      D: \"say # not a comment arn:aws:\"  # c4\n";
        let cs = ["A", "B", "D"].map(|k| arn("R", &format!("Properties.{k}")));
        let cs = [
            cs[0].clone(),
            cs[1].clone(),
            arn("R", "Properties.C.Fn::Sub"),
            cs[2].clone(),
        ];
        let t = apply(src, &cs).unwrap();
        assert_eq!(t.applied.len(), 4, "{:?}", t.skipped);
        for c in ["# c1", "# it's c2", "# c3 \"q\"", "# c4"] {
            assert!(t.text.contains(c), "{c} in {}", t.text);
        }
        assert!(
            t.text
                .contains("D: !Sub \"say # not a comment arn:${AWS::Partition}:\"  # c4")
        );
        crate::reader::parse_text(&t.text).unwrap();
    }

    fn region(id: &str, path: &str) -> RequiredChange {
        change(id, path, "eu-central-1", REGION)
    }

    #[test]
    fn get_azs_takes_the_empty_string_for_the_region_of_the_stack() {
        let short = "Resources:\n  R:\n    Type: T\n    Properties:\n      Zones: !Select [0, !GetAZs eu-central-1] # keep\n      More: !GetAZs 'eu-central-1'\n      Long:\n        Fn::GetAZs: eu-central-1\n";
        let cs = [
            region("R", "Properties.Zones.Fn::Select[1].Fn::GetAZs"),
            region("R", "Properties.More.Fn::GetAZs"),
            region("R", "Properties.Long.Fn::GetAZs"),
        ];
        let t = apply(short, &cs).unwrap();
        assert_eq!(t.applied.len(), 3, "{:?}", t.skipped);
        assert!(t.text.contains("!GetAZs \"\"]"), "{}", t.text);
        assert!(t.text.contains("More: !GetAZs \"\"\n"), "{}", t.text);
        assert!(t.text.contains("Fn::GetAZs: \"\"\n"), "{}", t.text);
        assert!(!t.text.contains("!Sub"), "{}", t.text);
        crate::reader::parse_text(&t.text).unwrap();
        let json = "{\"Resources\":{\"R\":{\"Type\":\"T\",\"Properties\":{\"Z\":{\"Fn::GetAZs\":\"eu-central-1\"}}}}}";
        let t = one(json, region("R", "Properties.Z.Fn::GetAZs"));
        assert!(t.text.contains("{\"Fn::GetAZs\":\"\"}"), "{}", t.text);
        // Text around the Region is not a Region name: skipped, with a reason.
        let odd =
            "Resources:\n  R:\n    Type: T\n    Properties:\n      Z: !GetAZs x-eu-central-1\n";
        let t = apply(odd, &[region("R", "Properties.Z.Fn::GetAZs")]).unwrap();
        assert_eq!(t.text, odd);
        assert_eq!(t.skipped.len(), 1);
    }

    #[test]
    fn a_short_form_tag_never_gets_a_second_tag() {
        let src = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: !ImportValue arn:aws:thing\n      B: !Base64 arn:aws:thing # keep\n      C: !Length arn:aws:thing\n      D: !ImportValue plain.amazonaws.com.cn\n";
        let cs = [
            arn("R", "Properties.A.Fn::ImportValue"),
            arn("R", "Properties.B.Fn::Base64"),
            arn("R", "Properties.C.Fn::Length"),
            change(
                "R",
                "Properties.D.Fn::ImportValue",
                "amazonaws.com.cn",
                "amazonaws.com",
            ),
        ];
        let t = apply(src, &cs).unwrap();
        assert!(
            t.text
                .contains("A: {\"Fn::ImportValue\": !Sub \"arn:${AWS::Partition}:thing\"}"),
            "{}",
            t.text
        );
        assert!(
            t.text
                .contains("B: {\"Fn::Base64\": !Sub \"arn:${AWS::Partition}:thing\"} # keep"),
            "{}",
            t.text
        );
        assert!(t.text.contains("C: !Length arn:aws:thing"), "{}", t.text);
        assert!(
            t.text.contains("D: !ImportValue \"plain.amazonaws.com\""),
            "{}",
            t.text
        );
        assert_eq!(t.skipped.len(), 1, "{:?}", t.skipped);
        assert!(t.skipped[0].reason.contains("short-form"));
        assert_eq!(t.applied.len(), 3);
        crate::reader::parse_text(&t.text).unwrap();
    }

    #[test]
    fn a_value_that_is_only_the_region_becomes_a_ref() {
        let y = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: eu-central-1 # keep\n      B: !Sub \"eu-central-1\"\n      C: x-eu-central-1\n";
        let cs = ["A", "B", "C"].map(|k| {
            let path = if k == "B" {
                "Properties.B.Fn::Sub".to_string()
            } else {
                format!("Properties.{k}")
            };
            region("R", &path)
        });
        let t = apply(y, &cs).unwrap();
        assert!(t.text.contains("A: !Ref AWS::Region # keep"), "{}", t.text);
        assert!(t.text.contains("B: !Sub \"${AWS::Region}\""), "{}", t.text);
        assert!(
            t.text.contains("C: !Sub \"x-${AWS::Region}\""),
            "{}",
            t.text
        );
        let j = "{\"Resources\":{\"R\":{\"Type\":\"T\",\"Properties\":{\"A\":\"eu-central-1\"}}}}";
        let t = one(j, region("R", "Properties.A"));
        assert!(
            t.text.contains("\"A\":{\"Ref\": \"AWS::Region\"}"),
            "{}",
            t.text
        );
    }

    #[test]
    fn a_sam_code_uri_is_left_for_the_owner_but_a_plain_edit_is_made() {
        let src = "Resources:\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n      CodeUri: s3://b-eu-central-1/k.zip\n      Other: s3://b-eu-central-1/k.zip\n";
        let cs = [
            region("F", "Properties.CodeUri"),
            region("F", "Properties.Other"),
        ];
        let t = apply(src, &cs).unwrap();
        assert!(
            t.text.contains("CodeUri: s3://b-eu-central-1/k.zip"),
            "{}",
            t.text
        );
        assert!(
            t.text
                .contains("Other: !Sub \"s3://b-${AWS::Region}/k.zip\""),
            "{}",
            t.text
        );
        let skipped: Vec<_> = t
            .skipped
            .iter()
            .filter(|s| s.path.ends_with("CodeUri"))
            .collect();
        assert_eq!(skipped.len(), 1, "{:?}", t.skipped);
        assert!(skipped[0].flag && skipped[0].reason.contains("CodeUri"));
        let plain = change("F", "Properties.CodeUri", "-eu-central-1", "-x");
        let t = apply(src, &[plain]).unwrap();
        assert!(t.text.contains("CodeUri: \"s3://b-x/k.zip\""), "{}", t.text);
    }

    #[test]
    fn an_edit_that_breaks_the_template_is_skipped_and_the_others_stay() {
        let text = "Resources:\n  R:\n    Type: T\n    Properties:\n      A: 1\n      B: 2\n";
        let at = |k: &str| text.find(k).unwrap() + 3;
        let good = |start, new: &str| Splice {
            start,
            end: start + 1,
            text: new.into(),
            applied: Vec::new(),
        };
        // A value that opens a flow sequence it never closes cannot parse.
        let bad = Splice {
            start: at("B:"),
            end: at("B:") + 1,
            text: "[".into(),
            applied: Vec::new(),
        };
        let all = write_splices(text, [&good(at("A:"), "9"), &bad]);
        assert!(crate::reader::parse_text(&all).is_err(), "{all}");
        assert!(crate::reader::parse_text(&write_splices(text, [&good(at("A:"), "9")])).is_ok());
        let applied = |path: &str| Applied {
            logical_id: "R".into(),
            path: path.into(),
            before: String::new(),
        };
        let mut out = Rewritten {
            text: String::new(),
            applied: Vec::new(),
            skipped: Vec::new(),
        };
        let ok = Splice {
            applied: vec![applied("Properties.A")],
            ..good(at("A:"), "9")
        };
        let broken = Splice {
            applied: vec![applied("Properties.B")],
            ..bad
        };
        write_parsing(text, vec![ok, broken], &mut out);
        assert_eq!(out.applied.len(), 1);
        assert_eq!(out.applied[0].path, "Properties.A");
        assert_eq!(out.skipped.len(), 1);
        assert_eq!(out.skipped[0].reason, "the edited value does not parse");
        assert!(
            out.text.contains("A: 9") && out.text.contains("B: 2"),
            "{}",
            out.text
        );
    }

    #[test]
    fn a_diff_names_a_relative_path_as_git_does_and_an_absolute_one_as_it_is() {
        let d = diff("./t/a.yaml", "k: 1\nv: x\n", "k: 1\nv: y\n");
        assert_eq!(
            d,
            "--- a/t/a.yaml\n+++ b/t/a.yaml\n@@ -1,2 +1,2 @@\n k: 1\n-v: x\n+v: y\n"
        );
        assert!(diff("/t/a.yaml", "x", "y").starts_with("--- /t/a.yaml\n+++ /t/a.yaml\n"));
        assert!(diff("/t/a.yaml", "x", "y").ends_with("+y\n\\ No newline at end of file\n"));
        assert_eq!(diff("a", "x\n", "x\n"), "");
    }
}
