//! Reads a CloudFormation template (JSON or YAML), a CDK cloud assembly directory, or a
//! Terraform plan (`terraform show -json`) into the [`Template`] model. The format is
//! detected from the input.
//!
//! YAML short-form intrinsics (`!Ref`, `!Sub`, `!GetAtt`, ...) are rewritten to their
//! long JSON form so later stages see a single representation.

mod cdk;
mod terraform;

use std::io::Read;
use std::path::Path;

use saphyr::{LoadableYamlNode, Scalar, Yaml};
use serde_json::{Map, Number, Value};

use crate::error::{Result, ScanError};
use crate::model::{
    DeployEnv, GLOBALS_TYPE, OUTPUT_TYPE, Origin, Resource, SourceFormat, Template,
};

/// Reads a file, a directory, or stdin (`-`). A directory is a cloud assembly, a CDK
/// project with `cdk.out`, or a directory with exactly one template or Terraform plan.
/// `target_region` only phrases the next step when nothing scannable is found.
pub fn read(path: &str, target_region: &str) -> Result<Template> {
    if path == "-" {
        return parse_with_env(&read_stdin()?, None);
    }
    let p = Path::new(path);
    if p.is_dir() {
        return read_dir(p, target_region);
    }
    // The path the user names may be a pipe or device (`/dev/stdin`, `<(...)`); only
    // its size is capped. Paths found inside the input must be regular files.
    let err = |e: &dyn std::fmt::Display| ScanError::Input(format!("{path}: {e}"));
    let file = std::fs::File::open(p).map_err(|e| err(&e))?;
    let text = bounded(file, MAX_INPUT_BYTES).map_err(|e| err(&e))?;
    let mut t = parse_with_env(&text, cdk::env_of(p))?;
    if t.format != SourceFormat::TerraformPlan {
        t.sources.insert(String::new(), path.to_string());
    }
    Ok(t)
}

/// The text of a template or plan file, read as an input that findings name as `path`.
pub(crate) fn parse_file(path: &Path, text: &str) -> Result<Template> {
    let mut t = parse_with_env(text, cdk::env_of(path))?;
    if t.format != SourceFormat::TerraformPlan {
        t.sources.insert(String::new(), path.display().to_string());
    }
    Ok(t)
}

/// A CDK cloud assembly directory.
pub(crate) fn read_assembly(dir: &Path) -> Result<Template> {
    cdk::read_assembly(dir)
}

pub fn read_stdin() -> Result<String> {
    bounded(std::io::stdin(), MAX_INPUT_BYTES).map_err(|e| ScanError::Input(format!("stdin: {e}")))
}

/// A named input or stdin larger than this is refused. CloudFormation takes templates
/// of 1 MB and Terraform plans of real configurations are far smaller.
pub(crate) const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
/// Template extensions tried in a directory; anything else is never read.
const EXTENSIONS: &[&str] = &["json", "yaml", "yml", "template"];
/// Larger files are skipped when looking for a template; also the cap for a manifest.
pub(crate) const MAX_CANDIDATE_BYTES: u64 = 20 * 1024 * 1024;

/// Reads a regular file of at most `max` bytes. A device, FIFO or directory is refused
/// before it is opened, so a `manifest.json` linked to `/dev/zero` or a named pipe can
/// neither exhaust memory nor block the scan.
pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<String> {
    let err = |e: &dyn std::fmt::Display| ScanError::Input(format!("{}: {e}", path.display()));
    if !std::fs::metadata(path).map_err(|e| err(&e))?.is_file() {
        return Err(err(&"not a regular file"));
    }
    let file = std::fs::File::open(path).map_err(|e| err(&e))?;
    bounded(file, max).map_err(|e| err(&e))
}

fn bounded(r: impl Read, max: u64) -> std::result::Result<String, String> {
    let mut bytes = Vec::new();
    r.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err(format!("larger than {} MB", max >> 20));
    }
    String::from_utf8(bytes).map_err(|_| "stream did not contain valid UTF-8".to_string())
}

fn read_dir(dir: &Path, target_region: &str) -> Result<Template> {
    let shown = dir.display();
    if dir.join("manifest.json").is_file() {
        return cdk::read_assembly(dir);
    }
    let out = dir.join("cdk.out");
    if out.join("manifest.json").is_file() {
        return cdk::read_assembly(&out);
    }
    let synth = format!("AWS_REGION={target_region} npx cdk synth");
    if dir.join("cdk.json").is_file() {
        return Err(ScanError::Input(format!(
            "{shown} is a CDK app without a cloud assembly. Run `{synth}` first."
        )));
    }
    let mut found = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| ScanError::Input(format!("{shown}: {e}")))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for f in &entries {
        let ext = f.extension().and_then(|x| x.to_str()).unwrap_or_default();
        if !f.is_file()
            || !EXTENSIONS.contains(&ext)
            || f.metadata().map_or(true, |m| m.len() > MAX_CANDIDATE_BYTES)
        {
            continue;
        }
        if let Ok(text) = read_bounded(f, MAX_CANDIDATE_BYTES)
            && let Ok(t) = parse_with_env(&text, cdk::env_of(f))
        {
            found.push((f.clone(), t));
        }
    }
    match found.len() {
        1 => {
            let (f, mut t) = found.pop().expect("one");
            t.sources.insert(String::new(), f.display().to_string());
            Ok(t)
        }
        0 if entries
            .iter()
            .any(|f| f.extension().is_some_and(|x| x == "tf")) =>
        {
            Err(ScanError::Input(format!(
                "{shown} holds Terraform configuration but no plan. In {shown}, run `{}` with the provider set to {target_region}, then pass the file it prints.",
                crate::discover::tf_plan("plan")
            )))
        }
        0 => Err(ScanError::Input(format!(
            "no CloudFormation template, CDK cloud assembly or Terraform plan in {shown}. For a CDK app run `{synth}` first."
        ))),
        _ => Err(ScanError::Input(format!(
            "several templates in {shown}: {}. Pass one of them.",
            found
                .iter()
                .filter_map(|(f, _)| f.file_name()?.to_str().map(str::to_string))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Parses input text. JSON is tried first, then YAML.
pub fn parse_text(text: &str) -> Result<Template> {
    parse_with_env(text, None)
}

fn parse_with_env(text: &str, env: Option<DeployEnv>) -> Result<Template> {
    let doc = match serde_json::from_str::<Value>(text) {
        Ok(v) if terraform::is_plan(&v) => return terraform::from_value(&v),
        Ok(v) => v,
        Err(_) => yaml_document(text)?,
    };
    from_value(&doc, env)
}

fn yaml_document(text: &str) -> Result<Value> {
    // CloudFormation accepts flow collections (`{ ... }`, `[ ... ]`) and quoted scalars
    // whose continuation lines are not indented past the line that opens them; YAML does
    // not. Such input is read again with those lines indented. Input that parses as is
    // takes the first path.
    let docs = match load(text)? {
        Ok(docs) => docs,
        Err(e) => match loosen(text).as_deref().map(load) {
            Some(Ok(Ok(docs))) => docs,
            Some(Err(rejected)) => return Err(rejected),
            _ => return Err(ScanError::Input(format!("not valid JSON or YAML: {e}"))),
        },
    };
    let first = docs
        .into_iter()
        .next()
        .ok_or_else(|| ScanError::Input("empty template".into()))?;
    yaml_to_json(&first, 0)
}

/// Nesting deeper than this is refused, about the limit serde_json applies to JSON.
const MAX_YAML_DEPTH: usize = 128;

/// Loads YAML after one pass over the parser events, which refuses aliases and deep
/// nesting before the loader expands or recurses into anything. The loader copies an
/// anchor for every alias, so a large scalar aliased many times exhausts memory, and
/// CloudFormation does not accept aliases. The inner error is the YAML syntax error.
fn load(text: &str) -> Result<std::result::Result<Vec<Yaml<'static>>, String>> {
    use saphyr_parser::Event;
    let mut depth = 0usize;
    for event in saphyr_parser::Parser::new_from_str(text) {
        // A syntax error is the loader's to report.
        let Ok((event, _)) = event else { break };
        match event {
            Event::Alias(_) => {
                return Err(ScanError::Input(
                    "YAML aliases are not supported in CloudFormation".into(),
                ));
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                depth += 1;
                if depth > MAX_YAML_DEPTH {
                    return Err(too_deep());
                }
            }
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(Yaml::load_from_str(text).map_err(|e| e.to_string()))
}

fn too_deep() -> ScanError {
    ScanError::Input(format!("nested deeper than {MAX_YAML_DEPTH} levels"))
}

/// Indents the continuation lines of multi-line flow collections past the line that
/// opens them, or `None` when nothing needs it. Only spaces are inserted, so line numbers
/// stay; block scalars and quoted strings are left as they are.
pub(crate) fn indent_flow_continuations(text: &str) -> Option<String> {
    let indent = |l: &str| l.len() - l.trim_start_matches(' ').len();
    let (mut out, mut changed) = (String::with_capacity(text.len() + 256), false);
    let mut depth = 0usize;
    // Indentation of the line that opened the outermost open collection.
    let mut opener = 0usize;
    // Indentation of a block scalar's header line while inside the scalar.
    let mut scalar: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        if let Some(h) = scalar {
            if body.trim().is_empty() || indent(body) > h {
                out.push_str(line);
                continue;
            }
            scalar = None;
        }
        let mut line_out = line.to_string();
        if depth > 0 && !body.trim().is_empty() && indent(body) <= opener {
            line_out.insert_str(0, &" ".repeat(opener + 2 - indent(body)));
            changed = true;
        }
        let start_depth = depth;
        let (mut quote, mut prev) = (None::<char>, ' ');
        let chars: Vec<char> = body.chars().collect();
        let (mut i, mut code_end) = (0, chars.len());
        while i < chars.len() {
            let c = chars[i];
            match quote {
                Some('"') if c == '\\' => i += 1,
                Some('"') if c == '"' => quote = None,
                Some('\'') if c == '\'' && chars.get(i + 1) == Some(&'\'') => i += 1,
                Some('\'') if c == '\'' => quote = None,
                Some(_) => {}
                None if c == '#' && prev.is_whitespace() => {
                    code_end = i;
                    break;
                }
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c == '{' || c == '[' => depth += 1,
                None if c == '}' || c == ']' => depth = depth.saturating_sub(1),
                None => {}
            }
            prev = c;
            i += 1;
        }
        if start_depth == 0 && depth > 0 {
            opener = indent(body);
        }
        // A block scalar header outside flow context: `key: |`, `key: >-` and the like.
        // A trailing comment is not part of the header.
        let code: String = chars[..code_end].iter().collect();
        let t = code.trim_end();
        if depth == 0
            && t.rsplit(' ')
                .next()
                .is_some_and(|w| w.starts_with(['|', '>']) && w.len() <= 3)
        {
            scalar = Some(indent(body));
        }
        out.push_str(&line_out);
        // Padding repeats the opener's indentation on every continuation line; real
        // templates grow by a few percent, crafted ones by orders of magnitude.
        if out.len() > 2 * text.len() + (1 << 20) {
            return None;
        }
    }
    changed.then_some(out)
}

/// Indents the continuation lines of quoted scalars that span lines and close at their
/// key's indentation, as CloudFormation accepts them, or `None` when nothing needs it
/// or the text holds a multi-line quote of another shape. Only a quote that starts the
/// value of a `key: `, after an optional anchor or tag, is carried over line ends, and
/// its line of closing holds nothing after the quote but spaces or a comment. Only
/// spaces are inserted, so line numbers stay, and a quoted scalar folds the leading
/// spaces of its continuation lines away, so its value stays. The numbers of the
/// indented lines, counted from 1, come with the text.
pub(crate) fn indent_quote_continuations(text: &str) -> Option<(String, Vec<usize>)> {
    let indent = |l: &str| l.len() - l.trim_start_matches(' ').len();
    let mut out = String::with_capacity(text.len() + 256);
    let mut padded = Vec::new();
    // Indentation of a block scalar's header line while inside the scalar.
    let mut scalar: Option<usize> = None;
    // The open quote and the least indentation of its continuation lines.
    let mut open: Option<(char, usize)> = None;
    for (n, line) in text.split_inclusive('\n').enumerate() {
        let body = line.trim_end_matches(['\n', '\r']);
        if let Some((q, min)) = open {
            let mut line_out = line.to_string();
            if !body.trim().is_empty() && indent(body) < min {
                line_out.insert_str(0, &" ".repeat(min - indent(body)));
                padded.push(n + 1);
            }
            if let Some(end) = quote_end(body, q) {
                if !nothing_follows(&body[end..]) {
                    return None;
                }
                open = None;
            }
            out.push_str(&line_out);
        } else {
            if let Some(h) = scalar {
                if body.trim().is_empty() || indent(body) > h {
                    out.push_str(line);
                    continue;
                }
                scalar = None;
            }
            out.push_str(line);
            // A block scalar header, whatever its key: the last word before any comment.
            let code = body
                .find(" #")
                .or_else(|| body.find("\t#"))
                .map_or(body, |e| &body[..e]);
            if code
                .trim_end()
                .rsplit([' ', '\t'])
                .next()
                .is_some_and(|w| w.starts_with(['|', '>']) && w.len() <= 3)
            {
                scalar = Some(indent(body));
                continue;
            }
            let Some((key_col, keyed, v)) = value_start(body) else {
                continue;
            };
            let value = &body[v..];
            if let Some(q @ ('\'' | '"')) = value.chars().next()
                && quote_end(&value[1..], q).is_none()
            {
                if !keyed {
                    return None;
                }
                open = Some((q, key_col + 2));
            }
        }
        // Real templates grow by a few percent, crafted ones by orders of magnitude.
        if out.len() > 2 * text.len() + (1 << 20) {
            return None;
        }
    }
    (!padded.is_empty() && open.is_none()).then_some((out, padded))
}

/// Where a line's value starts: the column of its key after any `- ` of sequence
/// items, whether a `key: ` precedes the value, and the byte offset of the value after
/// any anchor and tag. `None` for a blank or comment line.
fn value_start(body: &str) -> Option<(usize, bool, usize)> {
    let skip = |s: &str, i: usize| i + s[i..].len() - s[i..].trim_start_matches([' ', '\t']).len();
    let mut k = skip(body, 0);
    while body[k..].starts_with("- ") {
        k = skip(body, k + 2);
    }
    if body[k..].is_empty() || body[k..].starts_with('#') {
        return None;
    }
    let rest = &body[k..];
    // A plain key of CloudFormation's kind, or a quoted key.
    let key_len = match rest.chars().next() {
        Some(q @ ('\'' | '"')) => quote_end(&rest[1..], q).map(|e| e + 1),
        _ => rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || "_.:/-".contains(c)))
            .map(|e| rest[..e].trim_end_matches(':').len()),
    };
    let (keyed, mut v) = match key_len {
        Some(n)
            if n > 0 && rest[n..].starts_with(':') && rest[n + 1..].starts_with([' ', '\t']) =>
        {
            (true, skip(body, k + n + 1))
        }
        _ => (false, k),
    };
    while body[v..].starts_with(['!', '&']) {
        let end = body[v..].find([' ', '\t']).map_or(body.len(), |e| v + e);
        v = skip(body, end);
    }
    Some((k, keyed, v))
}

/// The byte offset just past the quote `q` that closes a quoted scalar in `s`, which
/// starts inside the scalar.
fn quote_end(s: &str, q: char) -> Option<usize> {
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match c {
            '\\' if q == '"' => {
                it.next();
            }
            '\'' if q == '\'' && it.peek().is_some_and(|&(_, n)| n == '\'') => {
                it.next();
            }
            c if c == q => return Some(i + c.len_utf8()),
            _ => {}
        }
    }
    None
}

/// Whether `rest`, the text after a token, holds only spaces and tabs or a comment.
fn nothing_follows(rest: &str) -> bool {
    let t = rest.trim_start_matches([' ', '\t']);
    t.is_empty() || (t.starts_with('#') && t.len() < rest.len())
}

/// Template text that strict YAML rejects, indented the way CloudFormation reads it, or
/// `None` when no reading parses. Flow continuations are tried first, as earlier
/// versions read them; only when that does not parse are quoted scalars carried over
/// line ends, alone and then together with flow continuations. Such a reading counts
/// only when the parser finds every line it indented inside a quoted scalar that
/// started on an earlier line, so no other value takes in the inserted spaces.
pub(crate) fn loosen(text: &str) -> Option<String> {
    use saphyr_parser::{Event, Parser, ScalarStyle};
    let parses = |t: &String| Parser::new_from_str(t).all(|e| e.is_ok());
    if let Some(t) = indent_flow_continuations(text).filter(parses) {
        return Some(t);
    }
    // The parser also ends a line at a lone carriage return, the line count here does not.
    if text.replace("\r\n", "").contains('\r') {
        return None;
    }
    let (quoted, padded) = indent_quote_continuations(text)?;
    let only_quotes_padded = |t: &String| {
        let mut spans = Vec::new();
        for event in Parser::new_from_str(t) {
            match event {
                Err(_) => return false,
                Ok((
                    Event::Scalar(_, ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted, ..),
                    span,
                )) => {
                    spans.push((span.start.line(), span.end.line()));
                }
                Ok(_) => {}
            }
        }
        padded
            .iter()
            .all(|&l| spans.iter().any(|&(s, e)| s < l && l <= e))
    };
    let both = indent_flow_continuations(&quoted);
    [Some(quoted), both]
        .into_iter()
        .flatten()
        .find(only_quotes_padded)
}

/// `depth` counts collections; the event pass already bounds it, this keeps the
/// recursion bounded on its own.
fn yaml_to_json(node: &Yaml, depth: usize) -> Result<Value> {
    if matches!(node, Yaml::Sequence(_) | Yaml::Mapping(_)) && depth >= MAX_YAML_DEPTH {
        return Err(too_deep());
    }
    Ok(match node {
        Yaml::Value(s) => scalar(s),
        Yaml::Representation(raw, _, _) => Value::String(raw.to_string()),
        Yaml::Sequence(seq) => Value::Array(
            seq.iter()
                .map(|x| yaml_to_json(x, depth + 1))
                .collect::<Result<_>>()?,
        ),
        Yaml::Mapping(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key = match k {
                    Yaml::Value(s) => scalar_key(s),
                    Yaml::Representation(raw, _, _) => raw.to_string(),
                    _ => return Err(ScanError::Input("unsupported complex mapping key".into())),
                };
                out.insert(key, yaml_to_json(v, depth + 1)?);
            }
            Value::Object(out)
        }
        Yaml::Tagged(tag, inner) => {
            if tag.handle != "!" {
                return yaml_to_json(inner, depth);
            }
            short_form(&tag.suffix, yaml_to_json(inner, depth)?)
        }
        // `load` refuses aliases before the loader sees them, and the loader resolves
        // any it gets, so no alias node is left.
        Yaml::Alias(_) | Yaml::BadValue => {
            return Err(ScanError::Input("invalid YAML value".into()));
        }
    })
}

/// Rewrites a CloudFormation short-form tag to its long form.
fn short_form(suffix: &str, inner: Value) -> Value {
    let (key, value) = match suffix {
        "Ref" | "Condition" => (suffix.to_string(), inner),
        "GetAtt" => {
            let v = match inner {
                Value::String(s) => match s.split_once('.') {
                    Some((res, attr)) => Value::Array(vec![res.into(), attr.into()]),
                    None => Value::String(s),
                },
                other => other,
            };
            ("Fn::GetAtt".to_string(), v)
        }
        other => (format!("Fn::{other}"), inner),
    };
    let mut m = Map::new();
    m.insert(key, value);
    Value::Object(m)
}

fn scalar(s: &Scalar) -> Value {
    match s {
        Scalar::Null => Value::Null,
        Scalar::Boolean(b) => Value::Bool(*b),
        Scalar::Integer(i) => Value::Number((*i).into()),
        Scalar::FloatingPoint(f) => {
            Number::from_f64(f.into_inner()).map_or(Value::Null, Value::Number)
        }
        Scalar::String(s) => Value::String(s.to_string()),
    }
}

fn scalar_key(s: &Scalar) -> String {
    match scalar(s) {
        Value::String(s) => s,
        other => other.to_string(),
    }
}

/// Transforms that are macros. `AWS::LanguageExtensions` is expanded here and SAM
/// types are not property-checked, so neither hides anything.
fn macros(transform: Option<&Value>) -> Vec<String> {
    let names: Vec<&Value> = match transform {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v) => vec![v],
        None => vec![],
    };
    names
        .into_iter()
        .map(|v| match v {
            Value::String(s) => s.clone(),
            // `{"Name": "AWS::Include", ...}` and other object forms.
            v => v["Name"].as_str().unwrap_or("unknown").to_string(),
        })
        .filter(|n| n != "AWS::LanguageExtensions" && !n.starts_with("AWS::Serverless-"))
        .collect()
}

/// Parameters that resolve an AWS public SSM parameter, such as the latest AMI.
fn ssm_defaults(params: Option<&Value>) -> std::collections::BTreeMap<String, String> {
    params
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, p)| {
            p["Type"]
                .as_str()
                .is_some_and(|t| t.starts_with("AWS::SSM::Parameter::Value<"))
        })
        .filter_map(|(name, p)| {
            let d = p["Default"].as_str()?;
            d.starts_with("/aws/service/")
                .then(|| (format!("Parameters/{name}"), d.to_string()))
        })
        .collect()
}

fn from_value(doc: &Value, env: Option<DeployEnv>) -> Result<Template> {
    let resources = doc
        .get("Resources")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ScanError::Input(
                "neither a CloudFormation template (no Resources) nor a Terraform plan".into(),
            )
        })?;
    let mut flat = Map::new();
    expand_for_each(resources, &mut flat, &mut Budget::default())?;
    let sam = crate::sam::is_sam(doc.get("Transform"));
    let mut template = Template {
        macros: macros(doc.get("Transform")),
        ssm_defaults: ssm_defaults(doc.get("Parameters")),
        sam,
        ..Template::default()
    };
    for (id, body) in flat {
        let resource_type = match body.get("Type") {
            Some(Value::String(t)) => t.clone(),
            Some(_) => {
                return Err(ScanError::Input(format!(
                    "resource {id}: Type is not a string; package the template first if it uses modules"
                )));
            }
            None => return Err(ScanError::Input(format!("resource {id} has no Type"))),
        };
        let depends: Vec<String> = match body.get("DependsOn") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => Vec::new(),
        };
        if !depends.is_empty() {
            template.depends_on.insert(id.clone(), depends);
        }
        // `Fn::Transform` in the properties runs a macro on them.
        if let Some(t) = body["Properties"].get("Fn::Transform") {
            template.macros.extend(macros(Some(t)));
            template.macros.sort();
            template.macros.dedup();
        }
        let properties = body.get("Properties").cloned().unwrap_or(Value::Null);
        // Globals reach the checks of the deployed resource; literals are reported
        // where the template writes them, so the raw properties stay as they are.
        let deployed = sam.then(|| {
            let mut merged = properties.clone();
            crate::sam::merge_globals(&resource_type, &mut merged, doc.get("Globals"));
            crate::sam::deployed(&resource_type, &merged)
        });
        let deployed = deployed.flatten();
        template.resources.insert(
            id.clone(),
            Resource {
                logical_id: id,
                resource_type,
                properties,
                origin: Origin::Cfn,
                env: env.clone(),
                cdk_path: body["Metadata"]["aws:cdk:path"].as_str().map(String::from),
                deployed,
            },
        );
    }
    // SAM Globals are scanned for hardcoded values where they are written.
    for (section, g) in doc
        .get("Globals")
        .filter(|_| sam)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let id = format!("{GLOBALS_TYPE}/{section}");
        template.outputs.insert(
            id.clone(),
            Resource {
                logical_id: id,
                resource_type: GLOBALS_TYPE.into(),
                properties: g.clone(),
                origin: Origin::Cfn,
                env: env.clone(),
                cdk_path: None,
                deployed: None,
            },
        );
    }
    // Output values are scanned for hardcoded values only: an exported ARN is
    // imported elsewhere, so a wrong partition there breaks the consumer.
    for (name, o) in doc
        .get("Outputs")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let id = format!("Outputs/{name}");
        if let Some(export) = o["Export"]["Name"].as_str() {
            template.exports.insert(export.to_string(), id.clone());
        }
        template.outputs.insert(
            id.clone(),
            Resource {
                logical_id: id,
                resource_type: OUTPUT_TYPE.into(),
                properties: o.get("Value").cloned().unwrap_or(Value::Null),
                origin: Origin::Cfn,
                env: env.clone(),
                cdk_path: None,
                deployed: None,
            },
        );
    }
    Ok(template)
}

/// Expanded resources per template. CloudFormation allows 500 resources per template,
/// so only crafted nesting reaches this; it would otherwise grow exponentially with the
/// depth of nested loops.
const MAX_FOR_EACH: usize = 10_000;
/// Loop items per template, which cost work even when a body adds no resource.
const MAX_FOR_EACH_ITEMS: usize = 10 * MAX_FOR_EACH;
/// Rough bytes of expanded template, so a large body repeated by a loop is bounded too.
const MAX_FOR_EACH_BYTES: usize = 256 << 20;

/// What `Fn::ForEach` expansion has produced so far.
#[derive(Default)]
struct Budget {
    resources: usize,
    items: usize,
    bytes: usize,
}

impl Budget {
    fn spend(&mut self, id: &str, resources: usize, bytes: usize) -> Result<()> {
        self.resources += resources;
        self.items += 1;
        self.bytes += bytes;
        if self.resources > MAX_FOR_EACH
            || self.items > MAX_FOR_EACH_ITEMS
            || self.bytes > MAX_FOR_EACH_BYTES
        {
            return Err(ScanError::Input(format!(
                "{id}: Fn::ForEach expands to more than {MAX_FOR_EACH} resources, {MAX_FOR_EACH_ITEMS} items or {} MB",
                MAX_FOR_EACH_BYTES >> 20
            )));
        }
        Ok(())
    }
}

/// Expands `Fn::ForEach` (the `AWS::LanguageExtensions` transform). A literal collection
/// is expanded per item; one given by a parameter keeps the unexpanded template once,
/// which still has the resource types.
fn expand_for_each(
    resources: &Map<String, Value>,
    out: &mut Map<String, Value>,
    budget: &mut Budget,
) -> Result<()> {
    for (id, body) in resources {
        if !id.starts_with("Fn::ForEach::") {
            out.insert(id.clone(), body.clone());
            continue;
        }
        let bad = || ScanError::Input(format!("{id}: expected [identifier, collection, template]"));
        let (Some(ident), Some(collection), Some(inner)) = (
            body.get(0).and_then(Value::as_str),
            body.get(1),
            body.get(2).and_then(Value::as_object),
        ) else {
            return Err(bad());
        };
        let items: Vec<&str> = match collection.as_array() {
            Some(a) => a.iter().filter_map(Value::as_str).collect(),
            None => Vec::new(),
        };
        if items.is_empty() {
            expand_for_each(inner, out, budget)?;
            continue;
        }
        for item in items {
            let mut expanded = Map::new();
            let mut bytes = 0;
            for (k, v) in inner {
                expanded.insert(
                    substitute(k, ident, item),
                    substitute_all(v, ident, item, &mut bytes),
                );
            }
            let added = expanded
                .keys()
                .filter(|k| !k.starts_with("Fn::ForEach::"))
                .count();
            budget.spend(id, added, bytes)?;
            expand_for_each(&expanded, out, budget)?;
        }
    }
    Ok(())
}

/// `${Id}` becomes the item, `&{Id}` the item without non-alphanumeric characters.
fn substitute(s: &str, ident: &str, item: &str) -> String {
    let clean: String = item.chars().filter(char::is_ascii_alphanumeric).collect();
    s.replace(&format!("${{{ident}}}"), item)
        .replace(&format!("&{{{ident}}}"), &clean)
}

/// Adds the rough size of the copy to `bytes`.
fn substitute_all(v: &Value, ident: &str, item: &str, bytes: &mut usize) -> Value {
    // A node's own cost, about what a `Value` takes.
    *bytes += 32;
    match v {
        Value::String(s) => {
            let s = substitute(s, ident, item);
            *bytes += s.len();
            Value::String(s)
        }
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| substitute_all(x, ident, item, bytes))
                .collect(),
        ),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| {
                    let k = substitute(k, ident, item);
                    *bytes += k.len();
                    (k, substitute_all(x, ident, item, bytes))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_collections_indented_as_cloudformation_accepts() {
        let text = "Resources:\n  T:\n    Type: AWS::SNS::Topic\n    Properties:\n      Tags: [{\n      Key: a, Value: \"x {y}\"\n      }]\n      TopicName: t\n";
        assert!(Yaml::load_from_str(text).is_err(), "strict YAML rejects it");
        let t = parse_text(text).unwrap();
        let p = &t.resources["T"].properties;
        assert_eq!(p["Tags"][0]["Value"], "x {y}");
        assert_eq!(p["TopicName"], "t");
        // Valid input is left alone, a block scalar with braces is not a collection.
        assert!(indent_flow_continuations("a: |\n  {\nb: 1\n").is_none());
        assert!(indent_flow_continuations("a: | # note\n  {\nb: 1\n").is_none());
        assert!(indent_flow_continuations("a: >- # {\n  x {\nb: 1\n").is_none());
        assert!(parse_text("Resources:\n  T:\n    Type: X\n    Properties: [\n").is_err());
    }

    /// A quoted scalar over several lines that closes at the key's indentation, as in
    /// AWS sample templates with an inline policy document.
    #[test]
    fn quoted_scalars_indented_as_cloudformation_accepts() {
        let text = "Resources:\n  R:\n    Type: AWS::IAM::Role\n    Properties:\n      Policies:\n        - PolicyName: p\n          PolicyDocument: !Sub '{\n              \"Statement\": [ {\"Resource\": \"${B}\"} ]\n          }'\n        - PolicyName: q\n          PolicyDocument: \"{\n          \\\"x\\\": 1\n          }\"\n";
        assert!(Yaml::load_from_str(text).is_err(), "strict YAML rejects it");
        let t = parse_text(text).unwrap();
        let p = &t.resources["R"].properties["Policies"];
        assert_eq!(
            p[0]["PolicyDocument"]["Fn::Sub"],
            "{ \"Statement\": [ {\"Resource\": \"${B}\"} ] }"
        );
        assert_eq!(p[1]["PolicyDocument"], "{ \"x\": 1 }");
        assert_eq!(p[1]["PolicyName"], "q");
    }

    /// A quote inside a plain scalar opens nothing, so the lines after it keep their
    /// structure when the pre-pass runs for a flow continuation elsewhere.
    #[test]
    fn quotes_inside_plain_scalars_are_ordinary_characters() {
        let text = "Resources:\n  T:\n    Type: X\n    Properties:\n      Tags: [{\n      Key: a, Value: b\n      }]\n      L:\n        - it's\n        - b\n        - c'd\n      D: it's a test\n      H: 5\"\n      N: rock 'n roll\n      U: a:b'c\n      Q: [a, 'b c', \"d\"]\n      M:\n        - rock\n          'n roll\n        - b\n        - c'd\n      E: music of the\n        '90s and more\n      K:\n        - k: v\n          'q': w\n      B:\n        - a:\u{a0}'b\n        - c\n        - d'e\n      C: Note:\u{a0}'quoted\n      T:\t|\n        # note\n        'x\n      Z: 1\n";
        assert!(Yaml::load_from_str(text).is_err(), "strict YAML rejects it");
        let t = parse_text(text).unwrap();
        let p = &t.resources["T"].properties;
        assert_eq!(p["L"], json!(["it's", "b", "c'd"]));
        assert_eq!(p["D"], "it's a test");
        assert_eq!(p["H"], "5\"");
        assert_eq!(p["N"], "rock 'n roll");
        assert_eq!(p["U"], "a:b'c");
        assert_eq!(p["Q"], json!(["a", "b c", "d"]));
        assert_eq!(p["Tags"][0]["Value"], "b");
        // A plain scalar continued on a line that starts with a quote.
        assert_eq!(p["M"], json!(["rock 'n roll", "b", "c'd"]));
        assert_eq!(p["E"], "music of the '90s and more");
        assert_eq!(p["K"], json!([{"k": "v", "q": "w"}]));
        // A no-break space is part of a plain scalar, not a separator.
        assert_eq!(p["B"], json!(["a:\u{a0}'b", "c", "d'e"]));
        assert_eq!(p["C"], "Note:\u{a0}'quoted");
        // A tab before a block scalar indicator still starts a block scalar.
        assert_eq!(p["T"], "# note\n'x\n");
        assert_eq!(p["Z"], 1);
    }
    /// Plain scalars over several lines whose next line starts with a quote, next to a
    /// flow continuation: read with flow continuations alone, as before.
    #[test]
    fn plain_scalars_continued_with_a_quote_keep_their_values() {
        let text = "Resources:\n  T:\n    Type: X\n    Properties:\n      Tags: [{\n      Key: a, Value: b\n      }]\n      L:\n        - see runbook [1]\n          'n roll\n        - x\n        - c'd\n      M:\n        -\n          rock\n          'n roll\n        - y\n";
        assert!(Yaml::load_from_str(text).is_err(), "strict YAML rejects it");
        let t = parse_text(text).unwrap();
        let p = &t.resources["T"].properties;
        assert_eq!(p["L"], json!(["see runbook [1] 'n roll", "x", "c'd"]));
        assert_eq!(p["M"], json!(["rock 'n roll", "y"]));
    }

    /// A quote carried over line ends opens right after `key: ` and closes with nothing
    /// after it; any other multi-line quote leaves the YAML error as it is.
    #[test]
    fn only_quotes_that_start_a_keyed_value_are_carried_over_lines() {
        let head = "Resources:\n  T:\n    Type: X\n    Properties:\n";
        for body in [
            "      D: 'a\n      b' c\n",
            "      D: 'a\n      b'x\n",
            "      L:\n        - 'a\n        b'\n      E: 'c\n      d'\n",
            "      D: 'a\n      b\n",
        ] {
            let text = format!("{head}{body}");
            assert!(Yaml::load_from_str(&text).is_err(), "{body}");
            assert!(indent_quote_continuations(&text).is_none(), "{body}");
            assert!(parse_text(&text).is_err(), "{body}");
        }
        // A lone carriage return ends a line for the parser but not for the line count.
        let text = format!("{head}      D: 'a\r      b'\n      E: 'c\n      d'\n");
        assert!(loosen(&text).is_none());
        let text = format!("{head}      D: !Sub \"a\n      b\" # c\n      E: 'c''\n      d'\n");
        let t = parse_text(&text).unwrap();
        assert_eq!(t.resources["T"].properties["D"]["Fn::Sub"], "a b");
        assert_eq!(t.resources["T"].properties["E"], "c' d");
    }

    /// A block scalar under any header keeps its text when quotes elsewhere are carried
    /// over lines, and a quote inside it opens nothing.
    #[test]
    fn block_scalars_keep_their_text_when_quotes_are_carried() {
        let text = "Resources:\n  T:\n    Type: X\n    Properties:\n      Input.$: |\n        Note: 'Restart\n        the operators'\n      My Key: &a |\n        Note: 'x\n        y'\n      Größe: >-\n        Note: 'z\n      S: |  # c\n        Note: 's\n      E: 1\n      P: 'a\n      b'\n";
        assert!(Yaml::load_from_str(text).is_err(), "strict YAML rejects it");
        let t = parse_text(text).unwrap();
        let p = &t.resources["T"].properties;
        assert_eq!(p["Input.$"], "Note: 'Restart\nthe operators'\n");
        assert_eq!(p["My Key"], "Note: 'x\ny'\n");
        assert_eq!(p["Größe"], "Note: 'z");
        assert_eq!(p["S"], "Note: 's\n");
        assert_eq!(p["E"], 1);
        assert_eq!(p["P"], "a b");
    }

    use serde_json::json;

    #[test]
    fn reads_the_cdk_construct_path() {
        let t = parse_text(
            r#"{"Resources":{"B":{"Type":"AWS::S3::Bucket","Metadata":{"aws:cdk:path":"App/Data/Bucket/Resource"}},"C":{"Type":"AWS::S3::Bucket"}}}"#,
        )
        .unwrap();
        assert_eq!(
            t.resources["B"].cdk_path.as_deref(),
            Some("App/Data/Bucket/Resource")
        );
        assert!(t.resources["C"].cdk_path.is_none());
    }

    #[test]
    fn a_single_template_with_cdk_metadata_is_cloudformation_input() {
        let t = parse_text(
            r#"{"Resources":{"B":{"Type":"AWS::S3::Bucket","Metadata":{"aws:cdk:path":"App/Data/Bucket/Resource"}}}}"#,
        )
        .unwrap();
        assert_eq!(t.kind(), crate::model::InputKind::Cloudformation);
    }

    #[test]
    fn parses_json() {
        let t = parse_text(
            r#"{"Resources":{"B":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":"x"}}}}"#,
        )
        .unwrap();
        let r = &t.resources["B"];
        assert_eq!(r.resource_type, "AWS::S3::Bucket");
        assert_eq!(r.properties, json!({"BucketName": "x"}));
    }

    #[test]
    fn parses_yaml_short_form_intrinsics() {
        let yaml = r#"
Resources:
  Fn:
    Type: AWS::Lambda::Function
    Properties:
      Role: !GetAtt Role.Arn
      Name: !Ref Prefix
      Arn: !Sub "arn:${AWS::Partition}:s3:::b"
      List: !Join [",", [a, b]]
      Port: 443
"#;
        let t = parse_text(yaml).unwrap();
        let p = &t.resources["Fn"].properties;
        assert_eq!(p["Role"], json!({"Fn::GetAtt": ["Role", "Arn"]}));
        assert_eq!(p["Name"], json!({"Ref": "Prefix"}));
        assert_eq!(p["Arn"], json!({"Fn::Sub": "arn:${AWS::Partition}:s3:::b"}));
        assert_eq!(p["List"], json!({"Fn::Join": [",", ["a", "b"]]}));
        assert_eq!(p["Port"], json!(443));
    }

    #[test]
    fn rejects_malformed_input() {
        let err = parse_text("{not: [valid").unwrap_err();
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn macros_exclude_sam_and_language_extensions() {
        let m = |transform: &str| {
            parse_text(&format!(
                r#"{{"Transform":{transform},"Resources":{{"B":{{"Type":"AWS::S3::Bucket"}}}}}}"#
            ))
            .unwrap()
            .macros
        };
        assert!(m(r#""AWS::Serverless-2016-10-31""#).is_empty());
        assert!(m(r#"["AWS::LanguageExtensions","AWS::Serverless-2016-10-31"]"#).is_empty());
        assert_eq!(m(r#""ExecutionRoleBuilder""#), ["ExecutionRoleBuilder"]);
        assert_eq!(
            m(r#"[{"Name":"AWS::Include","Parameters":{}}]"#),
            ["AWS::Include"]
        );
        let inline = parse_text(
            r#"{"Resources":{"B":{"Type":"AWS::S3::Bucket","Properties":{"Fn::Transform":{"Name":"Tags"}}}}}"#,
        )
        .unwrap();
        assert_eq!(inline.macros, ["Tags"]);
    }

    #[test]
    fn public_ssm_parameter_defaults() {
        let t = parse_text(
            r#"{"Parameters":{
                "Ami":{"Type":"AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>","Default":"/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64"},
                "Own":{"Type":"AWS::SSM::Parameter::Value<String>","Default":"/my/app/x"},
                "Plain":{"Type":"String","Default":"/aws/service/x"}},
              "Resources":{"B":{"Type":"AWS::S3::Bucket"}}}"#,
        )
        .unwrap();
        assert_eq!(
            t.ssm_defaults.into_iter().collect::<Vec<_>>(),
            [(
                "Parameters/Ami".to_string(),
                "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64".to_string()
            )]
        );
    }

    #[test]
    fn expands_for_each() {
        let t = parse_text(
            r#"{"Transform":"AWS::LanguageExtensions","Resources":{
            "Fn::ForEach::Tables":["Name",["Points","Score-v2"],
              {"${Name}Table":{"Type":"AWS::DynamoDB::Table","Properties":{"TableName":"&{Name}"}}}],
            "Fn::ForEach::Queues":["Q",{"Ref":"Names"},
              {"${Q}Queue":{"Type":"AWS::SQS::Queue"}}]}}"#,
        )
        .unwrap();
        let ids: Vec<_> = t.resources.keys().cloned().collect();
        assert_eq!(ids, ["${Q}Queue", "PointsTable", "Score-v2Table"]);
        assert_eq!(
            t.resources["Score-v2Table"].properties["TableName"],
            "Scorev2"
        );
    }

    #[test]
    fn unpackaged_module_type_is_explained() {
        let err = parse_text("Resources:\n  M:\n    Type: !Rain::Module ./m.yml\n").unwrap_err();
        assert!(err.to_string().contains("package the template"), "{err}");
    }

    #[test]
    fn rejects_template_without_resources() {
        assert_eq!(
            parse_text(r#"{"Parameters":{}}"#).unwrap_err().exit_code(),
            1
        );
    }

    fn scratch(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("preflight-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (f, body) in files {
            std::fs::write(dir.join(f), body).unwrap();
        }
        dir
    }

    #[test]
    fn a_directory_finds_its_input_or_says_what_to_run() {
        const T: &str = r#"{"Resources":{"B":{"Type":"AWS::S3::Bucket"}}}"#;
        let one = scratch("one", &[("stack.yaml", T), ("package.json", "{}")]);
        let t = read(one.to_str().unwrap(), "eusc-de-east-1").unwrap();
        assert_eq!(t.resources.len(), 1);
        let two = scratch("two", &[("a.json", T), ("b.json", T)]);
        let e = read(two.to_str().unwrap(), "eusc-de-east-1").unwrap_err();
        assert!(e.to_string().contains("a.json, b.json"), "{e}");
        let cdk = scratch("cdk", &[("cdk.json", "{}")]);
        let e = read(cdk.to_str().unwrap(), "eusc-de-east-1").unwrap_err();
        assert!(
            e.to_string()
                .contains("AWS_REGION=eusc-de-east-1 npx cdk synth"),
            "{e}"
        );
        let tf = scratch("tf", &[("main.tf", "")]);
        let e = read(tf.to_str().unwrap(), "eusc-de-east-1").unwrap_err();
        assert!(e.to_string().contains("terraform show -json"), "{e}");
        let assembly = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let t = read(assembly, "eusc-de-east-1").unwrap();
        assert!(!t.resources.is_empty(), "./cdk.out is found");
        for d in [one, two, cdk, tf] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn yaml_aliases_are_refused_before_they_expand() {
        let text = "Resources:\n  B:\n    Type: &t AWS::S3::Bucket\n  C:\n    Type: *t\n";
        let err = parse_text(text).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(
            err.to_string().contains("aliases are not supported"),
            "{err}"
        );
        // Also when the flow retry is what parses.
        let retry = "Resources:\n  B:\n    Type: &t AWS::S3::Bucket\n    Properties:\n      Tags: [{\n      Key: *t, Value: v\n      }]\n";
        let err = parse_text(retry).unwrap_err();
        assert!(
            err.to_string().contains("aliases are not supported"),
            "{err}"
        );
    }

    #[test]
    fn deep_yaml_nesting_is_an_input_error() {
        let nested = |n: usize| format!("X:\n{}v\n", "- ".repeat(n));
        assert!(yaml_document(&nested(MAX_YAML_DEPTH - 1)).is_ok());
        for n in [MAX_YAML_DEPTH + 1, 50_000] {
            let err = yaml_document(&nested(n)).unwrap_err();
            assert!(err.to_string().contains("nested deeper"), "{err}");
        }
    }

    #[test]
    fn the_flow_retry_is_bounded() {
        // The opener's indentation is repeated on every continuation line.
        let text = format!(
            "Resources:\n{}X: [a,\n{}]\n",
            " ".repeat(20_000),
            "b,\n".repeat(2_000)
        );
        assert!(indent_flow_continuations(&text).is_none());
        let err = parse_text(&text).unwrap_err();
        assert!(err.to_string().contains("not valid JSON or YAML"), "{err}");
    }

    #[test]
    fn for_each_expansion_is_bounded() {
        let mut body = json!({"${C}R": {"Type": "AWS::SQS::Queue"}});
        let items: Vec<String> = (0..30).map(|i| format!("i{i}")).collect();
        for ident in ["A", "B", "C"] {
            body = json!({ format!("Fn::ForEach::{ident}"): [ident, items, body] });
        }
        // Distinct ids at each level: 27,000 resources.
        let text = json!({ "Resources": body })
            .to_string()
            .replace("${C}R", "${A}${B}${C}R");
        let err = parse_text(&text).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().contains("Fn::ForEach expands"), "{err}");
        assert!(
            Budget::default()
                .spend("x", 1, MAX_FOR_EACH_BYTES + 1)
                .is_err()
        );
        let mut items = Budget::default();
        assert!((0..=MAX_FOR_EACH_ITEMS).any(|_| items.spend("x", 0, 0).is_err()));
    }

    #[test]
    fn reads_are_bounded_to_regular_files() {
        assert!(
            bounded(&b"abcd"[..], 3)
                .unwrap_err()
                .contains("larger than")
        );
        assert_eq!(bounded(&b"abc"[..], 3).unwrap(), "abc");
        let dir = scratch("bounded", &[]);
        let err = read_bounded(&dir, MAX_INPUT_BYTES).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The path the user names may be a device or pipe, such as `/dev/stdin` or `<(...)`.
    #[cfg(unix)]
    #[test]
    fn a_named_device_is_read() {
        let err = read("/dev/null", "eusc-de-east-1").unwrap_err();
        assert!(!err.to_string().contains("not a regular file"), "{err}");
    }

    /// A `manifest.json` next to a template that is a device would be read forever.
    #[cfg(unix)]
    #[test]
    fn a_manifest_that_is_not_a_file_is_ignored() {
        let dir = scratch(
            "devzero",
            &[(
                "stack.json",
                r#"{"Resources":{"B":{"Type":"AWS::S3::Bucket"}}}"#,
            )],
        );
        std::os::unix::fs::symlink("/dev/zero", dir.join("manifest.json")).unwrap();
        let t = read(dir.join("stack.json").to_str().unwrap(), "eusc-de-east-1").unwrap();
        assert_eq!(t.resources["B"].env, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_resource_without_type() {
        assert_eq!(
            parse_text(r#"{"Resources":{"A":{}}}"#)
                .unwrap_err()
                .exit_code(),
            1
        );
    }
}
