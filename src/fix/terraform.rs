//! `scan --fix` for Terraform source: the `fix` edits of a plan's report, made in the
//! `.tf` files that define the resources.
//!
//! The plan only holds resolved values, so the edit is found in the source: the plan's
//! configuration says which attribute is a plain literal and which module defines the
//! resource, and the HCL of that module says where the literal is. An edit is made only
//! when the literal is in that attribute of that resource exactly once; everything else
//! is reported with a short reason. Only the text the report names is replaced, so
//! comments and formatting stay as they are. Nothing here runs Terraform.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use regex_lite::Regex;
use serde_json::Value;

use super::{FileChange, Outcome, Skipped, hcl};
use crate::remediation::{RequiredChange, Tier};

const FILE_UNREADABLE: &str = "a .tf file of the module cannot be read";
const NESTED: &str = "a .tf file nests too deeply";
const TOO_LARGE: &str = "a .tf file is too large";
const LINK_OUTSIDE: &str = "a .tf file is a link to a file outside the scanned paths";
const OVERRIDE: &str = "the module has an override or .tf.json file";
const NOT_LITERAL: &str = "value is not a plain literal";
const FROM_VARIABLE: &str = "value comes from a variable or local";
const NOT_FOUND: &str = "literal not found in the resource block";
const TWICE: &str = "literal found more than once in the resource block";
const IN_INTERPOLATION: &str = "literal is inside an interpolation";
const IN_ESCAPE: &str = "literal overlaps an escape";
const JOINS_ESCAPE: &str = "replacement joins an escape";
const OUTSIDE: &str = "module is outside the configuration directory";
const DATA_ALIAS: &str = "a data source the replacement reads uses a provider alias";
const COMPANION_FILE: &str = "esc_data.tf exists without the data source";

/// The file that holds the data sources the replacements read.
pub const COMPANION: &str = "esc_data.tf";

/// The first line of a `esc_data.tf` this tool wrote. A file that has it is extended
/// with the data sources that are missing; a file without it is never touched.
const MARKER: &str =
    "# Data sources that esc-preflight's replacements read. Move them if you like.";

/// Why an edit cannot be made, and whether the owner has to decide.
type Why = (String, bool);

fn no(reason: &str) -> Why {
    (reason.into(), false)
}

fn owner(reason: &str) -> Why {
    (reason.into(), true)
}

/// A source file of a module.
struct Src {
    name: String,
    path: PathBuf,
    text: String,
    lx: hcl::Lexed,
    body: hcl::Body,
}

/// Where a link to a `.tf` file ends.
enum Link {
    /// A regular file, by the path the scan sees (the link's directory joined with the
    /// link text, not made absolute).
    File(PathBuf),
    /// Nothing is there, or the links loop.
    Broken,
    /// A directory or another kind of file.
    Other,
}

/// Follows the link at `path` one text at a time, so the result keeps the form the
/// scan was given and a diff names it the way the scan does.
fn link_target(path: &Path) -> Link {
    let mut at = path.to_path_buf();
    for _ in 0..16 {
        let Ok(meta) = std::fs::symlink_metadata(&at) else {
            return Link::Broken;
        };
        if meta.is_file() {
            return Link::File(at);
        }
        if !meta.file_type().is_symlink() {
            return Link::Other;
        }
        let Ok(text) = std::fs::read_link(&at) else {
            return Link::Broken;
        };
        at = if text.is_absolute() {
            normalize(&text)
        } else {
            normalize(&at.parent().unwrap_or(Path::new("")).join(text))
        };
    }
    Link::Broken
}

/// Whether `path` is, or is in, one of the (canonical) `roots`.
fn under(path: &Path, roots: &[PathBuf]) -> bool {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    path.canonicalize()
        .is_ok_and(|p| roots.iter().any(|r| p.starts_with(r)))
}

/// The `.tf` files of one directory.
struct Module {
    files: Vec<Src>,
    /// Why no file of the module is edited.
    problem: Option<&'static str>,
    /// An entry named `esc_data.tf` exists and is not read (a link to nothing, a
    /// directory), so a file the tool writes there would replace it.
    companion_blocked: bool,
}

impl Module {
    fn load(dir: &Path, roots: &[PathBuf]) -> Self {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        let mut m = Self {
            files: Vec::new(),
            problem: None,
            companion_blocked: false,
        };
        let Ok(read) = std::fs::read_dir(dir) else {
            m.problem = Some(FILE_UNREADABLE);
            return m;
        };
        let mut entries: Vec<_> = read.filter_map(std::result::Result::ok).collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tf.json") || name == "override.tf" || name.ends_with("_override.tf")
            {
                m.problem = Some(OVERRIDE);
                continue;
            }
            if !name.ends_with(".tf") {
                continue;
            }
            if name == COMPANION && e.file_type().is_ok_and(|t| t.is_dir()) {
                m.companion_blocked = true;
            }
            let mut path = e.path();
            let is_link = e.file_type().is_ok_and(|t| t.is_symlink());
            if is_link {
                // A link is edited at its target, which must lie under a scanned path;
                // a link to nothing is not a file Terraform reads either.
                match link_target(&path) {
                    Link::Broken => {
                        m.companion_blocked |= name == COMPANION;
                        continue;
                    }
                    Link::File(target) if under(&target, roots) => path = target,
                    Link::File(_) | Link::Other => {
                        m.problem = Some(LINK_OUTSIDE);
                        continue;
                    }
                }
            }
            // Two names for one file are one file.
            if m.files.iter().any(|f| f.path == path) {
                continue;
            }
            let text = if !(is_link || e.file_type().is_ok_and(|t| t.is_file())) {
                Err(FILE_UNREADABLE)
            } else if std::fs::metadata(&path).is_ok_and(|m| m.len() > super::MAX_SOURCE_BYTES) {
                Err(TOO_LARGE)
            } else {
                crate::reader::read_bounded(&path, super::MAX_SOURCE_BYTES)
                    .map_err(|_| FILE_UNREADABLE)
            };
            let parsed = text.and_then(|t| {
                let read = hcl::lex(&t).and_then(|lx| hcl::parse(&t, &lx).map(|b| (lx, b)));
                match read {
                    Ok((lx, body)) => Ok((t, lx, body)),
                    Err(e) if e == hcl::TOO_DEEP => Err(NESTED),
                    Err(_) => Err(FILE_UNREADABLE),
                }
            });
            match parsed {
                Ok((text, lx, body)) => m.files.push(Src {
                    name,
                    path,
                    text,
                    lx,
                    body,
                }),
                Err(why) => m.problem = Some(why),
            }
        }
        m
    }

    /// The companion file, when this tool wrote it.
    fn own_companion(&self) -> Option<&Src> {
        self.files.iter().find(|f| f.name == COMPANION).filter(|f| {
            f.text
                .trim_start_matches('\u{feff}')
                .lines()
                .next()
                .map(str::trim_end)
                == Some(MARKER)
        })
    }

    /// The data source block `kind` `name`, if a file of the module has it.
    fn data(&self, kind: &str, name: &str) -> Option<&hcl::Block> {
        self.files.iter().find_map(|f| {
            f.body
                .blocks
                .iter()
                .find(|b| b.ident == "data" && b.labels == [kind, name])
        })
    }

    fn has_data(&self, kind: &str, name: &str) -> bool {
        self.data(kind, name).is_some()
    }

    /// The data source exists and reads through a provider alias, so it is not the one
    /// of the provider the resources use.
    fn data_with_alias(&self, kind: &str, name: &str) -> bool {
        self.data(kind, name)
            .is_some_and(|b| b.body.attrs.iter().any(|a| a.name == "provider"))
    }
}

/// An edit at one place in one file.
struct Cand {
    dir: PathBuf,
    file: usize,
    start: usize,
    end: usize,
    with: String,
    /// The data sources the replacement reads, as type and name.
    needs: BTreeSet<(String, String)>,
    /// The report's edits this one stands for.
    by: Vec<(String, String, String)>,
}

/// Where a local module outside the configuration directory may be edited.
#[derive(Debug, Clone, Default)]
pub struct Reach<'a> {
    /// The configuration directory the plan was made from, where `fix` is not given
    /// the copy under `--fix-to`.
    pub original: Option<&'a Path>,
    /// The directories a module may lie under: the scanned paths and `--source`.
    pub allowed: &'a [PathBuf],
    /// The edits go to a copy of the configuration directory, which holds the modules
    /// under a scanned path where the original has them.
    pub copy: bool,
    /// With a copy: the directory the copy is laid out under. A module outside it is
    /// not in the copy.
    pub top: Option<&'a Path>,
}

impl Reach<'_> {
    /// Whether `dir` is, or is in, one of the allowed directories.
    /// The directories a link to a `.tf` file may point into: in a copy only the copy,
    /// else the configuration directory and the allowed directories.
    fn roots(&self, root: &Path) -> Vec<PathBuf> {
        let mut all: Vec<&Path> = vec![root];
        if self.copy {
            all.extend(self.top);
        } else {
            all.extend(self.original);
            all.extend(self.allowed.iter().map(PathBuf::as_path));
        }
        all.into_iter()
            .map(|p| {
                if p.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    p
                }
            })
            .filter_map(|p| p.canonicalize().ok())
            .collect()
    }

    fn under_allowed(&self, dir: &Path) -> bool {
        let Ok(dir) = dir.canonicalize() else {
            return false;
        };
        self.allowed.iter().any(|a| {
            let a = if a.as_os_str().is_empty() {
                Path::new(".")
            } else {
                a
            };
            a.canonicalize().is_ok_and(|a| dir.starts_with(a))
        })
    }
}

/// `fix_with` where no module outside the configuration directory is edited.
#[cfg(test)]
pub fn fix(plan: &Value, root: &Path, changes: &[RequiredChange]) -> Outcome {
    fix_with(plan, root, changes, &Reach::default())
}

/// The `fix` edits of `changes`, made in the source under `root`, the directory of the
/// root module the plan was made from.
pub fn fix_with(plan: &Value, root: &Path, changes: &[RequiredChange], reach: &Reach) -> Outcome {
    let root = normalize(root);
    let mut out = Outcome::default();
    let region = region_attribute(&root);
    let mut modules: BTreeMap<PathBuf, Module> = BTreeMap::new();
    let mut cands: BTreeMap<(PathBuf, usize, usize, usize, String), Cand> = BTreeMap::new();
    for c in changes.iter().filter(|c| c.tier == Tier::Fix) {
        for e in &c.edits {
            let made = match &e.replace {
                None => Err(no("the owner decides the replacement")),
                Some(r) => place(
                    plan,
                    &root,
                    &mut modules,
                    &c.logical_id,
                    &e.path,
                    &e.find,
                    &r.terraform,
                    region,
                    reach,
                ),
            };
            match made {
                Ok(cand) => {
                    let key = (
                        cand.dir.clone(),
                        cand.file,
                        cand.start,
                        cand.end,
                        cand.with.clone(),
                    );
                    cands
                        .entry(key)
                        .and_modify(|k| k.by.extend(cand.by.clone()))
                        .or_insert(cand);
                }
                Err((reason, flag)) => {
                    out.skipped
                        .push(skip(&c.logical_id, &e.path, &e.find, reason, flag))
                }
            }
        }
    }
    let cands: Vec<Cand> = cands.into_values().collect();
    let cands = no_overlap(cands, &mut out.skipped);
    let cands = companion_files(cands, &modules, &mut out.skipped);
    let cands = splice_files(cands, &modules, &mut out);
    // The data sources the surviving edits read, once per module.
    let mut missing: BTreeMap<PathBuf, BTreeSet<(String, String)>> = BTreeMap::new();
    for c in &cands {
        let m = &modules[&c.dir];
        for (k, n) in &c.needs {
            if !m.has_data(k, n) {
                missing
                    .entry(c.dir.clone())
                    .or_default()
                    .insert((k.clone(), n.clone()));
            }
        }
    }
    for (dir, set) in missing {
        let path = dir.join(COMPANION);
        match modules[&dir].own_companion() {
            None => out.files.push(FileChange {
                path,
                old: None,
                new: format!("{MARKER}\n{}", companion_blocks(&set)),
            }),
            Some(src) => {
                // The file may be edited by this run too: append to its new text.
                let at = out.files.iter().position(|f| f.path == src.path);
                let base = at.map_or(&src.text, |i| &out.files[i].new);
                let new = extend(base, &companion_blocks(&set));
                match at {
                    Some(i) => out.files[i].new = new,
                    None => out.files.push(FileChange {
                        path: src.path.clone(),
                        old: Some(src.text.clone()),
                        new,
                    }),
                }
            }
        }
    }
    out.applied = cands.len();
    for c in &cands {
        *out.edits_in
            .entry(modules[&c.dir].files[c.file].path.clone())
            .or_default() += 1;
    }
    out.resolved = super::resolved(
        cands
            .iter()
            .flat_map(|c| {
                let f = &modules[&c.dir].files[c.file];
                let at = (f.path.clone(), super::line_at(&f.text, c.start));
                c.by.iter().map(move |(id, path, find)| super::Resolved {
                    logical_id: id.clone(),
                    path: path.clone(),
                    find: find.clone(),
                    edits: vec![at.clone()],
                })
            })
            .collect(),
    );
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn skip(logical_id: &str, path: &str, find: &str, reason: String, flag: bool) -> Skipped {
    Skipped {
        logical_id: logical_id.into(),
        path: path.into(),
        find: find.into(),
        reason,
        flag,
    }
}

/// The attribute of `data.aws_region` that names the Region: `region` from version 6
/// of the AWS provider, `name` before. The lock file decides; without one, the
/// current form.
fn region_attribute(root: &Path) -> &'static str {
    let lock = std::fs::read_to_string(root.join(".terraform.lock.hcl")).unwrap_or_default();
    let Some(at) = lock.find("\"registry.terraform.io/hashicorp/aws\"") else {
        return "region";
    };
    let major = Regex::new(r#"version\s*=\s*"(\d+)\."#)
        .ok()
        .and_then(|re| re.captures(&lock[at..]).map(|c| c[1].to_string()))
        .and_then(|m| m.parse::<u32>().ok());
    match major {
        Some(m) if m < 6 => "name",
        _ => "region",
    }
}

/// Whether the directory `dir` is the directory `root` or in it. Both are compared by
/// their canonical paths, so an empty root (the scan ran on `.`) holds only what the
/// current directory holds, and a directory reached through a link counts where the link
/// leads. A directory that does not exist is compared by its text.
fn is_inside(dir: &Path, root: &Path) -> bool {
    let dot = |p: &Path| {
        if p.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            p.to_path_buf()
        }
    };
    match (dot(dir).canonicalize(), dot(root).canonicalize()) {
        (Ok(d), Ok(r)) => d.starts_with(r),
        _ if root.as_os_str().is_empty() => {
            dir.is_relative() && dir.components().next() != Some(Component::ParentDir)
        }
        _ => dir.starts_with(root),
    }
}

pub(crate) fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// `source` (a path that starts with `./` or `../`) joined to `base`, one component at a
/// time, as the file system resolves it: a `..` after a link leaves the directory the
/// link points to, not the directory the link is in. The path stays as written until
/// such a `..`, and is then the canonical path of the link's target. A name that does not
/// exist counts as a directory, so the text decides.
fn resolve(base: &Path, source: &str) -> PathBuf {
    let mut at = normalize(base);
    for c in Path::new(source).components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                let is_link =
                    std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink());
                if is_link && let Ok(real) = at.canonicalize() {
                    at = real;
                }
                if !at.pop() {
                    at.push("..");
                }
            }
            c => at.push(c.as_os_str()),
        }
    }
    at
}

/// A planned address without `count` and `for_each` indexes.
fn base(address: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    let mut quoted = false;
    for c in address.chars() {
        match c {
            '"' if depth > 0 => quoted = !quoted,
            '[' if !quoted => depth += 1,
            ']' if !quoted => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

enum Seg {
    Key(String),
    Index(usize),
}

/// The segments of a path in the plan's values: `values.a.b[0].c`.
fn segments(path: &str) -> Option<Vec<Seg>> {
    let rest = path.strip_prefix("values.")?;
    let mut out = Vec::new();
    let mut key = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '.' => {
                if !key.is_empty() {
                    out.push(Seg::Key(std::mem::take(&mut key)));
                }
            }
            '[' => {
                if !key.is_empty() {
                    out.push(Seg::Key(std::mem::take(&mut key)));
                }
                let mut inner = String::new();
                for c in chars.by_ref() {
                    if c == ']' {
                        break;
                    }
                    inner.push(c);
                }
                match inner.parse::<usize>() {
                    Ok(i) => out.push(Seg::Index(i)),
                    Err(_) => out.push(Seg::Key(inner.trim_matches('"').to_string())),
                }
            }
            c => key.push(c),
        }
    }
    if !key.is_empty() {
        out.push(Seg::Key(key));
    }
    (!out.is_empty()).then_some(out)
}

/// Whether the place of a string in the source is the place the plan names: the plan's
/// path starts with the nested blocks of the source, by name and by index among the
/// blocks of that name, and then the attribute. What follows is inside the attribute's
/// value (a map key, a list element). A literal in `name` of one block is not the one
/// the plan names `tags.name`, and not the one in another `rule`.
fn path_matches(plan: &[Seg], at: &[(String, Option<usize>)]) -> bool {
    let mut next = 0;
    for (name, index) in at {
        match plan.get(next) {
            Some(Seg::Key(k)) if k == name => next += 1,
            _ => return false,
        }
        if let (Some(want), Some(Seg::Index(have))) = (index, plan.get(next)) {
            if have != want {
                return false;
            }
            next += 1;
        }
    }
    true
}

/// Why the attribute at `path` is not a plain literal, and whether the plan gives it
/// references: a string template, a function call or a variable, whose fixed text is
/// then looked for in the source.
type Refused = (Why, bool);

fn plain(reason: &str) -> Refused {
    (no(reason), false)
}

/// Checks that the attribute at `path` is a plain literal that holds `find`.
fn literal(expressions: &Value, path: &str, find: &str) -> Result<(), Refused> {
    let segs = segments(path).ok_or_else(|| plain(NOT_LITERAL))?;
    // A node of the plan's configuration, or a plain value inside a constant.
    let mut node = expressions;
    let mut raw = false;
    for s in &segs {
        if !raw {
            if node.get("constant_value").is_some() {
                node = &node["constant_value"];
                raw = true;
            } else if node.get("references").is_some() {
                return Err((references(node), true));
            }
        }
        if raw && node.is_string() {
            // JSON text in a literal: the edit is in the text.
            break;
        }
        let next = match s {
            Seg::Key(k) => node.get(k.as_str()),
            Seg::Index(i) => node.get(*i),
        };
        node = next.ok_or_else(|| plain(NOT_LITERAL))?;
    }
    if !raw && node.get("constant_value").is_some() {
        node = &node["constant_value"];
        raw = true;
    }
    if !raw && node.get("references").is_some() {
        return Err((references(node), true));
    }
    match node.as_str() {
        Some(s) if raw && s.contains(find) => Ok(()),
        _ => Err(plain(NOT_LITERAL)),
    }
}

fn references(node: &Value) -> Why {
    let refs = node["references"].as_array().into_iter().flatten();
    if refs
        .filter_map(Value::as_str)
        .any(|r| r.starts_with("var.") || r.starts_with("local."))
    {
        owner(FROM_VARIABLE)
    } else {
        no(NOT_LITERAL)
    }
}

/// The edit for one of the report's: the span of `find` in the source, and the text
/// that replaces it.
#[allow(clippy::too_many_arguments)]
fn place(
    plan: &Value,
    root: &Path,
    modules: &mut BTreeMap<PathBuf, Module>,
    logical_id: &str,
    path: &str,
    find: &str,
    with: &str,
    region: &str,
    reach: &Reach,
) -> Result<Cand, Why> {
    if find.is_empty() {
        return Err(no(NOT_FOUND));
    }
    if logical_id.starts_with("Outputs/") {
        return Err(no("the value is an output, not a resource"));
    }
    let address = base(logical_id);
    let parts: Vec<&str> = address.split('.').collect();
    let mut at = 0;
    let mut names = Vec::new();
    while parts.get(at) == Some(&"module") && at + 1 < parts.len() {
        names.push(parts[at + 1]);
        at += 2;
    }
    let key = parts[at..].join(".");
    let data = parts.get(at) == Some(&"data");
    let id: Vec<&str> = parts[at..]
        .iter()
        .copied()
        .skip(usize::from(data))
        .collect();
    let [kind, name] = id.as_slice() else {
        return Err(no("resource not found in the source"));
    };
    // The module that defines the resource, and its directory.
    let mut module = &plan["configuration"]["root_module"];
    let mut dir = root.to_path_buf();
    // Where the same module is in the configuration as scanned, which differs from
    // `dir` when the edits go to a copy.
    let mut original = reach.original.map(normalize);
    for n in names {
        let call = &module["module_calls"][n];
        let source = call["source"].as_str().unwrap_or_default();
        if !(source.starts_with("./") || source.starts_with("../")) {
            return Err(owner("module source is not local"));
        }
        dir = resolve(&dir, source);
        original = original.map(|o| resolve(&o, source));
        if !is_inside(&dir, root) {
            let Some(real) = original.as_deref().filter(|o| reach.under_allowed(o)) else {
                return Err(no(OUTSIDE));
            };
            if reach.copy {
                // The copy lays the module out as the original has it; one it does not
                // hold is refused with the reason of a module no scanned path holds, so
                // every mode names one cause.
                let held = reach
                    .top
                    .is_some_and(|t| dir.starts_with(normalize(t)) && dir.is_dir());
                if !held {
                    return Err(no(OUTSIDE));
                }
            } else {
                dir = real.to_path_buf();
            }
        }
        module = &call["module"];
    }
    let expressions = module["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["address"] == key.as_str())
        .map(|r| &r["expressions"])
        .ok_or_else(|| no("resource not found in the source"))?;
    // A template, call or variable has no constant in the plan; its fixed text can
    // still hold the literal. The reason it is not a constant stays the answer when
    // the source has no such text.
    let template = match literal(expressions, path, find) {
        Ok(()) => None,
        Err((why, true)) => Some(why),
        Err((why, false)) => return Err(why),
    };
    let m = modules
        .entry(dir.clone())
        .or_insert_with(|| Module::load(&dir, &reach.roots(root)));
    if let Some(p) = m.problem {
        return Err(no(p));
    }
    let wanted = if data { "data" } else { "resource" };
    let mut found = m.files.iter().enumerate().flat_map(|(i, f)| {
        f.body
            .blocks
            .iter()
            .filter(|b| b.ident == wanted && b.labels == [*kind, *name])
            .map(move |b| (i, b))
    });
    let (file, block) = found
        .next()
        .ok_or_else(|| no("resource not found in the source"))?;
    if found.next().is_some() {
        return Err(no("resource not found in the source"));
    }
    let f = &m.files[file];
    if block.body.attrs.iter().any(|a| a.name == "provider") {
        return Err(no("provider alias"));
    }
    // Where the literal is. The text it must be in is the text of a string.
    let mut hits = Vec::new();
    let mut heredoc = 0;
    for s in hcl::strings(&f.lx, block) {
        let st = &f.lx.strs[s.str];
        for &(a, b) in &st.texts {
            for (i, _) in f.text[a..b].match_indices(find) {
                if st.heredoc {
                    heredoc += 1;
                } else {
                    hits.push((a + i, s.clone(), st.nested.contains(&(a, b))));
                }
            }
        }
    }
    if heredoc > 0 {
        return Err(no("heredoc"));
    }
    let [(start, found, nested)] = hits.as_slice() else {
        if let (true, Some(why)) = (hits.is_empty(), template) {
            return Err(why);
        }
        let reason = if hits.is_empty() { NOT_FOUND } else { TWICE };
        let reads_file = hcl::calls(&f.text, &f.lx, block, "file")
            || hcl::calls(&f.text, &f.lx, block, "templatefile");
        return Err(no(if hits.is_empty() && reads_file {
            "value read from a file"
        } else {
            reason
        }));
    };
    if template.is_some() && *nested {
        return Err(no(IN_INTERPOLATION));
    }
    if overlaps_escape(&f.text, *start, *start + find.len()) {
        return Err(no(IN_ESCAPE));
    }
    if found.label {
        return Err(no("literal is a block label"));
    }
    if found.dynamic {
        return Err(no("dynamic block"));
    }
    let in_path = segments(path).is_some_and(|plan| path_matches(&plan, &found.at));
    if !in_path {
        return Err(no(NOT_FOUND));
    }
    let with = if region == "name" {
        Regex::new(r"(data\.aws_region\.[A-Za-z0-9_-]+)\.region\b").map_or_else(
            |_| with.to_string(),
            |re| re.replace_all(with, "${1}.name").into_owned(),
        )
    } else {
        with.to_string()
    };
    let needs = Regex::new(r"data\.(aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)")
        .map(|re| {
            re.captures_iter(&with)
                .map(|c| (c[1].to_string(), c[2].to_string()))
                .collect()
        })
        .unwrap_or_default();
    if joins_escape(&f.text, *start, *start + find.len(), &with) {
        return Err(no(JOINS_ESCAPE));
    }
    Ok(Cand {
        dir,
        file,
        start: *start,
        end: start + find.len(),
        with,
        needs,
        by: vec![(logical_id.into(), path.into(), find.into())],
    })
}

/// Whether `from..to` touches a `$${` or `%%{` escape, which stands for the text `${`.
fn overlaps_escape(text: &str, from: usize, to: usize) -> bool {
    let b = text.as_bytes();
    let lo = from.saturating_sub(2);
    let hi = (to + 2).min(b.len());
    b[lo..hi]
        .windows(3)
        .enumerate()
        .any(|(i, w)| (w == b"$${" || w == b"%%{") && lo + i < to && lo + i + 3 > from)
}

/// Whether `with` in place of `from..to` would turn text into an interpolation or
/// directive that was not one, or into an escape: `$` or `%` before a `{`.
fn joins_escape(text: &str, from: usize, to: usize, with: &str) -> bool {
    let before = text[..from].chars().next_back();
    let after = text[to..].chars().next();
    let opens = |sigil: char| with.starts_with('{') || with.starts_with(&format!("{sigil}{{"));
    (before == Some('$') && opens('$'))
        || (before == Some('%') && opens('%'))
        || (matches!(with.chars().next_back(), Some('$' | '%')) && after == Some('{'))
}

/// Keeps the first of two edits that touch the same text.
fn no_overlap(cands: Vec<Cand>, skipped: &mut Vec<Skipped>) -> Vec<Cand> {
    let mut kept: Vec<Cand> = Vec::new();
    for c in cands {
        let clash = kept
            .iter()
            .any(|k| k.dir == c.dir && k.file == c.file && k.start < c.end && c.start < k.end);
        if clash {
            reject(&c, "edits overlap", skipped);
        } else {
            kept.push(c);
        }
    }
    kept
}

fn reject(c: &Cand, reason: &str, skipped: &mut Vec<Skipped>) {
    for (id, path, find) in &c.by {
        skipped.push(skip(id, path, find, reason.into(), false));
    }
}

/// Drops the edits that need a data source the module lacks, where `esc_data.tf`
/// exists and cannot be extended, and where the data source's type is not known.
fn companion_files(
    cands: Vec<Cand>,
    modules: &BTreeMap<PathBuf, Module>,
    skipped: &mut Vec<Skipped>,
) -> Vec<Cand> {
    let mut kept = Vec::new();
    for c in cands {
        let m = &modules[&c.dir];
        let missing: Vec<&(String, String)> =
            c.needs.iter().filter(|(k, n)| !m.has_data(k, n)).collect();
        if missing.iter().any(|(k, _)| companion_body(k).is_none()) {
            reject(&c, "no data source is known for the replacement", skipped);
        } else if c.needs.iter().any(|(k, n)| m.data_with_alias(k, n)) {
            reject(&c, DATA_ALIAS, skipped);
        } else if !missing.is_empty()
            && m.own_companion().is_none()
            && (m.companion_blocked || m.files.iter().any(|f| f.name == COMPANION))
        {
            reject(&c, COMPANION_FILE, skipped);
        } else {
            kept.push(c);
        }
    }
    kept
}

/// The body of the data source `esc_data.tf` adds for a type.
fn companion_body(kind: &str) -> Option<&'static str> {
    match kind {
        "aws_partition" | "aws_region" | "aws_caller_identity" => Some(""),
        "aws_availability_zones" => Some("  state = \"available\"\n"),
        _ => None,
    }
}

/// The data blocks for `set`, each after a blank line.
fn companion_blocks(set: &BTreeSet<(String, String)>) -> String {
    let mut out = String::new();
    for (kind, name) in set {
        match companion_body(kind) {
            Some("") | None => out.push_str(&format!("\ndata \"{kind}\" \"{name}\" {{}}\n")),
            Some(body) => out.push_str(&format!("\ndata \"{kind}\" \"{name}\" {{\n{body}}}\n")),
        }
    }
    out
}

/// `text` with `blocks` appended, in the line ending of the file's last line. The lines
/// that are there stay as they are, also in a file that mixes both endings.
fn extend(text: &str, blocks: &str) -> String {
    let crlf = text.rfind('\n').is_some_and(|i| text[..i].ends_with('\r'));
    let mut out = text.to_string();
    let eol = if crlf { "\r\n" } else { "\n" };
    if !out.ends_with('\n') {
        out.push_str(eol);
    }
    let blocks = blocks.replace("\r\n", "\n");
    out.push_str(&if crlf {
        blocks.replace('\n', "\r\n")
    } else {
        blocks
    });
    out
}

/// Splices the edits into their files, and drops the edits of a file whose result no
/// longer reads as HCL.
fn splice_files(
    cands: Vec<Cand>,
    modules: &BTreeMap<PathBuf, Module>,
    out: &mut Outcome,
) -> Vec<Cand> {
    let mut by_file: BTreeMap<(PathBuf, usize), Vec<Cand>> = BTreeMap::new();
    for c in cands {
        by_file.entry((c.dir.clone(), c.file)).or_default().push(c);
    }
    let mut kept = Vec::new();
    for ((dir, file), mut list) in by_file {
        let src = &modules[&dir].files[file];
        list.sort_by_key(|c| std::cmp::Reverse(c.start));
        let mut text = src.text.clone();
        for c in &list {
            text.replace_range(c.start..c.end, &c.with);
        }
        let same = hcl::lex(&text)
            .map(|l| l.strs.len() == src.lx.strs.len())
            .unwrap_or(false);
        if same && hcl::is_sound(&text) {
            out.files.push(FileChange {
                path: src.path.clone(),
                old: Some(src.text.clone()),
                new: text,
            });
            kept.extend(list);
        } else {
            for c in &list {
                reject(c, "the edited file does not parse", &mut out.skipped);
            }
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remediation::{Cause, CauseType, Edit, Replacement, brief};
    use serde_json::json;

    fn change(id: &str, path: &str, find: &str, with: &str) -> RequiredChange {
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
                cloudformation: String::new(),
                cdk: String::new(),
                terraform: with.into(),
            }),
            within: None,
        });
        c
    }

    const PART: &str = "arn:${data.aws_partition.current.partition}:";

    fn dir(name: &str) -> crate::test_inputs::TempDir {
        crate::test_inputs::TempDir::new(&format!("tf-{name}"))
    }

    fn plan(resources: Value, calls: Value) -> Value {
        json!({"configuration": {"root_module": {"resources": resources, "module_calls": calls}}})
    }

    fn res(address: &str, attr: &str, value: Value) -> Value {
        json!({"address": address, "mode": "managed", "expressions": {attr: value}})
    }

    fn lit(v: &str) -> Value {
        json!({"constant_value": v})
    }

    const MAIN: &str = r#"# main
resource "aws_iam_role" "a" {
  name = "a"
  role = "arn:aws:iam::123456789012:role/a" # one
}

resource "aws_iam_role" "b" {
  name = "b"
  role = "arn:aws:iam::123456789012:role/b"
}
"#;

    #[test]
    fn a_unique_literal_is_edited_and_the_data_source_is_added_once() {
        let d = dir("unique");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        let p = plan(
            json!([
                res(
                    "aws_iam_role.a",
                    "role",
                    lit("arn:aws:iam::123456789012:role/a")
                ),
                res(
                    "aws_iam_role.b",
                    "role",
                    lit("arn:aws:iam::123456789012:role/b")
                )
            ]),
            json!({}),
        );
        let changes = [
            change("aws_iam_role.a", "values.role", "arn:aws:", PART),
            change("aws_iam_role.b", "values.role", "arn:aws:", PART),
        ];
        let o = fix(&p, &d, &changes);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 2);
        assert_eq!(o.files.len(), 2);
        let main = o
            .files
            .iter()
            .find(|f| f.path.ends_with("main.tf"))
            .unwrap();
        assert_eq!(
            main.new
                .matches("${data.aws_partition.current.partition}")
                .count(),
            2
        );
        assert!(main.new.contains("# one\n"));
        let data = o
            .files
            .iter()
            .find(|f| f.path.ends_with(COMPANION))
            .unwrap();
        assert!(data.old.is_none());
        assert_eq!(
            data.new
                .matches("data \"aws_partition\" \"current\" {")
                .count(),
            1
        );
    }

    #[test]
    fn an_existing_data_source_is_reused() {
        let d = dir("reuse");
        let src = format!("{MAIN}\ndata \"aws_partition\" \"current\" {{}}\n");
        std::fs::write(d.join("main.tf"), src).unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[change("aws_iam_role.a", "values.role", "arn:aws:", PART)],
        );
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        assert!(o.files.iter().all(|f| !f.path.ends_with(COMPANION)));
    }

    #[test]
    fn the_same_literal_twice_in_one_block_is_not_edited() {
        let d = dir("twice");
        let src = "resource \"aws_x\" \"a\" {\n  one = \"arn:aws:s3:::a\"\n  two = \"arn:aws:s3:::b\"\n}\n";
        std::fs::write(d.join("main.tf"), src).unwrap();
        let p = plan(
            json!([{"address": "aws_x.a", "expressions": {"one": lit("arn:aws:s3:::a"), "two": lit("arn:aws:s3:::b")}}]),
            json!({}),
        );
        let o = fix(&p, &d, &[change("aws_x.a", "values.one", "arn:aws:", PART)]);
        assert_eq!(o.applied, 0);
        assert_eq!(o.skipped[0].reason, TWICE);
        assert!(o.files.is_empty());
    }

    #[test]
    fn a_variable_a_function_and_a_remote_module_are_not_edited() {
        let d = dir("refusals");
        let src = MAIN.replacen("\"arn:aws:iam::123456789012:role/a\"", "var.role", 1);
        std::fs::write(d.join("main.tf"), src).unwrap();
        let p = plan(
            json!([
                res(
                    "aws_iam_role.a",
                    "role",
                    json!({"references": ["var.role", "var.role"]})
                ),
                res("aws_iam_role.b", "role", json!({}))
            ]),
            json!({"remote": {"source": "terraform-aws-modules/iam/aws", "module": {"resources": [res("aws_iam_role.r", "role", lit("arn:aws:x"))]}}}),
        );
        let o = fix(
            &p,
            &d,
            &[
                change("aws_iam_role.a", "values.role", "arn:aws:", PART),
                change("aws_iam_role.b", "values.role", "arn:aws:", PART),
                change(
                    "module.remote.aws_iam_role.r",
                    "values.role",
                    "arn:aws:",
                    PART,
                ),
            ],
        );
        let why: Vec<(&str, bool)> = o
            .skipped
            .iter()
            .map(|s| (s.reason.as_str(), s.flag))
            .collect();
        assert_eq!(
            why,
            [
                (FROM_VARIABLE, true),
                (NOT_LITERAL, false),
                ("module source is not local", true)
            ]
        );
        assert!(o.files.is_empty());
    }

    /// The fix of one resource whose attribute `p` is a template in `src`.
    fn template(src: &str, find: &str, with: &str) -> (Outcome, String) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = dir(&format!("template{n}"));
        std::fs::write(
            d.join("main.tf"),
            format!("resource \"aws_x\" \"a\" {{\n  p = {src}\n}}\n"),
        )
        .unwrap();
        let p = plan(
            json!([res("aws_x.a", "p", json!({"references": ["var.b"]}))]),
            json!({}),
        );
        let o = fix(&p, &d, &[change("aws_x.a", "values.p", find, with)]);
        let new = o
            .files
            .iter()
            .find(|f| f.path.ends_with("main.tf"))
            .map(|f| f.new.clone())
            .unwrap_or_default();
        (o, new)
    }

    #[test]
    fn a_literal_in_the_fixed_text_of_a_template_is_edited() {
        let (o, new) = template("\"arn:aws:s3:::${var.b}/*\"", "arn:aws:", PART);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        assert!(
            new.contains("\"arn:${data.aws_partition.current.partition}:s3:::${var.b}/*\""),
            "{new}"
        );
        // The same after the interpolation.
        let (o, new) = template("\"${var.b}/arn:aws:x\"", "arn:aws:", PART);
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        assert!(new.contains("\"${var.b}/arn:${data.aws_partition.current.partition}:x\""));
    }

    #[test]
    fn a_literal_inside_an_interpolation_or_found_twice_in_a_template_is_not_edited() {
        let (o, new) = template(
            "\"x-${replace(var.b, \"arn:aws:\", \"\")}\"",
            "arn:aws:",
            PART,
        );
        assert_eq!(
            (o.applied, o.skipped[0].reason.as_str()),
            (0, IN_INTERPOLATION)
        );
        assert!(!o.skipped[0].flag && new.is_empty());
        let (o, _) = template("\"arn:aws:s3:::${var.b}/arn:aws:x\"", "arn:aws:", PART);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, TWICE));
        let (o, _) = template("\"arn:aws:${var.b}-${\"arn:aws:\"}\"", "arn:aws:", PART);
        assert_eq!(o.applied, 0);
        assert_eq!(o.skipped[0].reason, TWICE);
    }

    #[test]
    fn a_template_keeps_its_dollar_escape_and_refuses_an_edit_that_touches_it() {
        let (o, new) = template("\"arn:aws:$${x}-${var.b}\"", "arn:aws:", PART);
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        assert!(new.contains("\"arn:${data.aws_partition.current.partition}:$${x}-${var.b}\""));
        let (o, _) = template("\"arn:aws:$${x}-${var.b}\"", "{x}", "y");
        assert_eq!(o.skipped[0].reason, IN_ESCAPE);
        // A replacement that starts an interpolation must not follow a `$`.
        let region = "${data.aws_region.current.region}";
        let (o, _) = template("\"$eu-west-1/${var.b}\"", "eu-west-1", region);
        assert_eq!(o.skipped[0].reason, JOINS_ESCAPE);
        let (o, _) = template("\"eu-west-1 {x}/${var.b}\"", "eu-west-1", "a$");
        assert_eq!((o.applied, o.skipped.len()), (1, 0));
        let (o, _) = template("\"eu-west-1{/${var.b}\"", "eu-west-1", "a$");
        assert_eq!(o.skipped[0].reason, JOINS_ESCAPE);
    }

    #[test]
    fn a_template_without_the_literal_in_its_text_keeps_the_old_reason() {
        let (o, _) = template("var.b", "arn:aws:", PART);
        assert_eq!(
            (o.skipped[0].reason.as_str(), o.skipped[0].flag),
            (FROM_VARIABLE, true)
        );
        let (o, _) = template("\"${var.b}/x\"", "arn:aws:", PART);
        assert_eq!(o.skipped[0].reason, FROM_VARIABLE);
    }

    #[test]
    fn heredocs_aliases_dynamic_blocks_and_labels_are_refused() {
        let d = dir("shapes");
        let src = r#"resource "aws_a" "h" {
  p = <<EOT
arn:aws:x
EOT
}
resource "aws_a" "p" {
  provider = aws.other
  p = "arn:aws:x"
}
resource "aws_a" "d" {
  dynamic "rule" {
    for_each = var.r
    content {
      p = "arn:aws:x"
    }
  }
}
"#;
        std::fs::write(d.join("main.tf"), src).unwrap();
        let one =
            |a: &str, attr: &str| json!({"address": a, "expressions": {attr: lit("arn:aws:x")}});
        let p = plan(
            json!([
                one("aws_a.h", "p"),
                one("aws_a.p", "p"),
                one("aws_a.d", "p")
            ]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[
                change("aws_a.h", "values.p", "arn:aws:", PART),
                change("aws_a.p", "values.p", "arn:aws:", PART),
                change("aws_a.d", "values.p", "arn:aws:", PART),
            ],
        );
        let why: Vec<&str> = o.skipped.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(why, ["heredoc", "provider alias", "dynamic block"]);
    }

    #[test]
    fn an_override_file_or_a_broken_file_stops_the_module() {
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let c = [change("aws_iam_role.a", "values.role", "arn:aws:", PART)];
        let d = dir("override");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        std::fs::write(d.join("x_override.tf"), "").unwrap();
        assert_eq!(fix(&p, &d, &c).skipped[0].reason, OVERRIDE);
        let d = dir("broken");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        std::fs::write(d.join("b.tf"), "resource \"x\" \"y\" {\n").unwrap();
        assert_eq!(fix(&p, &d, &c).skipped[0].reason, FILE_UNREADABLE);
    }

    #[test]
    fn a_tf_file_that_is_not_utf8_is_never_rewritten() {
        let d = dir("latin1");
        let mut bytes = MAIN.as_bytes().to_vec();
        bytes.splice(0..6, *b"# caf\xe9");
        std::fs::write(d.join("main.tf"), &bytes).unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[change("aws_iam_role.a", "values.role", "arn:aws:", PART)],
        );
        assert_eq!(
            (o.applied, o.skipped[0].reason.as_str()),
            (0, FILE_UNREADABLE)
        );
        assert!(o.files.is_empty());
        assert_eq!(std::fs::read(d.join("main.tf")).unwrap(), bytes);
    }

    #[test]
    fn a_template_is_edited_and_its_place_resolved_while_a_variable_holds_the_same_text() {
        // The plan has `references` for the attribute, and a variable default holds the
        // same text: the edit is made in the template and its place is named. Only a
        // rescan can say the value came from there (Known Issues).
        let d = dir("template-var");
        std::fs::write(
            d.join("main.tf"),
            "variable \"v\" {\n  default = \"arn:aws:s3:::${x}\"\n}\nresource \"aws_x\" \"a\" {\n  p = \"arn:aws:s3:::${var.b}\"\n}\n",
        )
        .unwrap();
        let p = plan(
            json!([res("aws_x.a", "p", json!({"references": ["var.b"]}))]),
            json!({}),
        );
        let o = fix(&p, &d, &[change("aws_x.a", "values.p", "arn:aws:", PART)]);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        assert_eq!(o.resolved.len(), 1);
        assert_eq!(o.resolved[0].edits[0].1, 5);
        let new = &o
            .files
            .iter()
            .find(|f| f.path.ends_with("main.tf"))
            .unwrap()
            .new;
        // The variable default is not touched.
        assert!(new.contains("default = \"arn:aws:s3:::${x}\""), "{new}");
    }

    #[test]
    fn a_file_that_nests_too_deeply_or_is_too_large_stops_the_module_with_its_reason() {
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let c = [change("aws_iam_role.a", "values.role", "arn:aws:", PART)];
        // 200,000 levels of strings in interpolations, a size that overflows the stack of
        // a reader without a limit.
        let n = 200_000;
        let d = dir("nested");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        std::fs::write(
            d.join("deep.tf"),
            format!("a = {}x{}\n", "\"${".repeat(n), "}\"".repeat(n)),
        )
        .unwrap();
        let o = fix(&p, &d, &c);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, NESTED));
        let d = dir("large");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        let big = "#".repeat(1 << 20) + "\n";
        std::fs::write(d.join("big.tf"), big.repeat(9)).unwrap();
        let o = fix(&p, &d, &c);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, TOO_LARGE));
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_tf_file_is_read_and_edited_at_its_target_only_under_a_scanned_path() {
        use std::os::unix::fs::symlink;
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let c = [change("aws_iam_role.a", "values.role", "arn:aws:", PART)];
        let d = dir("links");
        let (root, common) = (d.join("root"), d.join("common"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&common).unwrap();
        std::fs::write(common.join("main.tf"), MAIN).unwrap();
        std::fs::write(common.join("vars.tf"), "variable \"v\" {}\n").unwrap();
        // The resource is in a file that is a link, and a second link goes nowhere.
        symlink("../common/main.tf", root.join("main.tf")).unwrap();
        symlink("../common/vars.tf", root.join("vars.tf")).unwrap();
        symlink("../gone/backend.tf", root.join("backend.tf")).unwrap();
        let both = [root.clone(), common.clone()];
        let reach = Reach {
            original: Some(&root),
            allowed: &both,
            copy: false,
            top: None,
        };
        let o = fix_with(&p, &root, &c, &reach);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        let at: Vec<&PathBuf> = o.files.iter().map(|f| &f.path).collect();
        assert!(at.iter().any(|f| f.ends_with("common/main.tf")), "{at:?}");
        assert!(at.iter().all(|f| !f.ends_with("root/main.tf")), "{at:?}");
        // The link is never written through: the edit is made on the file it names.
        assert!(
            std::fs::symlink_metadata(root.join("main.tf"))
                .unwrap()
                .is_symlink()
        );
        // A target outside every scanned path: nothing in the module is edited.
        let only_root = [root.clone()];
        let reach = Reach {
            original: Some(&root),
            allowed: &only_root,
            copy: false,
            top: None,
        };
        let o = fix_with(&p, &root, &c, &reach);
        assert_eq!((o.applied, o.files.len()), (0, 0));
        assert_eq!(o.skipped[0].reason, LINK_OUTSIDE);
        // In a copy only the copy counts.
        let reach = Reach {
            original: Some(&root),
            allowed: &both,
            copy: true,
            top: None,
        };
        let o = fix_with(&p, &root, &c, &reach);
        assert_eq!(o.skipped[0].reason, LINK_OUTSIDE);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_in_the_directory_is_edited_once_whatever_the_number_of_links() {
        use std::os::unix::fs::symlink;
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let c = [change("aws_iam_role.a", "values.role", "arn:aws:", PART)];
        let d = dir("links-in");
        std::fs::write(d.join("real.tf"), MAIN).unwrap();
        symlink("real.tf", d.join("again.tf")).unwrap();
        let o = fix(&p, &d, &c);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        assert_eq!(o.files.iter().filter(|f| f.old.is_some()).count(), 1);
    }

    #[test]
    fn a_local_module_is_edited_where_it_is_and_one_outside_the_directory_is_not() {
        let d = dir("local");
        std::fs::create_dir_all(d.join("root/modules/net")).unwrap();
        std::fs::write(
            d.join("root/modules/net/main.tf"),
            "resource \"aws_x\" \"a\" {\n  p = \"arn:aws:s3:::a-$${HOME}\"\n}\n",
        )
        .unwrap();
        let p = plan(
            json!([]),
            json!({
                "net": {"source": "./modules/net", "module": {"resources": [res("aws_x.a", "p", lit("arn:aws:s3:::a-${HOME}"))]}},
                "up": {"source": "../shared", "module": {"resources": [res("aws_x.a", "p", lit("arn:aws:s3:::a-${HOME}"))]}}
            }),
        );
        let o = fix(
            &p,
            &d.join("root"),
            &[
                change("module.net[0].aws_x.a", "values.p", "arn:aws:", PART),
                change("module.up.aws_x.a", "values.p", "arn:aws:", PART),
            ],
        );
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        assert_eq!(
            o.skipped[0].reason,
            "module is outside the configuration directory"
        );
        let net = o
            .files
            .iter()
            .find(|f| f.path.ends_with("net/main.tf"))
            .unwrap();
        // The escaped `$${` stays as it was.
        assert!(
            net.new
                .contains("\"arn:${data.aws_partition.current.partition}:s3:::a-$${HOME}\""),
            "{}",
            net.new
        );
        assert!(o.files.iter().any(|f| f.path.ends_with("net/esc_data.tf")));
    }

    #[cfg(unix)]
    #[test]
    fn a_module_path_through_a_link_resolves_like_the_file_system() {
        use std::os::unix::fs::symlink;
        let tf = "resource \"aws_x\" \"a\" {\n  p = \"arn:aws:s3:::a\"\n}\n";
        let p = plan(
            json!([]),
            json!({"net": {"source": "./modules/link/../net", "module": {"resources": [res("aws_x.a", "p", lit("arn:aws:s3:::a"))]}}}),
        );
        let c = [change("module.net.aws_x.a", "values.p", "arn:aws:", PART)];
        // `link/..` is the parent of the link's target, not of the link.
        for (name, target, real, inside) in [
            ("inside", "../real/deep", "app/real/net", true),
            ("outside", "../../ext/deep", "ext/net", false),
        ] {
            let d = dir(&format!("dotdot-{name}"));
            for m in [real, "app/modules/net"] {
                std::fs::create_dir_all(d.join(m)).unwrap();
            }
            let deep = real.replace("net", "deep");
            std::fs::create_dir_all(d.join(&deep)).unwrap();
            std::fs::write(d.join(real).join("main.tf"), tf).unwrap();
            std::fs::write(d.join("app/modules/net/main.tf"), tf).unwrap();
            symlink(target, d.join("app/modules/link")).unwrap();
            let o = fix(&p, &d.join("app"), &c);
            let decoy = o
                .files
                .iter()
                .any(|f| f.path.to_string_lossy().contains("modules/net"));
            assert!(!decoy, "{name}: the decoy is edited: {:?}", o.files);
            if inside {
                assert_eq!(o.applied, 1, "{name}: {:?}", o.skipped);
                assert!(
                    o.files.iter().any(|f| f.path.ends_with("real/net/main.tf")),
                    "{:?}",
                    o.files.iter().map(|f| &f.path).collect::<Vec<_>>()
                );
            } else {
                assert_eq!(o.applied, 0);
                assert_eq!(o.skipped[0].reason, OUTSIDE, "{:?}", o.skipped);
            }
        }
    }

    #[test]
    fn one_literal_of_a_module_called_twice_is_one_edit_and_no_report_entry() {
        let d = dir("module-called-twice");
        std::fs::create_dir_all(d.join("modules/net")).unwrap();
        std::fs::write(
            d.join("modules/net/main.tf"),
            "resource \"aws_x\" \"a\" {\n  p = \"arn:aws:s3:::a\"\n}\n",
        )
        .unwrap();
        let call = json!({"source": "./modules/net", "module": {"resources": [res("aws_x.a", "p", lit("arn:aws:s3:::a"))]}});
        let p = plan(json!([]), json!({"one": call.clone(), "two": call}));
        let o = fix(
            &p,
            &d,
            &[
                change("module.one.aws_x.a", "values.p", "arn:aws:", PART),
                change("module.two.aws_x.a", "values.p", "arn:aws:", PART),
            ],
        );
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        // One edit, two places, both at line 2 of the module's file.
        let resolved: Vec<(&str, usize)> = o
            .resolved
            .iter()
            .map(|r| (r.logical_id.as_str(), r.edits[0].1))
            .collect();
        assert_eq!(
            resolved,
            [("module.one.aws_x.a", 2), ("module.two.aws_x.a", 2)]
        );
    }

    #[test]
    fn a_module_outside_the_directory_is_edited_only_where_the_scan_reaches() {
        let d = dir("reach");
        std::fs::create_dir_all(d.join("root")).unwrap();
        std::fs::create_dir_all(d.join("shared")).unwrap();
        std::fs::create_dir_all(d.join("copy")).unwrap();
        let tf = "resource \"aws_x\" \"a\" {\n  p = \"arn:aws:s3:::a\"\n}\n";
        std::fs::write(d.join("shared/main.tf"), tf).unwrap();
        std::fs::write(d.join("root/main.tf"), "").unwrap();
        std::fs::write(d.join("copy/main.tf"), "").unwrap();
        let p = plan(
            json!([]),
            json!({"up": {"source": "../shared", "module": {"resources": [res("aws_x.a", "p", lit("arn:aws:s3:::a"))]}}}),
        );
        let c = [change("module.up.aws_x.a", "values.p", "arn:aws:", PART)];
        let all = [d.to_path_buf()];
        let only_root = [d.join("root")];
        // In place, under a scanned path.
        let r = Reach {
            original: Some(&d.join("root")),
            allowed: &all,
            copy: false,
            top: None,
        };
        let o = fix_with(&p, &d.join("root"), &c, &r);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        assert!(o.files.iter().any(|f| f.path.ends_with("shared/main.tf")));
        assert!(
            o.files
                .iter()
                .any(|f| f.path.ends_with("shared/esc_data.tf"))
        );
        // Not under a scanned path.
        let r = Reach {
            allowed: &only_root,
            ..r.clone()
        };
        let o = fix_with(&p, &d.join("root"), &c, &r);
        assert_eq!(o.skipped[0].reason, OUTSIDE);
        // In a copy: the module is not there.
        let r = Reach {
            allowed: &all,
            copy: true,
            ..r.clone()
        };
        let o = fix_with(&p, &d.join("copy"), &c, &r);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, OUTSIDE));
        let r = Reach {
            allowed: &only_root,
            ..r.clone()
        };
        let o = fix_with(&p, &d.join("copy"), &c, &r);
        assert_eq!(o.skipped[0].reason, OUTSIDE);
        // A copy that holds the module where the original has it: edited there.
        std::fs::create_dir_all(d.join("out/root")).unwrap();
        std::fs::create_dir_all(d.join("out/shared")).unwrap();
        std::fs::write(d.join("out/root/main.tf"), "").unwrap();
        std::fs::write(d.join("out/shared/main.tf"), tf).unwrap();
        let r = Reach {
            allowed: &all,
            copy: true,
            top: Some(&d.join("out")),
            ..r.clone()
        };
        let o = fix_with(&p, &d.join("out/root"), &c, &r);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        assert!(
            o.files
                .iter()
                .all(|f| f.path.starts_with(d.join("out/shared")))
        );
        // A copy without it, or a module no scanned path holds: the same reason.
        let o = fix_with(
            &p,
            &d.join("out/root"),
            &c,
            &Reach {
                top: Some(&d.join("copy")),
                ..r.clone()
            },
        );
        assert_eq!(o.skipped[0].reason, OUTSIDE);
        let o = fix_with(
            &p,
            &d.join("out/root"),
            &c,
            &Reach {
                allowed: &only_root,
                ..r
            },
        );
        assert_eq!(o.skipped[0].reason, OUTSIDE);
    }

    #[test]
    fn the_region_attribute_follows_the_providers_lock_file() {
        let d = dir("lock");
        std::fs::write(
            d.join("main.tf"),
            "resource \"aws_x\" \"a\" {\n  p = \"eu-west-1\"\n}\n",
        )
        .unwrap();
        let p = plan(json!([res("aws_x.a", "p", lit("eu-west-1"))]), json!({}));
        let c = [change(
            "aws_x.a",
            "values.p",
            "eu-west-1",
            "${data.aws_region.current.region}",
        )];
        let new = |d: &Path| {
            fix(&p, d, &c)
                .files
                .into_iter()
                .map(|f| f.new)
                .collect::<String>()
        };
        assert!(new(&d).contains(".current.region}"));
        std::fs::write(
            d.join(".terraform.lock.hcl"),
            "provider \"registry.terraform.io/hashicorp/aws\" {\n  version = \"5.31.0\"\n}\n",
        )
        .unwrap();
        let text = new(&d);
        assert!(text.contains(".current.name}"), "{text}");
        assert!(!text.contains(".region}"));
        std::fs::write(
            d.join(".terraform.lock.hcl"),
            "provider \"registry.terraform.io/hashicorp/aws\" {\n  version = \"6.2.0\"\n}\n",
        )
        .unwrap();
        assert!(new(&d).contains(".current.region}"));
    }

    #[test]
    fn an_existing_companion_file_without_the_data_source_stops_the_edit() {
        let d = dir("clash");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        std::fs::write(d.join(COMPANION), "# mine\n").unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[change("aws_iam_role.a", "values.role", "arn:aws:", PART)],
        );
        assert_eq!(o.skipped[0].reason, COMPANION_FILE);
        assert!(o.files.is_empty());
    }

    fn write_all(o: &Outcome) {
        for f in &o.files {
            std::fs::write(&f.path, &f.new).unwrap();
        }
    }

    #[test]
    fn the_literal_must_be_where_the_plan_path_says_by_block_name_index_and_attribute() {
        let src = "resource \"aws_x\" \"a\" {\n  name = \"arn:aws:top\"\n  rule {\n    name = \"arn:aws:first\"\n  }\n  rule {\n    name = \"arn:aws:second\"\n  }\n}\n";
        let d = dir("exact");
        std::fs::write(d.join("main.tf"), src).unwrap();
        let expressions = json!({
            "name": lit("arn:aws:top"),
            "tags": lit("x"),
            "rule": [{"name": lit("arn:aws:first")}, {"name": lit("arn:aws:second")}]
        });
        let p = json!({"configuration": {"root_module": {"resources": [
            {"address": "aws_x.a", "mode": "managed", "expressions": expressions}
        ]}}});
        let run = |path: &str, find: &str| {
            let o = fix(&p, &d, &[change("aws_x.a", path, find, PART)]);
            (o.applied, o.skipped.first().map(|s| s.reason.clone()))
        };
        // The right attribute, block and index.
        assert_eq!(run("values.name", "arn:aws:top"), (1, None));
        assert_eq!(run("values.rule[0].name", "arn:aws:first"), (1, None));
        assert_eq!(run("values.rule[1].name", "arn:aws:second"), (1, None));
        // The same attribute name in another place: not edited. `name` of a block is not
        // `tags.name`, nor the `name` of the block the plan does not name.
        for (path, find) in [
            ("values.tags.name", "arn:aws:first"),
            ("values.rule[1].name", "arn:aws:first"),
            ("values.rule[0].name", "arn:aws:second"),
            ("values.rule[0].name", "arn:aws:top"),
            ("values.name", "arn:aws:first"),
        ] {
            let (applied, why) = run(path, find);
            assert_eq!(applied, 0, "{path} {find}");
            assert!(why.is_some(), "{path} {find}");
        }
    }

    #[test]
    fn a_data_source_with_a_provider_alias_is_not_the_one_the_replacement_reads() {
        let d = dir("alias");
        std::fs::write(
            d.join("main.tf"),
            format!("{MAIN}\ndata \"aws_partition\" \"current\" {{\n  provider = aws.other\n}}\n"),
        )
        .unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[change("aws_iam_role.a", "values.role", "arn:aws:", PART)],
        );
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, DATA_ALIAS));
        assert!(o.files.is_empty());
    }

    #[test]
    fn extending_a_file_with_mixed_line_endings_keeps_every_line_as_it_is() {
        let d = dir("mixed");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        // The marker file has both endings; its last line ends with CRLF.
        let mixed = format!("{MARKER}\n\ndata \"aws_partition\" \"current\" {{}}\r\n");
        std::fs::write(d.join(COMPANION), &mixed).unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let region = "${data.aws_region.current.region}";
        let c = [change(
            "aws_iam_role.a",
            "values.role",
            "arn:aws:iam",
            &format!("arn:${{data.aws_partition.current.partition}}:iam-{region}"),
        )];
        let o = fix(&p, &d, &c);
        let new = &o
            .files
            .iter()
            .find(|f| f.path.ends_with(COMPANION))
            .unwrap()
            .new;
        assert!(
            new.starts_with(&mixed),
            "the lines that are there stay: {new:?}"
        );
        assert!(
            new.ends_with("data \"aws_region\" \"current\" {}\r\n"),
            "{new:?}"
        );
        // An LF file stays LF.
        let lf = extend("a\n", "\ndata \"x\" \"y\" {}\n");
        assert_eq!(lf, "a\n\ndata \"x\" \"y\" {}\n");
        // A file that does not end in a line break gets one, in the style of its last line.
        assert_eq!(extend("a\r\nb", "c\n"), "a\r\nb\r\nc\r\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_nothing_named_like_the_companion_file_is_not_replaced() {
        let d = dir("brokencompanion");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        std::os::unix::fs::symlink("gone.tf", d.join(COMPANION)).unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[change("aws_iam_role.a", "values.role", "arn:aws:", PART)],
        );
        assert_eq!(
            (o.applied, o.skipped[0].reason.as_str()),
            (0, COMPANION_FILE)
        );
        assert!(o.files.is_empty());
        assert!(
            std::fs::symlink_metadata(d.join(COMPANION))
                .unwrap()
                .is_symlink()
        );
    }

    #[test]
    fn a_companion_file_this_tool_wrote_is_extended_with_what_is_missing() {
        let d = dir("extend");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        let both = format!("{MARKER}\n\ndata \"aws_partition\" \"current\" {{}}\n");
        std::fs::write(d.join(COMPANION), &both).unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/eu-west-1")
            )]),
            json!({}),
        );
        let region = "${data.aws_region.current.region}";
        let src = MAIN.replacen("role/a\"", "role/eu-west-1\"", 1);
        std::fs::write(d.join("main.tf"), src).unwrap();
        let c = [
            change("aws_iam_role.a", "values.role", "arn:aws:", PART),
            change("aws_iam_role.a", "values.role", "eu-west-1", region),
        ];
        let o = fix(&p, &d, &c);
        assert_eq!((o.applied, o.skipped.len()), (2, 0), "{:?}", o.skipped);
        let data = o
            .files
            .iter()
            .find(|f| f.path.ends_with(COMPANION))
            .unwrap();
        assert_eq!(data.old.as_deref(), Some(both.as_str()));
        // Only the missing block is added; what was there stays as it was.
        assert_eq!(
            data.new,
            format!("{both}\ndata \"aws_region\" \"current\" {{}}\n")
        );
    }

    #[test]
    fn extending_the_companion_file_twice_changes_nothing_the_second_time() {
        let d = dir("idem");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        let p = plan(
            json!([
                res(
                    "aws_iam_role.a",
                    "role",
                    lit("arn:aws:iam::123456789012:role/a")
                ),
                res(
                    "aws_iam_role.b",
                    "role",
                    lit("arn:aws:iam::123456789012:role/b")
                )
            ]),
            json!({}),
        );
        let a = [change("aws_iam_role.a", "values.role", "arn:aws:", PART)];
        let o = fix(&p, &d, &a);
        assert!(
            o.files
                .iter()
                .any(|f| f.path.ends_with(COMPANION) && f.old.is_none())
        );
        write_all(&o);
        let first = std::fs::read_to_string(d.join(COMPANION)).unwrap();
        assert!(first.starts_with(MARKER));
        // The second edit reads the same data source: the file is not in the result.
        let b = [change("aws_iam_role.b", "values.role", "arn:aws:", PART)];
        let o = fix(&p, &d, &b);
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        assert!(o.files.iter().all(|f| !f.path.ends_with(COMPANION)));
        write_all(&o);
        assert_eq!(std::fs::read_to_string(d.join(COMPANION)).unwrap(), first);
        // A new need extends the file once; running that edit again adds nothing.
        std::fs::write(
            d.join("c.tf"),
            "resource \"aws_x\" \"c\" {\n  p = \"eu-west-1\"\n}\n",
        )
        .unwrap();
        let p = plan(json!([res("aws_x.c", "p", lit("eu-west-1"))]), json!({}));
        let r = [change(
            "aws_x.c",
            "values.p",
            "eu-west-1",
            "${data.aws_region.current.region}",
        )];
        let o = fix(&p, &d, &r);
        write_all(&o);
        let second = std::fs::read_to_string(d.join(COMPANION)).unwrap();
        assert_eq!(second.matches("data \"aws_region\"").count(), 1);
        assert!(second.starts_with(&first));
        std::fs::write(
            d.join("c.tf"),
            "resource \"aws_x\" \"c\" {\n  p = \"eu-west-1\"\n}\n",
        )
        .unwrap();
        let o = fix(&p, &d, &r);
        assert!(o.files.iter().all(|f| !f.path.ends_with(COMPANION)));
        write_all(&o);
        assert_eq!(std::fs::read_to_string(d.join(COMPANION)).unwrap(), second);
    }

    #[test]
    fn a_companion_file_in_crlf_is_extended_in_crlf_and_one_without_the_marker_is_refused() {
        let d = dir("crlf-companion");
        std::fs::write(d.join("main.tf"), MAIN).unwrap();
        std::fs::write(d.join(COMPANION), format!("{MARKER}\r\n")).unwrap();
        let p = plan(
            json!([res(
                "aws_iam_role.a",
                "role",
                lit("arn:aws:iam::123456789012:role/a")
            )]),
            json!({}),
        );
        let c = [change("aws_iam_role.a", "values.role", "arn:aws:", PART)];
        let o = fix(&p, &d, &c);
        let data = o
            .files
            .iter()
            .find(|f| f.path.ends_with(COMPANION))
            .unwrap();
        assert!(
            data.new
                .contains("\r\ndata \"aws_partition\" \"current\" {}\r\n")
        );
        assert!(!data.new.replace("\r\n", "").contains('\n'));
        // The marker must be the first line.
        std::fs::write(d.join(COMPANION), format!("# mine\n{MARKER}\n")).unwrap();
        assert_eq!(fix(&p, &d, &c).skipped[0].reason, COMPANION_FILE);
    }

    #[test]
    fn instances_of_one_resource_are_one_edit_and_a_literal_in_a_map_is_found() {
        let d = dir("count");
        std::fs::write(
            d.join("main.tf"),
            "resource \"aws_x\" \"a\" {\n  count = 2\n  tags = {\n    Arn = \"arn:aws:s3:::a\"\n  }\n}\n",
        )
        .unwrap();
        let p = plan(
            json!([res(
                "aws_x.a",
                "tags",
                json!({"constant_value": {"Arn": "arn:aws:s3:::a"}})
            )]),
            json!({}),
        );
        let o = fix(
            &p,
            &d,
            &[
                change("aws_x.a[0]", "values.tags.Arn", "arn:aws:", PART),
                change("aws_x.a[1]", "values.tags.Arn", "arn:aws:", PART),
            ],
        );
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
    }

    #[test]
    fn two_edits_in_one_literal_do_not_overlap_and_two_on_the_same_text_do() {
        let d = dir("overlap");
        std::fs::write(
            d.join("main.tf"),
            "resource \"aws_x\" \"a\" {\n  p = \"arn:aws:s3:::b-eu-west-1\"\n}\n",
        )
        .unwrap();
        let p = plan(
            json!([res("aws_x.a", "p", lit("arn:aws:s3:::b-eu-west-1"))]),
            json!({}),
        );
        let both = [
            change("aws_x.a", "values.p", "arn:aws:", PART),
            change(
                "aws_x.a",
                "values.p",
                "eu-west-1",
                "${data.aws_region.current.region}",
            ),
        ];
        let o = fix(&p, &d, &both);
        assert_eq!(o.applied, 2, "{:?}", o.skipped);
        let again = [
            change("aws_x.a", "values.p", "arn:aws:", PART),
            change("aws_x.a", "values.p", "arn:aws:", "arn:other:"),
        ];
        let o = fix(&p, &d, &again);
        assert_eq!(
            (o.applied, o.skipped[0].reason.as_str()),
            (1, "edits overlap")
        );
    }

    #[test]
    fn line_endings_and_a_byte_order_mark_stay_as_they_were() {
        let d = dir("crlf");
        let src = "\u{feff}resource \"aws_x\" \"a\" {\r\n  p = \"arn:aws:s3:::a\"\r\n}\r\n";
        std::fs::write(d.join("main.tf"), src).unwrap();
        let p = plan(
            json!([res("aws_x.a", "p", lit("arn:aws:s3:::a"))]),
            json!({}),
        );
        let o = fix(&p, &d, &[change("aws_x.a", "values.p", "arn:aws:", PART)]);
        let main = o
            .files
            .iter()
            .find(|f| f.path.ends_with("main.tf"))
            .unwrap();
        assert_eq!(
            main.new,
            "\u{feff}resource \"aws_x\" \"a\" {\r\n  p = \"arn:${data.aws_partition.current.partition}:s3:::a\"\r\n}\r\n"
        );
    }
}
