//! `scan --fix` for CDK source: the `fix` edits of a cloud assembly's report, made in
//! the TypeScript files of the app that synthesized it.
//!
//! The assembly only holds what the app produced, so the edit is found by its text: the
//! literal of the edit in the string and template literals of the app's source. An edit
//! is made only when the literal is in the source exactly as often as the report names
//! constructs that have it, so each literal is one construct's. The literal becomes a
//! template literal with the replacement in it, and `Aws` or `Stack` comes from the CDK
//! library import. Nothing here runs the app, `npm` or `cdk synth`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use regex_lite::{Captures, Regex};

use super::ts::{self, Bound, Kind};
use super::{FileChange, Outcome, Skipped};
use crate::remediation::{RequiredChange, Tier};

const NOT_TYPESCRIPT: &str = "only TypeScript apps are edited";
const NO_APP: &str = "cdk.json has no app command";
const NOT_FOUND: &str = "not found in source";
/// `not found in source` for a partition string, when the app's `cdk.json` sets the flag
/// that makes the CDK library write `arn:aws:` itself.
pub const LIBRARY_STRING: &str = "string written by the CDK library, see enablePartitionLiterals";
/// The feature flag that makes the CDK library write partition literals.
const PARTITION_FLAG: &str = "@aws-cdk/core:enablePartitionLiterals";
const NOT_UNIQUE: &str = "source location not unique";
const CONDITION: &str = "value used in a condition or key";
const NO_CDK: &str = "literal is in a file without CDK code";
const UNREADABLE: &str = "a source file cannot be read";
const NOT_READ: &str = "a source file that may hold it is not read";
const NOT_UTF8: &str = "a source file is not UTF-8";
const TAKEN: &str = "a name the replacement needs is already used";
const NO_LIBRARY: &str = "aws-cdk-lib is not a dependency";
const ESCAPE: &str = "literal has an escape a template cannot take";
const NOT_TEMPLATE: &str = "the replacement is not a template expression";
const DIFFERENT: &str = "places of one literal need different replacements";
const SEVERAL: &str = "literal is in several files and not all can be edited";
const OVERLAP: &str = "edits overlap";
const NOT_SOUND: &str = "the edited file does not parse";
/// A cdk-nag suppression (`appliesTo`, a string or a `regex`) that names the text an
/// edit replaced. It is not edited; after the edit it no longer matches, and the next
/// `cdk synth` with cdk-nag may fail.
pub const SUPPRESSION: &str = "a cdk-nag suppression holds the old text";

/// The module the CDK constructs library comes from.
const LIBRARY: &str = "aws-cdk-lib";
/// Directories no search looks in.
const SKIP: &[&str] = &["node_modules", "cdk.out", "build", "dist", "__tests__"];
/// What is read of an app: how many files, how many bytes of them are kept, and the
/// largest file.
struct Limits {
    files: usize,
    kept: u64,
    file: u64,
}

const LIMITS: Limits = Limits {
    files: 20_000,
    kept: 256 << 20,
    file: crate::fix::MAX_SOURCE_BYTES,
};
const TOO_MANY: &str = "too many source files";
const TOO_BIG: &str = "a source file is too large";

/// The spans edited so far: file, start, end and the text that replaces them.
type Taken = Vec<(usize, usize, usize, String)>;

/// A source file of the app.
struct Src {
    path: PathBuf,
    text: String,
    lx: Option<ts::Lexed>,
    /// The bytes are valid UTF-8. A file that is not is kept as lossy text, only so that
    /// a literal in it is counted; it is never lexed and never edited.
    utf8: bool,
    imports: Vec<ts::Import>,
    /// It imports the CDK library, so what it builds is part of a stack.
    cdk: bool,
}

/// The edits of one literal with one replacement, and the constructs that have it.
struct Group {
    /// The text looked for in the source: the string the edit is in, as the template
    /// holds it, or the edit's own text when that is not known.
    needle: String,
    /// `needle` is the whole string the template holds at the edit's path, so a source
    /// template literal can be matched by its fixed text.
    whole: bool,
    /// The edit's path ends in the first element of an `Fn::Join`, so the needle is only
    /// the start of the string a template literal makes.
    fragment: bool,
    find: String,
    with: String,
    places: BTreeSet<String>,
    by: Vec<(String, String, String)>,
    /// Per entry of `by`: its place, and for a fragment the whole `Fn::Join` it starts,
    /// as text with `\u{0}` where a token is.
    joins: Vec<(String, Option<String>)>,
}

/// One place of a literal in the source.
#[derive(Clone)]
struct Occ {
    file: usize,
    lit: usize,
    /// Where each `find` to edit starts in the file.
    edits: Vec<usize>,
    /// An identical copy beyond as many literals as the report names places: edited by
    /// the copies rule, but not a place the report proves.
    extra: bool,
}

/// The names a file gets from the CDK library: how the replacement refers to each, and
/// the names its import has to add.
#[derive(Default)]
struct Names {
    local: BTreeMap<String, String>,
    add: BTreeSet<String>,
}

/// An edit of a file: the span `start..end` becomes `text`.
struct Splice {
    start: usize,
    end: usize,
    text: String,
}

/// The string at `path` of the resource `logical_id`, which `leaf` reads from the
/// template the report is of.
pub type Leaf<'a> = &'a dyn Fn(&str, &str) -> Option<String>;

/// The string at `path` (`Properties.A.B[0]`) of a resource's properties, or at
/// `Value...` of an output, whose properties are its value.
pub fn string_at(properties: &serde_json::Value, path: &str) -> Option<String> {
    let rest = path
        .strip_prefix("Properties")
        .or_else(|| path.strip_prefix("Value"))?;
    let mut node = properties;
    for seg in rest.split(['.', '[', ']']).filter(|s| !s.is_empty()) {
        node = match seg.parse::<usize>() {
            Ok(i) if node.is_array() => node.get(i)?,
            _ => node.get(seg)?,
        };
    }
    if let Some(s) = node.as_str() {
        return Some(s.to_string());
    }
    // The pieces of an `Fn::Join` with an empty delimiter (`...Fn::Join[1]`), as one
    // string with `\u{0}` for each piece that is not a string.
    let joined = path
        .strip_suffix("[1]")
        .filter(|p| p.ends_with("Fn::Join"))
        .is_some_and(|p| string_at(properties, &format!("{p}[0]")).as_deref() == Some(""));
    let pieces = node.as_array().filter(|_| joined)?;
    Some(
        pieces
            .iter()
            .map(|p| p.as_str().unwrap_or("\u{0}"))
            .collect(),
    )
}

/// The `fix` edits of `changes`, made in the app under `root`, the directory that holds
/// `cdk.json`.
pub fn fix(root: &Path, changes: &[RequiredChange], leaf: Leaf<'_>) -> Outcome {
    fix_in(root, changes, leaf, &LIMITS)
}

fn fix_in(root: &Path, changes: &[RequiredChange], leaf: Leaf<'_>, limits: &Limits) -> Outcome {
    let mut out = Outcome::default();
    let language = language(root);
    let mut groups: BTreeMap<(String, String, String, bool), Group> = BTreeMap::new();
    for c in changes.iter().filter(|c| c.tier == Tier::Fix) {
        for e in &c.edits {
            let skip = |reason: &str, flag: bool| Skipped {
                logical_id: c.logical_id.clone(),
                path: e.path.clone(),
                find: e.find.clone(),
                reason: reason.into(),
                flag,
            };
            let Some(r) = &e.replace else {
                out.skipped
                    .push(skip("the owner decides the replacement", false));
                continue;
            };
            if let Err(why) = language {
                out.skipped.push(skip(why, false));
            } else if e.find.is_empty() || !r.cdk.contains("${") {
                out.skipped.push(skip(NOT_TEMPLATE, false));
            } else {
                let whole = leaf(&c.logical_id, &e.path).filter(|v| v.contains(&e.find));
                let needle = whole.clone().unwrap_or_else(|| e.find.clone());
                let fragment = whole.is_some() && e.path.ends_with("Fn::Join[1][0]");
                let g = groups
                    .entry((needle.clone(), e.find.clone(), r.cdk.clone(), fragment))
                    .or_insert_with(|| Group {
                        whole: whole.is_some(),
                        fragment,
                        needle,
                        find: e.find.clone(),
                        with: r.cdk.clone(),
                        places: BTreeSet::new(),
                        by: Vec::new(),
                        joins: Vec::new(),
                    });
                g.places.insert(place(c));
                g.by.push((c.logical_id.clone(), e.path.clone(), e.find.clone()));
                let join = fragment
                    .then(|| e.path.strip_suffix("[0]"))
                    .flatten()
                    .and_then(|parent| leaf(&c.logical_id, parent));
                g.joins.push((place(c), join));
            }
        }
    }
    if groups.is_empty() {
        return out;
    }
    let finds: Vec<&str> = groups.values().map(|g| g.find.as_str()).collect();
    let (files, unread) = match load(root, &finds, limits) {
        Ok(f) => f,
        Err(why) => {
            for g in groups.into_values() {
                reject(&g, why, false, &mut out.skipped);
            }
            return out;
        }
    };
    let library = std::fs::read_to_string(root.join("package.json"))
        .is_ok_and(|p| p.contains(&format!("\"{LIBRARY}\"")));
    let mut accepted: Vec<(Group, Vec<Occ>)> = Vec::new();
    let mut taken: Taken = Vec::new();
    let mut adds: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    // The counting rule first: a literal is edited when it is in the source as often as
    // the report names constructs that have it.
    let mut retry: Vec<Group> = Vec::new();
    for g in groups.into_values() {
        match check(&g, &files, library, &taken) {
            // A fragment's literals must also be able to make the whole `Fn::Join`; when
            // one cannot, the counts matched by chance and every copy is looked at.
            Ok((occs, _)) if g.fragment && !fits_all(&g, &occs, &files) => retry.push(g),
            Ok((occs, names)) => accept(g, occs, names, &mut taken, &mut accepted, &mut adds),
            Err((NOT_UNIQUE | NOT_FOUND, _)) if g.whole => retry.push(g),
            Err((reason, flag)) => reject(&g, reason, flag, &mut out.skipped),
        }
    }
    // Then every identical copy: all the literals that can produce the places of a group
    // are edited, when each needs the same replacement.
    let mut found: Vec<(Group, Vec<Occ>)> = Vec::new();
    for mut g in retry {
        let mut cands = candidates(&g, &files);
        if g.fragment && !cands.is_empty() {
            cands = split_fit(&mut g, cands, &files, &mut out.skipped);
            if g.by.is_empty() {
                continue;
            }
        }
        let cands = copies(&g, cands, &files, root);
        // Fewer literals than places is one constant for several constructs, unless a
        // file that is not read may hold the others: then it is not known which places
        // the edit fixes.
        if !cands.is_empty() && cands.len() < g.places.len() && unread_holds(&unread, &g.needle) {
            reject(&g, NOT_READ, false, &mut out.skipped);
            continue;
        }
        if cands.is_empty() {
            let (reason, flag) = if occurrences(&g, &files) == 0 {
                (NOT_FOUND, true)
            } else {
                (NOT_UNIQUE, false)
            };
            reject(&g, reason, flag, &mut out.skipped);
        } else {
            found.push((g, cands));
        }
    }
    let mut wanted: BTreeMap<(usize, usize), BTreeSet<(usize, String)>> = BTreeMap::new();
    for (g, occs) in &found {
        for o in occs {
            for &at in &o.edits {
                wanted
                    .entry((o.file, at))
                    .or_default()
                    .insert((g.find.len(), g.with.clone()));
            }
        }
    }
    for (g, occs) in found {
        let in_files = occs.iter().map(|o| o.file).collect::<BTreeSet<_>>().len();
        let conflict = occs
            .iter()
            .any(|o| o.edits.iter().any(|&at| wanted[&(o.file, at)].len() > 1));
        let verdict = if conflict {
            Err((DIFFERENT, false))
        } else {
            verify(&g, occs, &files, library, &taken)
        };
        match verdict {
            Ok((occs, names)) => accept(g, occs, names, &mut taken, &mut accepted, &mut adds),
            Err((reason, flag)) => {
                let reason = if in_files > 1 && reason != DIFFERENT {
                    SEVERAL
                } else {
                    reason
                };
                reject(&g, reason, flag, &mut out.skipped);
            }
        }
    }
    // A file whose edited text does not read as TypeScript drops its groups, and the
    // rest is built again.
    loop {
        let built = build(&files, &accepted, &adds);
        let broken: BTreeSet<usize> = built
            .iter()
            .filter(|(_, (_, ok))| !ok)
            .map(|(&f, _)| f)
            .collect();
        if broken.is_empty() {
            for (f, (text, _)) in built {
                out.files.push(FileChange {
                    path: files[f].path.clone(),
                    old: Some(files[f].text.clone()),
                    new: text,
                });
            }
            break;
        }
        let (keep, drop): (Vec<_>, Vec<_>) = accepted
            .into_iter()
            .partition(|(_, occs)| !occs.iter().any(|o| broken.contains(&o.file)));
        for (g, _) in &drop {
            reject(g, NOT_SOUND, false, &mut out.skipped);
        }
        accepted = keep;
        adds = recompute_adds(&files, &accepted, library);
    }
    suppressions(root, &files, &accepted, &mut out.skipped);
    out.resolved = super::resolved(
        accepted
            .iter()
            .flat_map(|(g, occs)| {
                let edits: Vec<(PathBuf, usize)> =
                    occs.iter()
                        .filter(|o| !o.extra)
                        .map(|o| {
                            let f = &files[o.file];
                            let at = o.edits.first().copied().unwrap_or_else(|| {
                                f.lx.as_ref().map_or(0, |l| l.lits[o.lit].start)
                            });
                            (f.path.clone(), super::line_at(&f.text, at))
                        })
                        .collect();
                g.by.iter().map(move |(id, path, find)| super::Resolved {
                    logical_id: id.clone(),
                    path: path.clone(),
                    find: find.clone(),
                    edits: edits.clone(),
                })
            })
            .collect(),
    );
    out.also = accepted
        .iter()
        .flat_map(|(g, occs)| {
            occs.iter().filter(|o| o.extra).map(|o| {
                let f = &files[o.file];
                let at = o.edits.first().copied().unwrap_or(0);
                (
                    f.path.clone(),
                    super::line_at(&f.text, at),
                    g.needle.clone(),
                )
            })
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let edited: BTreeSet<_> = accepted
        .iter()
        .flat_map(|(_, occs)| {
            occs.iter()
                .map(|o| (o.file, o.lit, o.edits.first().copied()))
        })
        .collect();
    out.applied = edited.len();
    for (file, ..) in &edited {
        *out.edits_in.entry(files[*file].path.clone()).or_default() += 1;
    }
    if partition_literals(root) {
        for s in &mut out.skipped {
            if s.reason == NOT_FOUND && s.find.starts_with("arn:") {
                s.reason = LIBRARY_STRING.into();
            }
        }
    }
    out.skipped
        .sort_by(|a, b| (&a.logical_id, &a.path).cmp(&(&b.logical_id, &b.path)));
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Whether `context` of the app's `cdk.json` sets the partition literals flag to true.
/// The file is read as text; nothing runs.
fn partition_literals(root: &Path) -> bool {
    let Ok(text) =
        crate::reader::read_bounded(&root.join("cdk.json"), crate::reader::MAX_INPUT_BYTES)
    else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    match &doc["context"][PARTITION_FLAG] {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(v) => v == "true",
        _ => false,
    }
}

/// The cdk-nag suppressions that hold the text of an edit that is made: a string literal
/// with `Resource::` in it, as `appliesTo` takes it, that has the replaced text of an
/// edit with the service after it (`arn:aws:s3:`), also written as a regular expression
/// (`\\.` for `.`). Each is named by file and line for the owner; it is not edited.
fn suppressions(
    root: &Path,
    files: &[Src],
    accepted: &[(Group, Vec<Occ>)],
    skipped: &mut Vec<Skipped>,
) {
    // The replaced text and, when a service name and `:` follow it, those too.
    let mut finds: BTreeSet<(String, String)> = BTreeSet::new();
    for (g, occs) in accepted {
        for o in occs {
            let text = &files[o.file].text;
            for &at in &o.edits {
                let after = &text[at + g.find.len()..];
                let service: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                let key = if !service.is_empty() && after[service.len()..].starts_with(':') {
                    format!("{}{service}:", g.find)
                } else {
                    g.find.clone()
                };
                finds.insert((key, g.find.clone()));
            }
        }
    }
    let edited: BTreeSet<(usize, usize)> = accepted
        .iter()
        .flat_map(|(_, occs)| occs.iter().map(|o| (o.file, o.lit)))
        .collect();
    for (n, f) in files.iter().enumerate() {
        let Some(lx) = &f.lx else { continue };
        for (k, lit) in lx.lits.iter().enumerate() {
            if edited.contains(&(n, k)) {
                continue;
            }
            let raw = &f.text[lit.start..lit.end];
            if !raw.contains("Resource::") {
                continue;
            }
            for (key, find) in &finds {
                let forms = [
                    key.clone(),
                    key.replace('.', "\\."),
                    key.replace('.', "\\\\."),
                ];
                if forms.iter().any(|w| raw.contains(w.as_str())) {
                    let line = f.text[..lit.start].matches('\n').count() + 1;
                    let rel = f.path.strip_prefix(root).unwrap_or(&f.path);
                    skipped.push(Skipped {
                        logical_id: "*".into(),
                        path: format!("{}:{line}", rel.display()),
                        find: find.clone(),
                        reason: SUPPRESSION.into(),
                        flag: true,
                    });
                    break;
                }
            }
        }
    }
}

/// Records an accepted group: its spans, the names its files need, and the group.
fn accept(
    g: Group,
    occs: Vec<Occ>,
    names: Vec<(usize, Names)>,
    taken: &mut Taken,
    accepted: &mut Vec<(Group, Vec<Occ>)>,
    adds: &mut BTreeMap<usize, BTreeSet<String>>,
) {
    taken.extend(occs.iter().flat_map(|o| {
        o.edits
            .iter()
            .map(|&at| (o.file, at, at + g.find.len(), g.with.clone()))
            .collect::<Vec<_>>()
    }));
    for (file, n) in names {
        adds.entry(file).or_default().extend(n.add);
    }
    accepted.push((g, occs));
}

/// The literals that can produce the string of a group, for a needle that is the whole
/// string (or its first piece) the template holds. A literal without `${...}` must be
/// that string; a template literal must have fixed text that fits it. Each is one place
/// of the source, whether or not the report names more or fewer places.
fn candidates(g: &Group, files: &[Src]) -> Vec<Occ> {
    let mut out = Vec::new();
    for (n, f) in files.iter().enumerate() {
        let Some(lx) = &f.lx else { continue };
        for (k, lit) in lx.lits.iter().enumerate() {
            let edits = if let [(a, b)] = lit.texts[..] {
                (f.text[a..b] == g.needle).then(|| {
                    g.needle
                        .match_indices(&g.find)
                        .map(|(j, _)| a + j)
                        .collect::<Vec<_>>()
                })
            } else if g.fragment {
                prefix_edits(&f.text, &lit.texts, &g.needle, &g.find)
            } else {
                template_edits(&f.text, &lit.texts, &g.needle, &g.find)
            };
            if let Some(edits) = edits.filter(|e| !e.is_empty()) {
                out.push(Occ {
                    file: n,
                    lit: k,
                    edits,
                    extra: false,
                });
            }
        }
    }
    out
}

/// Words of a file or directory name that make it test code.
const TEST_WORDS: &[&str] = &[
    "test", "tests", "spec", "specs", "mock", "mocks", "fixture", "fixtures", "stub", "stubs",
    "e2e",
];

/// Whether `path` (under `root`) is test code: a name, up to its first dot, that has a
/// test word in it, such as `tests/`, `__tests__/`, `stack-mock.ts` or `test_utils.ts`.
fn is_test_path(path: &Path, root: &Path) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components().any(|c| {
        let name = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        name.split('.')
            .next()
            .unwrap_or_default()
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .any(|w| TEST_WORDS.contains(&w))
    })
}

/// The copies rule edits every literal that can produce the string of a group, so with
/// more of them than the report has places, some are not those places. Literals in an
/// obvious non-resource context (a log line, an error message, an assertion, a
/// `description`, test code) are left alone. A template literal that the string fits
/// stands for a place. Of the plain literals that are the string itself, as many as there
/// are places left are the group's places, in the order of their files and positions; the
/// others are `extra`: edited, and reported apart from the places.
fn copies(g: &Group, cands: Vec<Occ>, files: &[Src], root: &Path) -> Vec<Occ> {
    let places = g.places.len();
    if cands.len() <= places {
        return cands;
    }
    let mut keep: Vec<Occ> = cands
        .into_iter()
        .filter(|o| {
            let f = &files[o.file];
            !is_test_path(&f.path, root)
                && !f
                    .lx
                    .as_ref()
                    .is_some_and(|lx| ts::is_text_context(&f.text, lx, o.lit))
        })
        .collect();
    keep.sort_by(|a, b| {
        let at = |o: &Occ| (files[o.file].path.clone(), o.edits.first().copied());
        at(a).cmp(&at(b))
    });
    let plain = |o: &Occ| {
        files[o.file]
            .lx
            .as_ref()
            .is_some_and(|lx| lx.lits[o.lit].texts.len() == 1)
    };
    let templates = keep.iter().filter(|o| !plain(o)).count();
    let mut room = places.saturating_sub(templates);
    for o in &mut keep {
        if plain(o) {
            o.extra = room == 0;
            room = room.saturating_sub(1);
        }
    }
    keep
}

/// Whether the literal of `o` can make the start of `join`, the whole string of an
/// `Fn::Join` with `\u{0}` for each token: a template literal's first fixed part must
/// start it, and its other fixed parts must follow in order, whatever its `${...}` parts
/// hold. The end is not checked: the literal's value can be the start of a longer
/// string. A plain literal is the first piece, with the rest added by concatenation.
fn fits(o: &Occ, join: &str, files: &[Src]) -> bool {
    let f = &files[o.file];
    let Some(lx) = &f.lx else { return true };
    let lit = &lx.lits[o.lit];
    if lit.texts.len() < 2 {
        return true;
    }
    let fixed: Vec<&str> = lit.texts.iter().map(|&(a, b)| &f.text[a..b]).collect();
    let Some(mut rest) = join.strip_prefix(fixed[0]) else {
        return false;
    };
    for part in fixed[1..].iter().filter(|p| !p.is_empty()) {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    true
}

/// Every place of a fragment group has a literal of `occs` that can make its join.
fn fits_all(g: &Group, occs: &[Occ], files: &[Src]) -> bool {
    g.joins.iter().all(|(_, j)| {
        j.as_deref()
            .is_none_or(|j| occs.iter().any(|o| fits(o, j, files)))
    })
}

/// Splits a fragment group by the joins its literals can make. A place whose join no
/// literal can make is not from the source: it is skipped as `not found in source`,
/// and a literal that makes none of the joins is not edited for this group.
fn split_fit(
    g: &mut Group,
    cands: Vec<Occ>,
    files: &[Src],
    skipped: &mut Vec<Skipped>,
) -> Vec<Occ> {
    let fit = |j: &Option<String>, o: &Occ| j.as_deref().is_none_or(|j| fits(o, j, files));
    let keep: Vec<bool> = g
        .joins
        .iter()
        .map(|(_, j)| cands.iter().any(|o| fit(j, o)))
        .collect();
    let cands: Vec<Occ> = cands
        .into_iter()
        .filter(|o| g.joins.iter().zip(&keep).any(|((_, j), k)| *k && fit(j, o)))
        .collect();
    let mut by = Vec::new();
    let mut joins = Vec::new();
    for ((b, j), k) in g.by.drain(..).zip(g.joins.drain(..)).zip(keep) {
        if k {
            by.push(b);
            joins.push(j);
        } else {
            skipped.push(Skipped {
                logical_id: b.0,
                path: b.1,
                find: b.2,
                reason: NOT_FOUND.into(),
                flag: true,
            });
        }
    }
    g.places = joins.iter().map(|(p, _)| p.clone()).collect();
    g.by = by;
    g.joins = joins;
    cands
}

/// The places of `find` in the fixed text of a template literal that can start with
/// `piece`: the first piece of a string a token splits, so `piece` starts with the first
/// fixed part, holds the next fixed parts in order as far as they go, and anything after
/// that is the rest. `None` when the literal does not fit, has an escape in its fixed text,
/// or when `find` is in `piece` more often than in the fixed text it takes.
fn prefix_edits(
    text: &str,
    parts: &[(usize, usize)],
    piece: &str,
    find: &str,
) -> Option<Vec<usize>> {
    let fixed: Vec<&str> = parts.iter().map(|&(a, b)| &text[a..b]).collect();
    let first = fixed.first()?;
    if first.is_empty() || fixed.iter().any(|p| p.contains('\\')) {
        return None;
    }
    let mut rest = piece.strip_prefix(first)?;
    let mut taken = 1;
    for part in &fixed[1..] {
        match rest.find(part).filter(|_| !part.is_empty()) {
            Some(i) => {
                rest = &rest[i + part.len()..];
                taken += 1;
            }
            None => break,
        }
    }
    let edits: Vec<usize> = parts[..taken]
        .iter()
        .flat_map(|&(a, b)| text[a..b].match_indices(find).map(move |(i, _)| a + i))
        .collect();
    (!edits.is_empty() && edits.len() == piece.matches(find).count()).then_some(edits)
}

fn reject(g: &Group, reason: &str, flag: bool, skipped: &mut Vec<Skipped>) {
    for (id, path, find) in &g.by {
        skipped.push(Skipped {
            logical_id: id.clone(),
            path: path.clone(),
            find: find.clone(),
            reason: reason.into(),
            flag,
        });
    }
}

/// The construct of a change, without its stack: the same construct in two stacks is
/// one place.
fn place(c: &RequiredChange) -> String {
    let path = c.cdk_path.as_deref().unwrap_or(&c.logical_id);
    path.split_once('/')
        .map_or(path, |(_, rest)| rest)
        .to_string()
}

/// Whether the app is TypeScript: from the command in `cdk.json`, or for compiled output
/// from the `.ts` file it maps back to.
fn language(root: &Path) -> Result<(), &'static str> {
    let text = crate::reader::read_bounded(&root.join("cdk.json"), crate::reader::MAX_INPUT_BYTES)
        .map_err(|_| NO_APP)?;
    let doc: serde_json::Value = serde_json::from_str(&text).map_err(|_| NO_APP)?;
    let app = doc["app"].as_str().ok_or(NO_APP)?;
    if super::tsapp::is_typescript(root, app) {
        Ok(())
    } else {
        Err(NOT_TYPESCRIPT)
    }
}

/// Whether the file holds one of `finds`, read in pieces, so a file too large to keep is
/// still looked at.
fn holds_any(path: &Path, finds: &[&str]) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return true;
    };
    let keep = finds.iter().map(|f| f.len()).max().unwrap_or(1);
    let mut seen: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let n = match file.read(&mut chunk) {
            Ok(0) => return false,
            Ok(n) => n,
            Err(_) => return true,
        };
        seen.extend_from_slice(&chunk[..n]);
        if finds
            .iter()
            .any(|f| seen.windows(f.len().max(1)).any(|w| w == f.as_bytes()))
        {
            return true;
        }
        let from = seen.len().saturating_sub(keep);
        seen.drain(..from);
    }
}

/// The `.ts` files of the app that are not tests, dependencies or output, and that hold
/// one of `finds`: a file without one cannot hold an edit and is not kept, with its text
/// and tokens. `Err` when the app has more files than are looked at, or a file that holds
/// one is too large, so no count made from the rest could be trusted. The second part is
/// what the walk does not read but that can hold TypeScript: links, test code and other
/// TypeScript extensions.
fn load(
    root: &Path,
    finds: &[&str],
    limits: &Limits,
) -> Result<(Vec<Src>, Vec<PathBuf>), &'static str> {
    fn walk(
        dir: &Path,
        out: &mut Vec<PathBuf>,
        unread: &mut Vec<PathBuf>,
        over: &mut bool,
        max: usize,
    ) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = read.filter_map(std::result::Result::ok).collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(ft) = e.file_type() else { continue };
            let typescript = [".ts", ".mts", ".cts", ".tsx"]
                .iter()
                .any(|x| name.ends_with(x));
            if ft.is_symlink() {
                // A link is never followed: what it leads to is not read.
                unread.push(e.path());
            } else if ft.is_dir() {
                let test = name.to_ascii_lowercase().starts_with("test") || name == "__tests__";
                let skip = name.starts_with('.') || SKIP.contains(&name.as_str()) || test;
                if test {
                    unread.push(e.path());
                }
                if !skip {
                    walk(&e.path(), out, unread, over, max);
                }
            } else if ft.is_file() && typescript && !name.ends_with(".d.ts") {
                if name.ends_with(".ts")
                    && !name.ends_with(".test.ts")
                    && !name.ends_with(".spec.ts")
                {
                    if out.len() >= max {
                        *over = true;
                        return;
                    }
                    out.push(e.path());
                } else {
                    unread.push(e.path());
                }
            }
            if *over {
                return;
            }
        }
    }
    let mut paths = Vec::new();
    let mut unread = Vec::new();
    let mut over = false;
    walk(
        if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        },
        &mut paths,
        &mut unread,
        &mut over,
        limits.files,
    );
    if over {
        return Err(TOO_MANY);
    }
    let mut kept = 0u64;
    let mut out = Vec::new();
    for path in paths {
        let size = std::fs::metadata(&path).map_or(0, |m| m.len());
        if size > limits.file {
            if holds_any(&path, finds) {
                return Err(TOO_BIG);
            }
            continue;
        }
        let read = crate::reader::read_bounded(&path, limits.file).ok();
        let utf8 = read.is_some();
        // A file that cannot be read is kept, as text or empty, so a literal in it is
        // counted.
        let Some(text) = read.or_else(|| {
            std::fs::read(&path)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        }) else {
            continue;
        };
        if !finds.iter().any(|f| text.contains(f)) {
            continue;
        }
        kept += text.len() as u64;
        if kept > limits.kept {
            return Err(TOO_BIG);
        }
        let lx = if utf8 { ts::lex(&text).ok() } else { None };
        let imports = lx.as_ref().map_or_else(Vec::new, |l| ts::imports(&text, l));
        let cdk = imports
            .iter()
            .any(|i| i.module == LIBRARY || i.module.starts_with("aws-cdk-lib/"));
        out.push(Src {
            path,
            text,
            lx,
            utf8,
            imports,
            cdk,
        });
    }
    Ok((out, unread))
}

/// Whether a file or directory the walk does not read holds `needle` in a TypeScript
/// file. A link that leads nowhere holds nothing. A directory is looked into to a
/// bounded depth and file count, and a limit that is reached counts as holding it.
fn unread_holds(unread: &[PathBuf], needle: &str) -> bool {
    fn file(path: &Path, needle: &str) -> bool {
        let ts = path
            .extension()
            .is_some_and(|x| ["ts", "mts", "cts", "tsx"].iter().any(|t| x == *t));
        ts && std::fs::metadata(path).is_ok_and(|m| m.is_file()) && holds_any(path, &[needle])
    }
    fn dir(path: &Path, needle: &str, depth: usize, budget: &mut usize) -> bool {
        let Ok(read) = std::fs::read_dir(path) else {
            return false;
        };
        for e in read.filter_map(std::result::Result::ok) {
            if *budget == 0 || depth == 0 {
                return true;
            }
            *budget -= 1;
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(meta) = std::fs::metadata(&p) else {
                continue;
            };
            let hit = if meta.is_dir() {
                name != "node_modules"
                    && !name.starts_with('.')
                    && dir(&p, needle, depth - 1, budget)
            } else {
                file(&p, needle)
            };
            if hit {
                return true;
            }
        }
        false
    }
    let mut budget = 5_000;
    unread.iter().any(|p| match std::fs::metadata(p) {
        Ok(m) if m.is_dir() => dir(p, needle, 8, &mut budget),
        Ok(_) => file(p, needle),
        Err(_) => false,
    })
}

/// Whether the group can be edited: where its literal is, and what each file needs.
#[allow(clippy::type_complexity)]
fn check(
    g: &Group,
    files: &[Src],
    library: bool,
    taken: &Taken,
) -> Result<(Vec<Occ>, Vec<(usize, Names)>), (&'static str, bool)> {
    let mut occs = Vec::new();
    let mut unreadable = false;
    let mut not_utf8 = false;
    for (n, f) in files.iter().enumerate() {
        let Some(lx) = &f.lx else {
            let holds = f.text.contains(&g.needle);
            unreadable |= holds;
            not_utf8 |= holds && !f.utf8;
            continue;
        };
        for (k, lit) in lx.lits.iter().enumerate() {
            let before = occs.len();
            for &(a, b) in &lit.texts {
                for (i, _) in f.text[a..b].match_indices(&g.needle) {
                    occs.push(Occ {
                        file: n,
                        lit: k,
                        edits: g
                            .needle
                            .match_indices(&g.find)
                            .map(|(j, _)| a + i + j)
                            .collect(),
                        extra: false,
                    });
                }
            }
            // A template literal with `${...}` in it is not the string the template
            // holds, which has the values in it: it is matched by its fixed text.
            if occs.len() == before
                && g.whole
                && let Some(edits) = template_edits(&f.text, &lit.texts, &g.needle, &g.find)
            {
                occs.push(Occ {
                    file: n,
                    lit: k,
                    edits,
                    extra: false,
                });
            }
        }
    }
    if occs.is_empty() && !unreadable {
        return Err((NOT_FOUND, true));
    }
    if unreadable {
        return Err((if not_utf8 { NOT_UTF8 } else { UNREADABLE }, false));
    }
    if occs.len() != g.places.len() {
        return Err((NOT_UNIQUE, false));
    }
    verify(g, occs, files, library, taken)
}

/// How often the needle is in the text of the source literals.
fn occurrences(g: &Group, files: &[Src]) -> usize {
    files
        .iter()
        .filter_map(|f| f.lx.as_ref().map(|lx| (f, lx)))
        .flat_map(|(f, lx)| lx.lits.iter().map(move |l| (f, l)))
        .map(|(f, l)| {
            l.texts
                .iter()
                .map(|&(a, b)| f.text[a..b].matches(&g.needle).count())
                .sum::<usize>()
        })
        .sum()
}

/// The checks every edit passes, however its places were found.
#[allow(clippy::type_complexity)]
fn verify(
    g: &Group,
    occs: Vec<Occ>,
    files: &[Src],
    library: bool,
    taken: &Taken,
) -> Result<(Vec<Occ>, Vec<(usize, Names)>), (&'static str, bool)> {
    if occs.iter().any(|o| !files[o.file].cdk) {
        return Err((NO_CDK, false));
    }
    if occs.iter().any(|o| {
        files[o.file]
            .lx
            .as_ref()
            .is_some_and(|l| l.lits[o.lit].risky)
    }) {
        return Err((CONDITION, false));
    }
    if occs.iter().any(|o| {
        o.edits.iter().any(|&at| {
            taken.iter().any(|(f, s, e, w)| {
                let same = *s == at && *e == at + g.find.len() && *w == g.with;
                *f == o.file && *s < at + g.find.len() && at < *e && !same
            })
        })
    }) {
        let different = occs.iter().any(|o| {
            o.edits.iter().any(|&at| {
                taken.iter().any(|(f, s, e, w)| {
                    *f == o.file && *s == at && *e == at + g.find.len() && *w != g.with
                })
            })
        });
        return Err((if different { DIFFERENT } else { OVERLAP }, false));
    }
    let needed = needed_names(&g.with);
    let mut names = Vec::new();
    for file in occs.iter().map(|o| o.file).collect::<BTreeSet<_>>() {
        names.push((file, names_for(&files[file], &needed, library)?));
    }
    // Every literal must also convert.
    for o in &occs {
        let f = &files[o.file];
        let lit = &f.lx.as_ref().expect("a file with a literal was lexed").lits[o.lit];
        if lit.quote != b'`' {
            let raw = &f.text[lit.start + 1..lit.end - 1];
            template_text(raw, &[]).map_err(|e| (e, false))?;
        }
    }
    Ok((occs, names))
}

/// The places of `find` in the fixed text of a template literal, when the literal can be
/// the source of `whole`: a string that starts with the first fixed part, ends with the
/// last, and has the others in between in order, with anything where a `${...}` is. `None`
/// when the literal has no interpolation, has an escape in its fixed text (which is not
/// what the string holds), does not match, or when `find` is in the string more often than
/// in the fixed text (some of it comes from a value, so its places are not known).
fn template_edits(
    text: &str,
    parts: &[(usize, usize)],
    whole: &str,
    find: &str,
) -> Option<Vec<usize>> {
    if parts.len() < 2 {
        return None;
    }
    let fixed: Vec<&str> = parts.iter().map(|&(a, b)| &text[a..b]).collect();
    if fixed.iter().any(|p| p.contains('\\')) || !matches_template(whole, &fixed) {
        return None;
    }
    let edits: Vec<usize> = parts
        .iter()
        .flat_map(|&(a, b)| text[a..b].match_indices(find).map(move |(i, _)| a + i))
        .collect();
    (!edits.is_empty() && edits.len() == whole.matches(find).count()).then_some(edits)
}

/// `whole` is `fixed[0]`, anything, `fixed[1]`, anything, and so on to the last part.
fn matches_template(whole: &str, fixed: &[&str]) -> bool {
    let Some((first, rest)) = fixed.split_first() else {
        return false;
    };
    let Some((last, middle)) = rest.split_last() else {
        return whole == *first;
    };
    let Some(tail) = whole.strip_prefix(first) else {
        return false;
    };
    let Some(mut tail) = tail.strip_suffix(last) else {
        return false;
    };
    for part in middle {
        match tail.find(part) {
            Some(i) => tail = &tail[i + part.len()..],
            None => return false,
        }
    }
    true
}

/// The CDK library names a replacement uses: `Aws` and `Stack`.
fn needed_names(with: &str) -> BTreeSet<String> {
    names_regex()
        .captures_iter(with)
        .map(|c| c[2].to_string())
        .collect()
}

fn names_regex() -> Regex {
    Regex::new(r"(^|[^\w.$])(Aws|Stack)\.").expect("a valid expression")
}

/// How `file` refers to each of `needed`, and what its import has to add.
fn names_for(
    file: &Src,
    needed: &BTreeSet<String>,
    library: bool,
) -> Result<Names, (&'static str, bool)> {
    let mut out = Names::default();
    let from_library: Vec<&Bound> = file
        .imports
        .iter()
        .filter(|i| i.module == LIBRARY && !i.type_only)
        .flat_map(|i| &i.bound)
        .collect();
    for name in needed {
        let named = from_library.iter().find_map(|b| match b {
            Bound::Named { names, .. } => names
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, l)| l.clone()),
            _ => None,
        });
        let namespace = from_library.iter().find_map(|b| match b {
            Bound::Namespace(ns) => Some(ns.clone()),
            _ => None,
        });
        if let Some(local) = named {
            out.local.insert(name.clone(), local);
        } else if let Some(ns) = namespace {
            out.local.insert(name.clone(), format!("{ns}.{name}"));
        } else {
            // The name has to be added to the import, so nothing else may use it.
            let lx = file.lx.as_ref().expect("a file with a literal was lexed");
            let used = lx.toks.iter().enumerate().any(|(i, t)| {
                t.kind == Kind::Ident
                    && lx.text(&file.text, t) == name
                    && !(i > 0 && lx.toks[i - 1].kind == Kind::Punct(b'.'))
            });
            if used {
                return Err((TAKEN, false));
            }
            if from_library.is_empty() && !library {
                return Err((NO_LIBRARY, false));
            }
            out.local.insert(name.clone(), name.clone());
            out.add.insert(name.clone());
        }
    }
    Ok(out)
}

/// The names each file adds, for the groups that are left.
fn recompute_adds(
    files: &[Src],
    accepted: &[(Group, Vec<Occ>)],
    library: bool,
) -> BTreeMap<usize, BTreeSet<String>> {
    let mut adds: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    for (g, occs) in accepted {
        let needed = needed_names(&g.with);
        for file in occs.iter().map(|o| o.file).collect::<BTreeSet<_>>() {
            if let Ok(n) = names_for(&files[file], &needed, library) {
                adds.entry(file).or_default().extend(n.add);
            }
        }
    }
    adds
}

/// A raw string with `edits` (byte ranges in `raw`, and their text) as the text of a
/// template literal.
fn template_text(raw: &str, edits: &[(usize, usize, String)]) -> Result<String, &'static str> {
    fn escaped(gap: &str) -> Result<String, &'static str> {
        let mut out = String::new();
        let mut chars = gap.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let next = chars.next().ok_or(ESCAPE)?;
                    // Octal escapes are an error in a template.
                    if next.is_ascii_digit()
                        && !(next == '0' && !chars.peek().is_some_and(char::is_ascii_digit))
                    {
                        return Err(ESCAPE);
                    }
                    out.push('\\');
                    out.push(next);
                }
                '`' => out.push_str("\\`"),
                '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
                c => out.push(c),
            }
        }
        Ok(out)
    }
    let mut out = String::new();
    let mut at = 0;
    for (s, e, text) in edits {
        out.push_str(&escaped(&raw[at..*s])?);
        out.push_str(text);
        at = *e;
    }
    out.push_str(&escaped(&raw[at..])?);
    Ok(out)
}

/// The edited text of each file with an edit, and whether it reads as TypeScript.
fn build(
    files: &[Src],
    accepted: &[(Group, Vec<Occ>)],
    adds: &BTreeMap<usize, BTreeSet<String>>,
) -> BTreeMap<usize, (String, bool)> {
    // Per file and literal: the edits, as absolute spans with their text.
    type Spans = Vec<(usize, usize, String)>;
    let mut edits: BTreeMap<usize, BTreeMap<usize, Spans>> = BTreeMap::new();
    for (g, occs) in accepted {
        let needed = needed_names(&g.with);
        for o in occs {
            let names = names_for(&files[o.file], &needed, true).unwrap_or_default();
            let with = names_regex()
                .replace_all(&g.with, |c: &Captures<'_>| {
                    let local = names
                        .local
                        .get(&c[2])
                        .cloned()
                        .unwrap_or_else(|| c[2].to_string());
                    format!("{}{local}.", &c[1])
                })
                .into_owned();
            for &at in &o.edits {
                edits
                    .entry(o.file)
                    .or_default()
                    .entry(o.lit)
                    .or_default()
                    .push((at, at + g.find.len(), with.clone()));
            }
        }
    }
    let mut out = BTreeMap::new();
    for (&file, lits) in &edits {
        let f = &files[file];
        let lx = f.lx.as_ref().expect("an edited file was lexed");
        let mut splices: Vec<Splice> = Vec::new();
        let mut ok = true;
        for (&k, list) in lits {
            let lit = &lx.lits[k];
            let mut list = list.clone();
            list.sort();
            list.dedup();
            if lit.quote == b'`' {
                splices.extend(list.into_iter().map(|(start, end, text)| Splice {
                    start,
                    end,
                    text,
                }));
            } else {
                let base = lit.start + 1;
                let rel: Vec<(usize, usize, String)> = list
                    .into_iter()
                    .map(|(s, e, t)| (s - base, e - base, t))
                    .collect();
                match template_text(&f.text[base..lit.end - 1], &rel) {
                    Ok(t) => splices.push(Splice {
                        start: lit.start,
                        end: lit.end,
                        text: format!("`{t}`"),
                    }),
                    Err(_) => ok = false,
                }
            }
        }
        let added = adds.get(&file).filter(|a| !a.is_empty());
        if let Some(added) = added {
            splices.push(import_splice(f, added));
        }
        splices.sort_by_key(|s| std::cmp::Reverse((s.start, s.end)));
        let mut text = f.text.clone();
        for s in &splices {
            text.replace_range(s.start..s.end, &s.text);
        }
        let expected = lx.lits.len() + usize::from(added.is_some_and(|_| !has_named_library(f)));
        let sound = ok
            && ts::lex(&text)
                .is_ok_and(|l| l.lits.len() == expected && l.toks.len() >= lx.toks.len());
        out.insert(file, (text, sound));
    }
    out
}

fn has_named_library(f: &Src) -> bool {
    f.imports.iter().any(|i| {
        i.module == LIBRARY
            && !i.type_only
            && i.bound
                .iter()
                .any(|b| matches!(b, Bound::Named { names, .. } if !names.is_empty()))
    })
}

/// The edit that adds `list` to the braced import whose last name ends at `after_last`.
/// A list on one line gets `, Aws`. A list with a name on each line gets a line of its
/// own with the indentation of the last name, and the comma the list already ends in or
/// lacks: `Tags,\n  Aws,` never `Tags, Aws,`.
fn named_splice(text: &str, after_last: usize, list: &[String]) -> Splice {
    let close = text[after_last..]
        .find('}')
        .map_or(text.len(), |p| after_last + p);
    let open = text[..after_last].rfind('{').unwrap_or(0);
    let several_lines = text[open..close].contains('\n');
    let tail = &text[after_last..close];
    if !several_lines {
        return Splice {
            start: after_last,
            end: after_last,
            text: format!(", {}", list.join(", ")),
        };
    }
    let line_start = text[..after_last].rfind('\n').map_or(0, |p| p + 1);
    let indent: String = text[line_start..]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let eol = if text[open..close].contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let names = list.join(&format!(",{eol}{indent}"));
    match tail.find(',') {
        // The list ends in a comma: the new names follow it, each with one.
        Some(c) => {
            let at = after_last + c + 1;
            Splice {
                start: at,
                end: at,
                text: format!("{eol}{indent}{names},"),
            }
        }
        None => Splice {
            start: after_last,
            end: after_last,
            text: format!(",{eol}{indent}{names}"),
        },
    }
}

/// The edit that brings `names` into a file: into the import of the library when it has
/// a braced one, else a new import line after the last import.
fn import_splice(f: &Src, names: &BTreeSet<String>) -> Splice {
    let list = names.iter().cloned().collect::<Vec<_>>();
    let named = f
        .imports
        .iter()
        .filter(|i| i.module == LIBRARY && !i.type_only)
        .find_map(|i| {
            i.bound.iter().find_map(|b| match b {
                Bound::Named {
                    after_last, names, ..
                } if !names.is_empty() => Some(*after_last),
                _ => None,
            })
        });
    if let Some(at) = named {
        return named_splice(&f.text, at, &list);
    }
    // The quote of the first import, which is the file's first string.
    let quote =
        f.lx.as_ref()
            .filter(|_| !f.imports.is_empty())
            .and_then(|lx| lx.lits.iter().find(|l| l.quote != b'`'))
            .map_or('\'', |l| l.quote as char);
    let line = format!(
        "import {{ {} }} from {quote}{LIBRARY}{quote};\n",
        list.join(", ")
    );
    let after = |from: usize| {
        f.text[from..]
            .find('\n')
            .map(|p| (from + p + 1, String::new()))
            .unwrap_or_else(|| (f.text.len(), "\n".to_string()))
    };
    // A byte order mark stays the first bytes of the file.
    let bom = if f.text.starts_with('\u{feff}') { 3 } else { 0 };
    let (at, lead) = match f.imports.iter().map(|i| i.end).max() {
        Some(end) => after(end),
        None if f.text[bom..].starts_with("#!") => after(bom),
        None => (bom, String::new()),
    };
    Splice {
        start: at,
        end: at,
        text: format!("{lead}{line}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remediation::{Cause, CauseType, Edit, Replacement, brief};

    const PART: &str = "arn:${Aws.PARTITION}:";

    fn change(id: &str, path: &str, find: &str, with: &str, cdk_path: &str) -> RequiredChange {
        let mut c = RequiredChange::new(
            id,
            Tier::Fix,
            Cause::new(CauseType::Hazard, ["x".to_string()]),
            "r".into(),
            "c".into(),
            brief("w", "a"),
        );
        c.cdk_path = Some(cdk_path.into());
        c.edits.push(Edit {
            path: path.into(),
            find: find.into(),
            replace: Some(Replacement {
                cloudformation: String::new(),
                cdk: with.into(),
                terraform: String::new(),
            }),
            within: None,
        });
        c
    }

    fn app(name: &str, files: &[(&str, &str)]) -> crate::test_inputs::TempDir {
        let d = crate::test_inputs::TempDir::new(&format!("cdk-{name}"));
        std::fs::write(
            d.join("cdk.json"),
            r#"{"app": "npx ts-node --prefer-ts-exts bin/app.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            d.join("package.json"),
            r#"{"dependencies": {"aws-cdk-lib": "2.0.0"}}"#,
        )
        .unwrap();
        for (f, t) in files {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        }
        d
    }

    fn run(d: &Path, c: &[RequiredChange]) -> Outcome {
        fix(d, c, &|_, _| None)
    }

    fn one(d: &Path, c: RequiredChange) -> Outcome {
        fix(d, &[c], &|_, _| None)
    }

    const STACK: &str = "import { Stack } from 'aws-cdk-lib';\nimport { Construct } from 'constructs';\n\nexport class AppStack extends Stack {\n  constructor(scope: Construct) {\n    super(scope, 'AppStack');\n    const role = 'arn:aws:iam::111122223333:role/r'; // the role\n  }\n}\n";

    #[test]
    fn a_source_file_that_is_not_utf8_is_never_rewritten() {
        // The same stack saved as Latin-1: a byte that is no UTF-8 in a comment.
        let mut bytes = STACK.as_bytes().to_vec();
        let at = bytes.windows(11).position(|w| w == b"// the role").unwrap();
        bytes.splice(at..at + 11, *b"// caf\xe9");
        let d = app("latin1", &[]);
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(d.join("lib/stack.ts"), &bytes).unwrap();
        let c = change(
            "AppStack/Fn",
            "Properties.Role",
            "arn:aws:",
            PART,
            "AppStack/Fn/Resource",
        );
        let o = one(&d, c);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, NOT_UTF8));
        assert!(o.files.is_empty() && o.resolved.is_empty());
        assert_eq!(std::fs::read(d.join("lib/stack.ts")).unwrap(), bytes);
    }

    #[test]
    fn an_app_with_too_many_or_too_large_source_files_is_not_edited() {
        let other =
            "import { Stack } from 'aws-cdk-lib';\nexport const x = 'arn:aws:s3:::other';\n";
        let d = app(
            "limits",
            &[
                ("lib/stack.ts", STACK),
                ("lib/a.ts", other),
                ("lib/b.ts", "export const y = 1;\n"),
            ],
        );
        let c = change(
            "AppStack/Fn",
            "Properties.Role",
            "arn:aws:",
            PART,
            "AppStack/Fn/Resource",
        );
        let limits = |files, kept, file| Limits { files, kept, file };
        // Within the limits every file is read: two literals for one place are not edited.
        let ok = fix_in(
            &d,
            std::slice::from_ref(&c),
            &|_, _| None,
            &limits(3, 1 << 20, 1 << 20),
        );
        assert_eq!(
            ok.skipped
                .iter()
                .map(|s| s.reason.as_str())
                .collect::<Vec<_>>(),
            [NOT_UNIQUE]
        );
        // A file over the count is a reason, not a silent cut.
        let o = fix_in(
            &d,
            std::slice::from_ref(&c),
            &|_, _| None,
            &limits(2, 1 << 20, 1 << 20),
        );
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, TOO_MANY));
        // A file that holds the text and is over the size is a reason too, and so are
        // too many bytes of files that hold it. A file without the text is only left out.
        let o = fix_in(
            &d,
            std::slice::from_ref(&c),
            &|_, _| None,
            &limits(3, 1 << 20, STACK.len() as u64 - 1),
        );
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, TOO_BIG));
        let o = fix_in(
            &d,
            &[c],
            &|_, _| None,
            &limits(3, STACK.len() as u64, 1 << 20),
        );
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, TOO_BIG));
    }

    #[test]
    fn a_file_that_nests_templates_too_deeply_stops_a_literal_it_holds() {
        let n = 200_000;
        let deep = format!(
            "import {{ Stack }} from 'aws-cdk-lib';\nconst a = {}'arn:aws:'{};\n",
            "`${".repeat(n),
            "}`".repeat(n)
        );
        let d = app("deep", &[("lib/stack.ts", STACK), ("lib/deep.ts", &deep)]);
        let c = change(
            "AppStack/Fn",
            "Properties.Role",
            "arn:aws:",
            PART,
            "AppStack/Fn/Resource",
        );
        let o = one(&d, c);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, UNREADABLE));
    }

    #[test]
    fn a_unique_literal_becomes_a_template_and_the_import_gets_aws() {
        let d = app("unique", &[("lib/stack.ts", STACK)]);
        let o = one(
            &d,
            change(
                "AppStack/Fn",
                "Properties.Role",
                "arn:aws:",
                PART,
                "AppStack/Fn/Resource",
            ),
        );
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 1);
        let new = &o.files[0].new;
        assert!(
            new.starts_with("import { Stack, Aws } from 'aws-cdk-lib';\n"),
            "{new}"
        );
        assert!(
            new.contains(
                "const role = `arn:${Aws.PARTITION}:iam::111122223333:role/r`; // the role"
            ),
            "{new}"
        );
    }

    #[test]
    fn the_same_literal_in_two_constructs_is_not_edited_and_one_construct_in_two_stacks_is_one_edit()
     {
        let two = format!("{STACK}const other = 'arn:aws:iam::111122223333:role/r';\n");
        let d = app("two", &[("lib/stack.ts", &two)]);
        let c = change(
            "AppStack/Fn",
            "Properties.Role",
            "arn:aws:",
            PART,
            "AppStack/Fn/Resource",
        );
        let o = one(&d, c);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, NOT_UNIQUE));
        // One construct, used in two stacks: one place, one literal.
        let d = app("stacks", &[("lib/stack.ts", STACK)]);
        let o = run(
            &d,
            &[
                change("A/Fn", "Properties.Role", "arn:aws:", PART, "A/Fn/Resource"),
                change("B/Fn", "Properties.Role", "arn:aws:", PART, "B/Fn/Resource"),
            ],
        );
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
    }

    #[test]
    fn one_helper_literal_for_places_with_different_strings_is_one_edit_and_no_report_entry() {
        let src = "import { Stack } from 'aws-cdk-lib';\nclass S extends Stack {\n  arn(n: string) { return `arn:aws:cloudformation:${this.region}:${this.account}:stack/${n}/*`; }\n}\n";
        let d = app("helper", &[("lib/stack.ts", src)]);
        let find = "arn:aws:";
        let place = |id: &str, n: &str| {
            let mut c = change(id, "Properties.R", find, PART, &format!("{id}/Resource"));
            c.edits[0].path = format!("Properties.R{n}");
            c
        };
        let o = run(
            &d,
            &[place("A/R", "1"), place("B/R", "2"), place("C/R", "3")],
        );
        assert_eq!(o.applied, 1);
        assert!(
            o.skipped.iter().all(|s| s.reason != OVERLAP),
            "{:?}",
            o.skipped
        );
    }

    #[test]
    fn a_library_string_is_named_when_the_flag_is_true_and_only_then() {
        let c = || change("S/Fn", "Properties.Role", "arn:aws:", PART, "S/Fn/Resource");
        let d = app(
            "flag-off",
            &[("lib/stack.ts", "import { Aws } from 'aws-cdk-lib';\n")],
        );
        let o = one(&d, c());
        assert_eq!(o.skipped[0].reason, NOT_FOUND);
        for (n, ctx, want) in [
            ("flag-true", r#"true"#, LIBRARY_STRING),
            ("flag-false", r#"false"#, NOT_FOUND),
            ("flag-text", r#""true""#, LIBRARY_STRING),
        ] {
            let d = app(
                n,
                &[("lib/stack.ts", "import { Aws } from 'aws-cdk-lib';\n")],
            );
            std::fs::write(
                d.join("cdk.json"),
                format!(
                    r#"{{"app": "npx ts-node bin/app.ts", "context": {{"@aws-cdk/core:enablePartitionLiterals": {ctx}}}}}"#
                ),
            )
            .unwrap();
            let o = one(&d, c());
            assert_eq!(
                (o.skipped[0].reason.as_str(), o.skipped[0].flag),
                (want, true),
                "{n}"
            );
        }
    }

    #[test]
    fn a_literal_that_is_not_in_the_source_is_for_the_owner() {
        let d = app("absent", &[("lib/stack.ts", STACK)]);
        let o = one(
            &d,
            change(
                "S/Fn",
                "Properties.Role",
                "arn:aws-cn:",
                PART,
                "S/Fn/Resource",
            ),
        );
        assert_eq!(
            (o.skipped[0].reason.as_str(), o.skipped[0].flag),
            (NOT_FOUND, true)
        );
        assert!(o.files.is_empty());
    }

    #[test]
    fn an_existing_interpolation_is_escaped_and_a_template_literal_is_edited_in_place() {
        let src = "import { Stack } from 'aws-cdk-lib';\nconst a = 'x ${y} arn:aws:s3:::b';\nconst b = `arn:aws:sns:${a}`;\n";
        let d = app("escape", &[("lib/a.ts", src)]);
        let o = run(
            &d,
            &[
                change(
                    "S/A",
                    "Properties.A",
                    "arn:aws:s3:::b",
                    "arn:${Aws.PARTITION}:s3:::b",
                    "S/A/Resource",
                ),
                change(
                    "S/B",
                    "Properties.B",
                    "arn:aws:sns:",
                    "arn:${Aws.PARTITION}:sns:",
                    "S/B/Resource",
                ),
            ],
        );
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        let new = &o.files[0].new;
        assert!(
            new.contains("const a = `x \\${y} arn:${Aws.PARTITION}:s3:::b`;"),
            "{new}"
        );
        assert!(
            new.contains("const b = `arn:${Aws.PARTITION}:sns:${a}`;"),
            "{new}"
        );
    }

    #[test]
    fn a_namespace_import_is_used_and_a_missing_import_is_added() {
        let ns = "import * as cdk from 'aws-cdk-lib';\nconst a = 'arn:aws:x';\n";
        let d = app("ns", &[("lib/a.ts", ns)]);
        let o = one(
            &d,
            change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
        );
        let new = &o.files[0].new;
        assert!(
            new.contains("`arn:${cdk.Aws.PARTITION}:x`") && !new.contains("import { Aws"),
            "{new}"
        );
        // Another import of the library, with no braces.
        let other = "import { Construct } from 'constructs';\nimport * as s3 from 'aws-cdk-lib/aws-s3';\nconst a = 'arn:aws:x';\n";
        let d = app("add", &[("lib/a.ts", other)]);
        let o = one(
            &d,
            change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
        );
        let new = &o.files[0].new;
        assert!(
            new.starts_with("import { Construct } from 'constructs';\nimport * as s3 from 'aws-cdk-lib/aws-s3';\nimport { Aws } from 'aws-cdk-lib';\n"),
            "{new}"
        );
        assert!(new.contains("`arn:${Aws.PARTITION}:x`"));
    }

    #[test]
    fn a_literal_in_a_condition_a_key_or_an_index_is_not_edited() {
        for line in [
            "if (x === 'arn:aws:x') {}",
            "const o = { 'arn:aws:x': 1 };",
            "const v = m['arn:aws:x'];",
        ] {
            let src = format!("import {{ Aws }} from 'aws-cdk-lib';\n{line}\n");
            let d = app("cond", &[("lib/a.ts", &src)]);
            let o = one(
                &d,
                change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
            );
            assert_eq!(o.skipped[0].reason, CONDITION, "{line}");
        }
    }

    #[test]
    fn tests_dependencies_output_and_declarations_are_not_searched_and_other_code_blocks_the_edit()
    {
        let lit = "import { Aws } from 'aws-cdk-lib';\nconst a = 'arn:aws:x';\n";
        let d = app(
            "skip",
            &[
                ("lib/a.ts", lit),
                ("test/a.ts", lit),
                ("tests/b.ts", lit),
                ("node_modules/p/i.ts", lit),
                ("cdk.out/x.ts", lit),
                ("lib/a.test.ts", lit),
                ("lib/a.d.ts", lit),
                (".hidden/h.ts", lit),
            ],
        );
        let o = one(
            &d,
            change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
        );
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        // The same literal in a handler is not CDK code.
        let d = app("handler", &[("lambda/h.ts", "const a = 'arn:aws:x';\n")]);
        let o = one(
            &d,
            change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
        );
        assert_eq!(o.skipped[0].reason, NO_CDK);
    }

    #[test]
    fn other_languages_a_taken_name_and_a_missing_library_are_refused() {
        let d = app("py", &[("lib/a.ts", STACK)]);
        std::fs::write(d.join("cdk.json"), r#"{"app": "python3 app.py"}"#).unwrap();
        let c = change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource");
        assert_eq!(one(&d, c).skipped[0].reason, NOT_TYPESCRIPT);
        let taken =
            "import { Stack } from 'aws-cdk-lib';\nconst Aws = 1;\nconst a = 'arn:aws:x';\n";
        let d = app("taken", &[("lib/a.ts", taken)]);
        let c = change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource");
        assert_eq!(one(&d, c).skipped[0].reason, TAKEN);
        let d = app(
            "nolib",
            &[(
                "lib/a.ts",
                "import * as c from 'constructs';\nimport { Stack } from 'aws-cdk-lib/core';\nconst a = 'arn:aws:x';\n",
            )],
        );
        std::fs::write(d.join("package.json"), "{}").unwrap();
        let c = change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource");
        assert_eq!(one(&d, c).skipped[0].reason, NO_LIBRARY);
    }

    /// One construct whose literal sits in `body` of a file that imports the library.
    fn edit_in(name: &str, text: &str) -> Outcome {
        let d = app(name, &[("lib/a.ts", text)]);
        let c = change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource");
        one(&d, c)
    }

    #[test]
    fn a_literal_in_a_type_an_enum_member_or_before_as_const_is_not_edited() {
        let head = "import { Stack } from 'aws-cdk-lib';\n";
        let lit = "'arn:aws:iam::1:role/r'";
        for body in [
            format!("enum E {{ A = {lit} }}\n"),
            format!("type T = {lit};\n"),
            format!("type T =\n  | {lit}\n  | 'x';\n"),
            format!("const r: {lit} = {lit};\n"),
            format!("const r = {lit} as const;\n"),
            format!("const r = [{lit}] as const;\n"),
            format!("const r = {{ a: {lit} }} as const;\n"),
            format!("const r = f() as {lit};\n"),
            format!("const r = f() satisfies Foo<{lit}>;\n"),
            format!("const r = new Map<string, {lit}>();\n"),
            format!("interface I {{ a: {lit} }}\n"),
            format!("function f(a: {lit}) {{}}\n"),
            format!("function f(): {lit} {{ return 'x'; }}\n"),
        ] {
            let o = edit_in("types", &format!("{head}{body}"));
            // Each text has the literal twice or once; the other literal of
            // `const r: T = T` is a value, so the count is checked by the reason.
            assert!(
                o.skipped
                    .iter()
                    .all(|s| s.reason == CONDITION || s.reason == NOT_UNIQUE),
                "{body}: {:?}",
                o.skipped
            );
            assert_eq!(o.applied, 0, "{body}");
        }
    }

    #[test]
    fn a_literal_in_a_value_position_is_still_edited_next_to_types() {
        let head = "import { Stack } from 'aws-cdk-lib';\n";
        for body in [
            "const r = { roleArn: 'arn:aws:iam::1:role/r' };\n",
            "const r = c ? 'arn:aws:iam::1:role/r' : 'x';\n",
            "function f(a: string): string { return 'arn:aws:iam::1:role/r'; }\n",
            "class C { p: string = 'arn:aws:iam::1:role/r'; }\n",
            "enum E { A = 1 }\nconst r = 'arn:aws:iam::1:role/r';\n",
            "type T = string;\nconst r = 'arn:aws:iam::1:role/r';\n",
            "type T = 'a' | 'b'\nconst r = 'arn:aws:iam::1:role/r';\n",
            "const r = ['arn:aws:iam::1:role/r'];\n",
        ] {
            let o = edit_in("values", &format!("{head}{body}"));
            assert!(o.skipped.is_empty(), "{body}: {:?}", o.skipped);
            assert_eq!(o.applied, 1, "{body}");
            assert!(o.files[0].new.contains("${Aws.PARTITION}"), "{body}");
        }
    }

    #[test]
    fn a_type_only_import_or_a_nested_require_is_not_a_value_import() {
        let lit = "const r = 'arn:aws:iam::1:role/r';\n";
        // `Aws` is imported as a type: it cannot be used as a value, and the name is
        // taken.
        for head in [
            "import type { Aws } from 'aws-cdk-lib';\nimport { Stack } from 'aws-cdk-lib';\n",
            "import { Stack, type Aws } from 'aws-cdk-lib';\n",
        ] {
            let o = edit_in("typeimport", &format!("{head}{lit}"));
            assert_eq!(
                (o.applied, o.skipped[0].reason.as_str()),
                (0, TAKEN),
                "{head}"
            );
        }
        // A type-only import of other names does not stop the edit, and the name is added
        // to the value import.
        let o = edit_in(
            "typeother",
            &format!("import type {{ Stack }} from 'aws-cdk-lib';\n{lit}"),
        );
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        assert!(
            o.files[0]
                .new
                .starts_with("import type { Stack } from 'aws-cdk-lib';\nimport { Aws } from"),
            "{}",
            o.files[0].new
        );
        // A `require` in a function is not a namespace of the file: the file has no CDK
        // code, as nothing at its top level imports the library.
        let src = format!(
            "import {{ Stack }} from 'aws-cdk-lib';\nfunction f() {{ const c = require('aws-cdk-lib'); }}\n{lit}"
        );
        let o = edit_in("nestedrequire", &src);
        let new = &o.files[0].new;
        assert!(
            new.starts_with("import { Stack, Aws } from 'aws-cdk-lib';\n"),
            "{new}"
        );
        assert!(!new.contains("c.Aws"), "{new}");
        let src = format!("function f() {{ const c = require('aws-cdk-lib'); }}\n{lit}");
        let o = edit_in("nestedonly", &src);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, NO_CDK));
    }

    #[test]
    fn a_name_is_added_to_an_import_list_on_its_own_line_when_the_list_has_lines() {
        let lit = "const r = 'arn:aws:iam::1:role/r';\n";
        let head = |import: &str| format!("{import}{lit}");
        let cases = [
            (
                "import { Stack, Tags } from 'aws-cdk-lib';\n",
                "import { Stack, Tags, Aws } from 'aws-cdk-lib';\n",
            ),
            (
                "import { Stack, Tags, } from 'aws-cdk-lib';\n",
                "import { Stack, Tags, Aws, } from 'aws-cdk-lib';\n",
            ),
            (
                "import {\n  Stack,\n  Tags,\n} from 'aws-cdk-lib';\n",
                "import {\n  Stack,\n  Tags,\n  Aws,\n} from 'aws-cdk-lib';\n",
            ),
            (
                "import {\n  Stack,\n  Tags\n} from 'aws-cdk-lib';\n",
                "import {\n  Stack,\n  Tags,\n  Aws\n} from 'aws-cdk-lib';\n",
            ),
            (
                "import {\r\n\tStack,\r\n\tTags,\r\n} from 'aws-cdk-lib';\r\n",
                "import {\r\n\tStack,\r\n\tTags,\r\n\tAws,\r\n} from 'aws-cdk-lib';\r\n",
            ),
        ];
        for (n, (import, want)) in cases.iter().enumerate() {
            let o = edit_in(&format!("imports-{n}"), &head(import));
            assert_eq!(o.applied, 1, "{import}: {:?}", o.skipped);
            let new = &o.files[0].new;
            assert!(new.starts_with(want), "{new:?}\nwant {want:?}");
        }
        // No braced import of the library: a line of its own after the last import.
        let o = edit_in(
            "imports-ns",
            &head("import { Stack } from 'aws-cdk-lib/core';\nimport { x } from './x';\n"),
        );
        let new = &o.files[0].new;
        assert!(
            new.starts_with(
                "import { Stack } from 'aws-cdk-lib/core';\nimport { x } from './x';\nimport { Aws } from 'aws-cdk-lib';\n"
            ),
            "{new}"
        );
    }

    #[test]
    fn a_file_with_a_byte_order_mark_is_read_and_keeps_it() {
        let src = "\u{feff}import * as c from 'constructs';\nimport { Stack } from 'aws-cdk-lib/core';\nconst r = 'arn:aws:iam::1:role/r';\n";
        let o = edit_in("bom-imports", src);
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        let new = &o.files[0].new;
        assert!(new.starts_with('\u{feff}'), "{new:?}");
        assert_eq!(new.matches('\u{feff}').count(), 1);
        // Without an import of the library the file has no CDK code, mark or not.
        let d = app(
            "bom-none",
            &[("lib/a.ts", "\u{feff}const r = 'arn:aws:iam::1:role/r';\n")],
        );
        let c = change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource");
        let o = one(&d, c);
        assert_eq!((o.applied, o.skipped[0].reason.as_str()), (0, NO_CDK));
        let src =
            "\u{feff}import * as c from 'aws-cdk-lib/core';\nconst r = 'arn:aws:iam::1:role/r';\n";
        let o = edit_in("bom-first", src);
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        let new = &o.files[0].new;
        assert!(new.starts_with("\u{feff}import"), "{new:?}");
    }

    #[test]
    fn two_literals_of_one_string_are_edited_together() {
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = 'arn:aws:kms:eu-central-1:1:k';\n";
        let d = app("both", &[("lib/a.ts", src)]);
        let o = run(
            &d,
            &[
                change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
                change(
                    "S/A",
                    "Properties.A",
                    "eu-central-1",
                    "${Aws.REGION}",
                    "S/A/Resource",
                ),
            ],
        );
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert!(
            o.files[0]
                .new
                .contains("`arn:${Aws.PARTITION}:kms:${Aws.REGION}:1:k`"),
            "{}",
            o.files[0].new
        );
    }

    #[test]
    fn a_literal_with_an_octal_escape_or_a_backtick_is_handled_safely() {
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = 'arn:aws:`x\\n';\n";
        let d = app("esc", &[("lib/a.ts", src)]);
        let a = run(
            &d,
            &[change(
                "S/A",
                "Properties.A",
                "arn:aws:",
                PART,
                "S/A/Resource",
            )],
        );
        assert!(
            a.files[0].new.contains("`arn:${Aws.PARTITION}:\\`x\\n`"),
            "{}",
            a.files[0].new
        );
        let src = "import { Aws } from 'aws-cdk-lib';\nconst b = 'arn:aws:y\\1';\n";
        let d = app("octal", &[("lib/a.ts", src)]);
        let b = run(
            &d,
            &[change(
                "S/B",
                "Properties.B",
                "arn:aws:",
                PART,
                "S/B/Resource",
            )],
        );
        assert_eq!(b.skipped[0].reason, ESCAPE);
    }

    #[test]
    fn the_whole_string_of_the_edit_finds_its_source_not_the_short_text() {
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = 'arn:aws:iam::1:role/a';\nconst b = 'arn:aws:iam::1:role/b';\n";
        let d = app("leaf", &[("lib/a.ts", src)]);
        let value = |id: &str, _: &str| match id {
            "S/A" => Some("arn:aws:iam::1:role/a".to_string()),
            "S/B" => Some("arn:aws:iam::aws:policy/library".to_string()),
            _ => None,
        };
        let o = fix(
            &d,
            &[
                change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource"),
                change("S/B", "Properties.B", "arn:aws:", PART, "S/B/Resource"),
            ],
            &value,
        );
        assert_eq!(o.applied, 1);
        assert_eq!(
            (
                o.skipped[0].logical_id.as_str(),
                o.skipped[0].reason.as_str(),
                o.skipped[0].flag
            ),
            ("S/B", NOT_FOUND, true)
        );
        let new = &o.files[0].new;
        assert!(
            new.contains("`arn:${Aws.PARTITION}:iam::1:role/a`")
                && new.contains("'arn:aws:iam::1:role/b'"),
            "{new}"
        );
    }

    #[test]
    fn a_compiled_typescript_app_is_edited_and_a_javascript_app_is_not() {
        let d = app("compiled", &[("bin/app.ts", STACK)]);
        std::fs::write(d.join("cdk.json"), r#"{"app": "node dist/bin/app.js"}"#).unwrap();
        let c = || change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource");
        // No tsconfig.json: nothing says the output is compiled from the source.
        assert_eq!(one(&d, c()).skipped[0].reason, NOT_TYPESCRIPT);
        std::fs::write(
            d.join("tsconfig.json"),
            r#"{"compilerOptions": {"outDir": "dist", "rootDir": "."}}"#,
        )
        .unwrap();
        let o = one(&d, c());
        assert_eq!((o.applied, o.skipped.len()), (1, 0), "{:?}", o.skipped);
        // A plain JavaScript app keeps the reason.
        let d = app("plainjs", &[("bin/app.js", "const a = 'arn:aws:x';\n")]);
        std::fs::write(d.join("cdk.json"), r#"{"app": "node bin/app.js"}"#).unwrap();
        std::fs::write(d.join("tsconfig.json"), "{}").unwrap();
        assert_eq!(one(&d, c()).skipped[0].reason, NOT_TYPESCRIPT);
    }

    const ROLE_LEAF: &str = "arn:aws:iam::210987654321:role/Writer";

    fn role_value(_: &str, _: &str) -> Option<String> {
        Some(ROLE_LEAF.to_string())
    }

    fn role_change() -> RequiredChange {
        change("S/A", "Properties.A", "arn:aws:", PART, "S/A/Resource")
    }

    #[test]
    fn a_template_literal_is_matched_by_its_fixed_text() {
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = { role: `arn:aws:iam::${config.remote}:role/Writer`, other: 'x' };\n";
        let d = app("tpl", &[("lib/a.ts", src)]);
        let o = fix(&d, &[role_change()], &role_value);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 1);
        assert!(
            o.files[0]
                .new
                .contains("`arn:${Aws.PARTITION}:iam::${config.remote}:role/Writer`"),
            "{}",
            o.files[0].new
        );
    }

    #[test]
    fn a_template_literal_with_two_interpolations_and_a_missing_import_is_edited() {
        let src =
            "import { Stack } from 'aws-cdk-lib';\nconst a = `${p}arn:aws:iam::${x}:role/${y}`;\n";
        let d = app("tpl2", &[("lib/a.ts", src)]);
        let leaf = |_: &str, _: &str| Some("pre-arn:aws:iam::1:role/Writer".to_string());
        let o = fix(&d, &[role_change()], &leaf);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        let new = &o.files[0].new;
        assert!(new.starts_with("import { Stack, Aws } from"), "{new}");
        assert!(
            new.contains("`${p}arn:${Aws.PARTITION}:iam::${x}:role/${y}`"),
            "{new}"
        );
    }

    #[test]
    fn two_template_literals_with_the_same_fixed_text_are_both_edited() {
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = `arn:aws:iam::${x}:role/Writer`;\nconst b = `arn:aws:iam::${y}:role/Writer`;\n";
        let d = app("tpl3", &[("lib/a.ts", src)]);
        let o = fix(&d, &[role_change()], &role_value);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 2);
        let new = &o.files[0].new;
        assert!(
            new.contains("`arn:${Aws.PARTITION}:iam::${x}:role/Writer`"),
            "{new}"
        );
        assert!(
            new.contains("`arn:${Aws.PARTITION}:iam::${y}:role/Writer`"),
            "{new}"
        );
    }

    #[test]
    fn a_template_literal_that_does_not_match_or_whose_find_is_a_value_is_not_found() {
        // Another fixed text.
        let src =
            "import { Aws } from 'aws-cdk-lib';\nconst a = `arn:aws:iam::${x}:role/Reader`;\n";
        let d = app("tpl4", &[("lib/a.ts", src)]);
        let o = fix(&d, &[role_change()], &role_value);
        assert_eq!(
            (o.skipped[0].reason.as_str(), o.skipped[0].flag),
            (NOT_FOUND, true)
        );
        // The literal to replace comes from the value, not from the source text.
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = `arn:aws:secretsmanager:${region}:${account}:secret:S-*`;\n";
        let d = app("tpl5", &[("lib/a.ts", src)]);
        let leaf =
            |_: &str, _: &str| Some("arn:aws:secretsmanager:eu-central-1:1:secret:S-*".into());
        let c = change(
            "S/A",
            "Properties.A",
            "eu-central-1",
            "${Aws.REGION}",
            "S/A/Resource",
        );
        let o = fix(&d, &[c], &leaf);
        assert_eq!(o.skipped[0].reason, NOT_FOUND);
        // An escape in the fixed text is not what the string holds.
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = `arn:aws:iam::${x}:role/W\\n`;\n";
        let d = app("tpl7", &[("lib/a.ts", src)]);
        let leaf = |_: &str, _: &str| Some("arn:aws:iam::1:role/W\n".to_string());
        let o = fix(&d, &[role_change()], &leaf);
        assert_eq!(o.skipped[0].reason, NOT_FOUND);
        // The text is in the fixed part and in a value: its places are not known.
        let src = "import { Aws } from 'aws-cdk-lib';\nconst a = `arn:aws:x:${arn}`;\n";
        let d = app("tpl6", &[("lib/a.ts", src)]);
        let leaf = |_: &str, _: &str| Some("arn:aws:x:arn:aws:y".to_string());
        let o = fix(&d, &[role_change()], &leaf);
        assert_eq!(o.skipped[0].reason, NOT_FOUND);
    }

    #[test]
    fn fixed_text_matching_keeps_the_order_and_the_ends() {
        let m = |whole: &str, parts: &[&str]| matches_template(whole, parts);
        assert!(m("a-1-b-2-c", &["a-", "-b-", "-c"]));
        assert!(m("ac", &["a", "c"]));
        assert!(!m("a", &["a", "a"]), "the parts do not overlap");
        assert!(!m("xa-b", &["a-", "-b"]));
        assert!(!m("a-1-c-2-b", &["a-", "-b-", "-c"]));
        assert!(m("anything", &["", ""]));
    }

    #[test]
    fn a_string_is_read_at_its_path() {
        let p = serde_json::json!({"A": {"B": ["x", {"C": "y"}]}});
        assert_eq!(string_at(&p, "Properties.A.B[0]").as_deref(), Some("x"));
        assert_eq!(string_at(&p, "Properties.A.B[1].C").as_deref(), Some("y"));
        assert_eq!(string_at(&p, "Properties.A.B"), None);
        assert_eq!(string_at(&p, "Value"), None);
        let v = serde_json::json!("s3.eu-central-1.amazonaws.com/x");
        assert_eq!(
            string_at(&v, "Value").as_deref(),
            Some("s3.eu-central-1.amazonaws.com/x")
        );
    }

    #[test]
    fn a_service_principal_does_not_make_an_output_suffix_not_unique() {
        let src = format!(
            "{CDK_HEAD}import * as iam from 'aws-cdk-lib/aws-iam';\nnew iam.ServicePrincipal('lambda.amazonaws.com');\nconst v = 's3.eu-central-1.amazonaws.com/x';\n"
        );
        let d = app("principal", &[("lib/s.ts", &src)]);
        let c = [change(
            "S/Outputs/Endpoint",
            "Value",
            "amazonaws.com",
            "${Aws.URL_SUFFIX}",
            "S/Outputs/Endpoint",
        )];
        // Without the whole string the suffix is in the source twice.
        let o = fix(&d, &c, &|_: &str, _: &str| None);
        assert_eq!(o.skipped[0].reason, NOT_UNIQUE);
        let leaf = leaves(&[("S/Outputs/Endpoint", "s3.eu-central-1.amazonaws.com/x")]);
        let o = fix(&d, &c, &leaf);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        let new = &o.files[0].new;
        assert!(new.contains("'lambda.amazonaws.com'"), "{new}");
        assert!(
            new.contains("`s3.eu-central-1.${Aws.URL_SUFFIX}/x`"),
            "{new}"
        );
    }

    #[test]
    fn a_cdk_nag_suppression_with_the_old_text_is_named_and_not_edited() {
        let src = format!(
            "{CDK_HEAD}const r = 'arn:aws:s3:::b/*';\nconst s = {{ appliesTo: ['Resource::arn:aws:s3:::b/*', {{ regex: '/^Resource::arn:aws:s3:.*$/g' }}, 'Resource::arn:aws:kms:*:*:key/*', 'Action::s3:Get*'] }};\n"
        );
        let d = app("nag", &[("lib/s.ts", &src)]);
        let leaf = leaves(&[("R", "arn:aws:s3:::b/*")]);
        let o = fix(&d, &[at("R", "Properties.R", PART)], &leaf);
        assert_eq!(o.applied, 1);
        let hints: Vec<(&str, &str, bool)> = o
            .skipped
            .iter()
            .map(|s| (s.path.as_str(), s.reason.as_str(), s.flag))
            .collect();
        assert_eq!(
            hints,
            [
                ("lib/s.ts:3", SUPPRESSION, true),
                ("lib/s.ts:3", SUPPRESSION, true)
            ]
        );
        let new = &o.files[0].new;
        assert!(new.contains("'Resource::arn:aws:s3:::b/*'"), "{new}");
        // Nothing edited, no hint.
        let o = fix(&d, &[at("R", "Properties.R", PART)], &|_: &str, _: &str| {
            None
        });
        assert!(o.skipped.iter().all(|s| s.reason != SUPPRESSION));
    }

    /// A leaf by logical id.
    fn leaves(pairs: &[(&str, &str)]) -> impl Fn(&str, &str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        // The whole `Fn::Join` is not known.
        move |id, path| {
            (!path.ends_with("Fn::Join[1]"))
                .then(|| map.get(id).cloned())
                .flatten()
        }
    }

    const JOIN0: &str = "Properties.Doc.Resource.Fn::Join[1][0]";
    const CDK_HEAD: &str = "import { Stack } from 'aws-cdk-lib';\n";

    fn at(id: &str, path: &str, with: &str) -> RequiredChange {
        change(id, path, "arn:aws:", with, &format!("S/{id}/Resource"))
    }

    #[test]
    fn case_a_a_helper_called_many_times_is_one_edit() {
        let src = format!(
            "{CDK_HEAD}class P {{\n  stackArn(n: string) {{\n    return `arn:aws:cloudformation:${{this.region}}:${{this.account}}:stack/${{n}}/*`;\n  }}\n  build() {{ this.stackArn('a'); this.stackArn('b'); this.stackArn('c'); }}\n}}\n"
        );
        let d = app("case-a", &[("lib/p.ts", &src)]);
        let leaf = leaves(&[
            ("R1", "arn:aws:cloudformation:eu-central-1:1:stack/a/*"),
            ("R2", "arn:aws:cloudformation:eu-central-1:1:stack/b/*"),
            ("R3", "arn:aws:cloudformation:eu-central-1:1:stack/c/*"),
        ]);
        let c = [
            at("R1", "Properties.R", PART),
            at("R2", "Properties.R", PART),
            at("R3", "Properties.R", PART),
        ];
        let o = fix(&d, &c, &leaf);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 1);
        assert_eq!(
            o.files[0]
                .new
                .matches("arn:${Aws.PARTITION}:cloudformation:")
                .count(),
            1
        );
        // One edit resolves the three places; each is listed once, at the line of the edit.
        let resolved: Vec<(&str, usize)> = o
            .resolved
            .iter()
            .map(|r| (r.logical_id.as_str(), r.edits.len()))
            .collect();
        assert_eq!(resolved, [("R1", 1), ("R2", 1), ("R3", 1)]);
        assert!(
            o.resolved
                .iter()
                .all(|r| r.edits[0].1 == 4 && r.edits[0].0.ends_with("lib/p.ts"))
        );
    }

    #[test]
    fn a_join_piece_a_literal_cannot_make_is_listed_and_that_literal_is_left() {
        // The source makes a network interface ARN; the template also holds a security
        // group ARN that the CDK library wrote, with the same first piece.
        let src = format!("{CDK_HEAD}const a = `arn:aws:ec2:${{r}}:${{n}}:network-interface/*`;\n");
        let d = app("join-fit", &[("lib/p.ts", &src)]);
        let join = |id: &str, path: &str| {
            let whole = match id {
                "Eni" => "arn:aws:ec2:\u{0}:\u{0}:network-interface/*",
                _ => "arn:aws:ec2:eu-central-1:\u{0}:security-group/\u{0}",
            };
            Some(if path.ends_with("Fn::Join[1]") {
                whole.to_string()
            } else {
                "arn:aws:ec2:".to_string()
            })
        };
        let c = [at("Eni", JOIN0, PART), at("Sg", JOIN0, PART)];
        let o = fix(&d, &c, &join);
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        let left: Vec<(&str, &str)> = o
            .skipped
            .iter()
            .map(|s| (s.logical_id.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(left, [("Sg", NOT_FOUND)]);
        // A literal that makes no reported join is not edited.
        let other = format!("{src}const b = `arn:aws:ec2:${{r}}:${{n}}:volume/*`;\n");
        let d = app("join-fit-2", &[("lib/p.ts", &other)]);
        let o = fix(&d, &c[..1], &join);
        assert_eq!(o.applied, 1, "{:?}", o.skipped);
        assert!(o.files[0].new.contains("`arn:aws:ec2:${r}:${n}:volume/*`"));
    }

    #[test]
    fn case_b_a_shared_variable_is_edited_where_it_is_defined() {
        let src = format!(
            "{CDK_HEAD}const secret = `arn:aws:secretsmanager:${{region}}:${{account}}:secret:x`;\nconst a = [`${{secret}}/one`];\nconst b = [`${{secret}}/two`];\n"
        );
        let d = app("case-b", &[("lib/p.ts", &src)]);
        let leaf = leaves(&[
            ("R1", "arn:aws:secretsmanager:"),
            ("R2", "arn:aws:secretsmanager:"),
        ]);
        let c = [at("R1", JOIN0, PART), at("R2", JOIN0, PART)];
        let o = fix(&d, &c, &leaf);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 1);
        assert!(
            o.files[0]
                .new
                .contains("const secret = `arn:${Aws.PARTITION}:secretsmanager:${region}"),
            "{}",
            o.files[0].new
        );
    }

    #[test]
    fn case_c_literals_in_several_files_are_edited_together_or_not_at_all() {
        // The piece fits a literal of a CDK file and one of a file without CDK code.
        let cdk = format!("{CDK_HEAD}const a = `arn:aws:s3:::${{x}}/a`;\n");
        let plain = "const b = `arn:aws:s3:::${y}/b`;\n";
        let d = app("case-c", &[("lib/a.ts", &cdk), ("lib/b.ts", plain)]);
        let leaf = leaves(&[
            ("R1", "arn:aws:s3:::"),
            ("R2", "arn:aws:s3:::"),
            ("R3", "arn:aws:s3:::"),
        ]);
        let c = [
            at("R1", JOIN0, PART),
            at("R2", JOIN0, PART),
            at("R3", JOIN0, PART),
        ];
        let o = fix(&d, &c, &leaf);
        assert!(o.files.is_empty());
        assert_eq!(o.skipped.len(), 3);
        assert!(
            o.skipped.iter().all(|s| s.reason == SEVERAL),
            "{:?}",
            o.skipped
        );
        // Both files with CDK code: both are edited.
        let both = format!("{CDK_HEAD}const b = `arn:aws:s3:::${{y}}/b`;\n");
        let d = app("case-c2", &[("lib/a.ts", &cdk), ("lib/b.ts", &both)]);
        let o = fix(&d, &c, &leaf);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!((o.applied, o.files.len()), (2, 2));
    }

    #[test]
    fn case_d_places_that_need_different_replacements_are_not_edited() {
        let src = format!(
            "{CDK_HEAD}const a = `arn:aws:s3:::${{x}}`;\nconst b = `arn:aws:s3:::${{y}}`;\n"
        );
        let d = app("case-d", &[("lib/p.ts", &src)]);
        let leaf = leaves(&[("R1", "arn:aws:s3:::"), ("R2", "arn:aws:s3:::")]);
        let c = [
            at("R1", JOIN0, PART),
            at("R2", JOIN0, "arn:${Stack.of(this).partition}:"),
        ];
        let o = fix(&d, &c, &leaf);
        assert!(o.files.is_empty());
        assert_eq!(o.skipped.len(), 2);
        assert!(
            o.skipped.iter().all(|s| s.reason == DIFFERENT),
            "{:?}",
            o.skipped
        );
    }

    /// The text a source file holds `arn` in, for one place of the report.
    fn copies_of(name: &str, files: &[(&str, &str)]) -> Outcome {
        let d = app(name, files);
        let leaf = leaves(&[("R", "arn:aws:iam::1:role/r")]);
        fix(&d, &[at("R", "Properties.R", PART)], &leaf)
    }

    const ARN: &str = "'arn:aws:iam::1:role/r'";

    #[test]
    fn log_lines_messages_assertions_and_test_code_are_not_edited_as_copies() {
        let head = CDK_HEAD;
        for (n, extra) in [
            ("log", format!("console.log({ARN});\n")),
            ("logger", format!("this.logger.info({ARN});\n")),
            ("throw", format!("throw new Error({ARN});\n")),
            ("assert", format!("assert.equal(x, {ARN});\n")),
            ("expect", format!("expect(x).toBe({ARN});\n")),
            (
                "description",
                format!("const p = {{ description: {ARN} }};\n"),
            ),
            (
                "message",
                format!("const p = {{ message: {ARN}, title: {ARN} }};\n"),
            ),
        ] {
            let src = format!("{head}new X({ARN});\n{extra}");
            let o = copies_of(n, &[("lib/a.ts", &src)]);
            assert!(o.skipped.is_empty(), "{n}: {:?}", o.skipped);
            let new = &o.files[0].new;
            assert_eq!(new.matches("${Aws.PARTITION}").count(), 1, "{n}: {new}");
            assert!(new.contains(ARN), "{n}: {new}");
            assert_eq!(o.applied, 1, "{n}");
            assert!(o.also.is_empty(), "{n}");
        }
        // The same literal in test code or a mock file next to the stack.
        for file in [
            "lib/stack-mock.ts",
            "lib/test_utils.ts",
            "support/fixtures/x.ts",
            "lib/e2e.ts",
        ] {
            let other = format!("{head}export const t = {ARN};\n");
            let stack = format!("{head}new X({ARN});\n");
            let o = copies_of("testfile", &[("lib/a.ts", &stack), (file, &other)]);
            assert_eq!(o.applied, 1, "{file}: {:?}", o.skipped);
            assert!(o.files.iter().all(|f| !f.path.ends_with(file)), "{file}");
        }
    }

    #[test]
    fn identical_copies_beyond_the_places_are_edited_and_reported_apart() {
        // One place in the report, three identical literals of the same string.
        let src = format!("{CDK_HEAD}new X({ARN});\nnew Y({ARN});\nnew Z({ARN});\n");
        let o = copies_of("extras", &[("lib/a.ts", &src)]);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        assert_eq!(o.applied, 3);
        // The first literal is the place; the two after it are extra.
        assert_eq!(o.resolved.len(), 1);
        assert_eq!(o.resolved[0].edits.len(), 1);
        assert_eq!(o.resolved[0].edits[0].1, 2);
        let also: Vec<usize> = o.also.iter().map(|a| a.1).collect();
        assert_eq!(also, [3, 4]);
        assert!(
            o.also
                .iter()
                .all(|a| a.0.ends_with("lib/a.ts") && a.2 == "arn:aws:iam::1:role/r")
        );
        // As many literals as places is the counting rule, with nothing extra.
        let src = format!("{CDK_HEAD}new X({ARN});\n");
        let o = copies_of("one", &[("lib/a.ts", &src)]);
        assert!(o.also.is_empty());
        assert_eq!(o.resolved[0].edits.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_place_is_not_claimed_when_its_literal_may_be_in_a_file_that_is_not_read() {
        let a = format!("{CDK_HEAD}const r = {ARN};\nnew X(r);\nnew Y(r);\n");
        let other = format!("{CDK_HEAD}export const t = {ARN};\n");
        let run_with = |name: &str, extra: Option<(&str, &str)>, link: Option<&str>| {
            let d = app(name, &[("lib/a.ts", &a)]);
            if let Some((file, text)) = extra {
                let p = d.join(file);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, text).unwrap();
            }
            if let Some(text) = link {
                // A file outside the app, reached through a link in it.
                let out = crate::test_inputs::TempDir::new("cdk-outside");
                std::fs::write(out.join("ext.ts"), text).unwrap();
                std::os::unix::fs::symlink(out.join("ext.ts"), d.join("lib/ext.ts")).unwrap();
                let leaf = leaves(&[
                    ("R1", "arn:aws:iam::1:role/r"),
                    ("R2", "arn:aws:iam::1:role/r"),
                ]);
                let o = fix(
                    &d,
                    &[
                        at("R1", "Properties.R", PART),
                        at("R2", "Properties.R", PART),
                    ],
                    &leaf,
                );
                return (o, d);
            }
            let leaf = leaves(&[
                ("R1", "arn:aws:iam::1:role/r"),
                ("R2", "arn:aws:iam::1:role/r"),
            ]);
            let o = fix(
                &d,
                &[
                    at("R1", "Properties.R", PART),
                    at("R2", "Properties.R", PART),
                ],
                &leaf,
            );
            (o, d)
        };
        // One constant that feeds two constructs: one edit, both places.
        let (o, _d) = run_with("one-const", None, None);
        assert_eq!((o.applied, o.resolved.len(), o.skipped.len()), (1, 2, 0));
        // A file the walk does not read may hold the same literal: no place is claimed.
        for (n, extra, link) in [
            ("link", None, Some(other.as_str())),
            ("test-dir", Some(("test/a.ts", other.as_str())), None),
            ("test-file", Some(("lib/a.test.ts", other.as_str())), None),
            ("mts", Some(("lib/b.mts", other.as_str())), None),
        ] {
            let (o, d) = run_with(n, extra, link);
            assert_eq!((o.applied, o.resolved.len()), (0, 0), "{n}");
            assert!(o.files.is_empty(), "{n}");
            assert!(
                o.skipped.iter().all(|s| s.reason == NOT_READ),
                "{n}: {:?}",
                o.skipped
            );
            assert_eq!(o.skipped.len(), 2, "{n}");
            assert_eq!(std::fs::read_to_string(d.join("lib/a.ts")).unwrap(), a);
        }
        // A file that is not read and does not hold it changes nothing.
        let (o, _d) = run_with("none", Some(("test/a.ts", "export const x = 1;\n")), None);
        assert_eq!((o.applied, o.resolved.len()), (1, 2));
    }

    #[test]
    fn a_literal_in_a_condition_stops_the_copies() {
        let src = format!(
            "{CDK_HEAD}const a = `arn:aws:s3:::${{x}}`;\nif (v === `arn:aws:s3:::${{y}}`) {{}}\n"
        );
        let d = app("case-cond", &[("lib/p.ts", &src)]);
        let leaf = leaves(&[("R1", "arn:aws:s3:::"), ("R2", "arn:aws:s3:::")]);
        let c = [at("R1", JOIN0, PART), at("R2", JOIN0, PART)];
        let o = fix(&d, &c, &leaf);
        assert!(o.files.is_empty());
        assert!(
            o.skipped.iter().all(|s| s.reason == CONDITION),
            "{:?}",
            o.skipped
        );
    }

    #[test]
    fn a_shape_like_the_dataspace_connector_is_fixed_and_a_plain_string_is_left() {
        let pipeline = format!(
            "{CDK_HEAD}class P {{\n  private stackArn(n: string): string {{\n    return `arn:aws:cloudformation:${{this.region}}:${{this.account}}:stack/${{n}}/*`;\n  }}\n  run() {{ return [this.stackArn('a'), this.stackArn('b')]; }}\n}}\n"
        );
        let connector = format!(
            "{CDK_HEAD}class C {{\n  m() {{\n    const arn = (service: string) =>\n      `arn:aws:${{service}}:${{this.region}}:${{this.account}}`;\n    return [`${{arn('logs')}}:log-group:g*:*`, `${{arn('secretsmanager')}}:secret:s*`];\n  }}\n}}\n"
        );
        let token = format!(
            "{CDK_HEAD}const r = `arn:aws:secretsmanager:${{region}}:${{account}}:secret:${{n}}/*/t.*`;\n"
        );
        let api = format!("{CDK_HEAD}const p = ['arn:aws:execute-api:*'];\n");
        let d = app(
            "shape",
            &[
                ("lib/pipeline.ts", &pipeline),
                ("lib/connector.ts", &connector),
                ("lib/token.ts", &token),
                ("lib/api.ts", &api),
            ],
        );
        let leaf = leaves(&[
            ("P1", "arn:aws:cloudformation:eu-central-1:1:stack/a/*"),
            ("P2", "arn:aws:cloudformation:eu-central-1:1:stack/b/*"),
            ("L1", "arn:aws:logs:"),
            ("L2", "arn:aws:logs:"),
            ("S1", "arn:aws:secretsmanager:"),
            ("S2", "arn:aws:secretsmanager:"),
            ("T1", "arn:aws:secretsmanager:"),
        ]);
        let c = [
            at("P1", "Properties.R", PART),
            at("P2", "Properties.R", PART),
            at("L1", JOIN0, PART),
            at("L2", JOIN0, PART),
            at("S1", JOIN0, PART),
            at("S2", JOIN0, PART),
            at("T1", JOIN0, PART),
        ];
        let o = fix(&d, &c, &leaf);
        assert!(o.skipped.is_empty(), "{:?}", o.skipped);
        let edited: Vec<String> = o
            .files
            .iter()
            .map(|f| f.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(edited, ["connector.ts", "pipeline.ts", "token.ts"]);
        assert!(
            o.files[0]
                .new
                .contains("`arn:${Aws.PARTITION}:${service}:${this.region}"),
            "{}",
            o.files[0].new
        );
    }

    #[test]
    fn the_first_piece_of_a_string_fits_the_start_of_a_template() {
        let t = "`arn:aws:${s}:${r}:${a}`";
        let parts = [(1, 9), (13, 14), (18, 19), (23, 23)];
        let p = |piece: &str| prefix_edits(t, &parts, piece, "arn:aws:");
        assert_eq!(p("arn:aws:logs:"), Some(vec![1]));
        assert_eq!(p("arn:aws:"), Some(vec![1]));
        assert_eq!(p("arn:aws-cn:logs:"), None);
        assert_eq!(p("x-arn:aws:logs:"), None);
    }
}
