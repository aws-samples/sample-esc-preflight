//! `scan --fix`: the scan's `fix` edits applied to the input's own text.
//!
//! `template` edits CloudFormation and AWS SAM templates. This module holds what every
//! kind of edit returns, and the line diff `--diff` prints. Nothing here calls a model
//! or the network.

use std::path::{Path, PathBuf};

pub mod cdk;
pub mod copy;
pub mod hcl;
pub mod source;
pub mod template;
pub mod terraform;
pub mod ts;
pub mod tsapp;

pub use template::apply;
pub(crate) use template::{full_path, locate};

/// The largest source file (`.tf` or `.ts`) that is read: the edits are found in its tokens,
/// which take many times its size in memory. A larger file is not edited.
pub const MAX_SOURCE_BYTES: u64 = 8 << 20;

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

/// A file as it is after the fix.
#[derive(Debug)]
pub struct FileChange {
    pub path: PathBuf,
    /// The text before; `None` for a file the fix creates.
    pub old: Option<String>,
    pub new: String,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub files: Vec<FileChange>,
    /// The values edited in source; one value of a resource that `count` or
    /// `for_each` repeats is one.
    pub applied: usize,
    pub skipped: Vec<Skipped>,
    /// The report's places the edits resolve, each once, with the edits that do it.
    pub resolved: Vec<Resolved>,
    /// How many of `applied` are in each file, by the path the scan sees.
    pub edits_in: std::collections::BTreeMap<PathBuf, usize>,
    /// Literals the identical-copies rule edited beyond the places the report names:
    /// file, 1-based line, and the text of the literal.
    pub also: Vec<(PathBuf, usize, String)>,
}

/// A place of the report that the edits resolve: its resource, path and literal, and
/// the source file and 1-based line of each edit that covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub logical_id: String,
    pub path: String,
    pub find: String,
    pub edits: Vec<(PathBuf, usize)>,
}

/// `list` with each place once, its edits merged, in a stable order.
pub fn resolved(list: Vec<Resolved>) -> Vec<Resolved> {
    let mut by: std::collections::BTreeMap<(String, String, String), Vec<(PathBuf, usize)>> =
        std::collections::BTreeMap::new();
    for r in list {
        by.entry((r.logical_id, r.path, r.find))
            .or_default()
            .extend(r.edits);
    }
    by.into_iter()
        .map(|((logical_id, path, find), mut edits)| {
            edits.sort();
            edits.dedup();
            Resolved {
                logical_id,
                path,
                find,
                edits,
            }
        })
        .collect()
}

/// The reason for a file that another input edits in another way.
pub const OTHER_EDIT: &str = "the file is edited differently for another input";

/// A path made absolute and without `.` and `..` components, through the links of the
/// part that exists.
fn absolute(path: &Path, cwd: &Path) -> PathBuf {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let full = terraform::normalize(&full);
    if let Ok(real) = full.canonicalize() {
        return real;
    }
    match (
        full.parent().and_then(|p| p.canonicalize().ok()),
        full.file_name(),
    ) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => full,
    }
}

/// The directory `git apply` takes a diff of the files `paths` from: `cwd` when every
/// file is under it, else the deepest directory that holds all of them.
fn diff_base(paths: &[PathBuf], cwd: &Path) -> PathBuf {
    if paths.iter().all(|p| p.starts_with(cwd)) {
        return cwd.to_path_buf();
    }
    let mut dirs = paths.iter().filter_map(|p| p.parent());
    let mut base = dirs.next().unwrap_or(cwd).to_path_buf();
    for d in dirs {
        while !d.starts_with(&base) {
            if !base.pop() {
                break;
            }
        }
    }
    base
}

/// Fills `diff` of the inputs' `Fixed` from their `files`, as one diff that `git apply`
/// takes from one directory:
/// - A file that two inputs edit (a Terraform module that is also a configuration of its
///   own) is in the diff once. The input that comes later gives up its edits in the file
///   and they leave its `applied`; when it would edit the file in another way, they are
///   `not_fixed` with `OTHER_EDIT`.
/// - Paths are relative to `diff_from`: the current directory when every edited file is
///   under it, else the deepest directory that holds all of them. No path has `..`.
pub fn settle(fixes: &mut [&mut crate::output::Fixed], cwd: &Path) {
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let mut seen: std::collections::BTreeMap<PathBuf, Option<String>> =
        std::collections::BTreeMap::new();
    let mut kept: Vec<Vec<(PathBuf, FileChange)>> = Vec::new();
    let mut all: Vec<PathBuf> = Vec::new();
    for f in fixes.iter_mut() {
        let mut mine = Vec::new();
        let files = std::mem::take(&mut f.files);
        for c in files {
            let key = absolute(&c.path, &cwd);
            let edits = f.edits_in.get(&c.path).copied().unwrap_or(0);
            match seen.get(&key) {
                Some(first) if *first == Some(c.new.clone()) => {
                    f.applied = f.applied.saturating_sub(edits);
                }
                Some(_) => {
                    f.applied = f.applied.saturating_sub(edits);
                    f.not_fixed.push(crate::output::NotFixed {
                        logical_id: "*".into(),
                        path: Some(c.path.display().to_string()),
                        find: None,
                        reason: OTHER_EDIT.into(),
                        owner_decides: false,
                    });
                }
                None => {
                    seen.insert(key.clone(), Some(c.new.clone()));
                    all.push(key.clone());
                    mine.push((key, c));
                }
            }
        }
        kept.push(mine);
    }
    if all.is_empty() {
        return;
    }
    let base = diff_base(&all, &cwd);
    let from = base.display().to_string();
    for (f, mine) in fixes.iter_mut().zip(kept) {
        for (key, c) in mine {
            let rel = key.strip_prefix(&base).unwrap_or(&key);
            let rel = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            f.diff.push_str(&match &c.old {
                Some(old) => diff(&rel, old, &c.new),
                None => diff_new(&rel, &c.new),
            });
        }
        if !f.diff.is_empty() {
            f.diff_from = Some(from.clone());
        }
    }
}

/// The 1-based line of byte `at` in `text`.
pub fn line_at(text: &str, at: usize) -> usize {
    text[..at.min(text.len())].matches('\n').count() + 1
}

/// A path as a diff header names it: as it is, or C-quoted when it holds a space or a
/// character Git quotes, which `git apply` reads back.
fn quoted(path: &str) -> String {
    if !path
        .chars()
        .any(|c| c.is_control() || matches!(c, ' ' | '"' | '\\'))
    {
        return path.to_string();
    }
    let mut out = String::from("\"");
    for c in path.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\{:03o}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The header lines of a diff for `path`: Git's `a/` and `b/` prefixes for a relative
/// path, so `git apply` takes it; an absolute path as it is, for `patch -p0`.
fn header(path: &str, old_missing: bool) -> String {
    let rel = path.trim_start_matches("./");
    if rel.starts_with('/') {
        let name = quoted(rel);
        return if old_missing {
            format!("--- /dev/null\n+++ {name}\n")
        } else {
            format!("--- {name}\n+++ {name}\n")
        };
    }
    let (a, b) = (quoted(&format!("a/{rel}")), quoted(&format!("b/{rel}")));
    if old_missing {
        format!("--- /dev/null\n+++ {b}\n")
    } else {
        format!("--- {a}\n+++ {b}\n")
    }
}

/// A unified diff of `old` and `new` with three lines of context, empty when they are
/// equal.
pub fn diff(path: &str, old: &str, new: &str) -> String {
    diff_of(path, Some(old), new)
}

/// The diff that creates the file `path` with the text `new`.
pub fn diff_new(path: &str, new: &str) -> String {
    diff_of(path, None, new)
}

fn diff_of(path: &str, old: Option<&str>, new: &str) -> String {
    let a: Vec<&str> = old.unwrap_or_default().split_inclusive('\n').collect();
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    if old.is_some() && a == b {
        return String::new();
    }
    let ops = edit_script(&a, &b);
    let mut out = header(path, old.is_none());
    for h in hunks(&ops, 3) {
        out.push_str(&render(&ops[h.0..h.1], &a, &b));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Keep,
    Del,
    Ins,
}

/// The ops of an edit script.
type Script = Vec<(Op, usize, usize)>;

/// How many numbers Myers' search may keep while it runs: the band of live diagonals of
/// each step, 4 bytes each. A search that needs more gives the coarse script.
const BAND_BUDGET: usize = 16 * 1024 * 1024;

/// How an edit script was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// The two texts have the same number of lines: line by line.
    Aligned,
    /// Myers' search, which kept this many numbers.
    Searched(usize),
    /// The search would have kept more than the budget: the lines between the common
    /// start and end are one deletion and one insertion. It applies, and is larger.
    Coarse,
}

/// The line edit script from `a` to `b`: the common prefix and suffix are cut off and
/// the rest is compared line by line when both sides have as many lines, else searched
/// with Myers' O(ND) algorithm. Each op names the line it consumes.
fn edit_script(a: &[&str], b: &[&str]) -> Vec<(Op, usize, usize)> {
    edit_script_in(a, b, BAND_BUDGET).0
}

fn edit_script_in(a: &[&str], b: &[&str], budget: usize) -> (Vec<(Op, usize, usize)>, How) {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut ops: Vec<(Op, usize, usize)> = (0..prefix).map(|i| (Op::Keep, i, i)).collect();
    let (middle, how) = if am.len() == bm.len() {
        (aligned(am, bm), How::Aligned)
    } else {
        match myers(am, bm, budget) {
            Some((ops, kept)) => (ops, How::Searched(kept)),
            None => (coarse(am.len(), bm.len()), How::Coarse),
        }
    };
    for (op, i, j) in middle {
        ops.push((op, i + prefix, j + prefix));
    }
    let (la, lb) = (a.len() - suffix, b.len() - suffix);
    ops.extend((0..suffix).map(|k| (Op::Keep, la + k, lb + k)));
    (ops, how)
}

/// Two sides of the same number of lines: each run of lines that differ is its
/// deletions, then its insertions.
fn aligned(a: &[&str], b: &[&str]) -> Vec<(Op, usize, usize)> {
    let mut ops = Vec::new();
    let mut i = 0;
    while i < a.len() {
        if a[i] == b[i] {
            ops.push((Op::Keep, i, i));
            i += 1;
            continue;
        }
        let end = (i..a.len()).find(|&k| a[k] == b[k]).unwrap_or(a.len());
        ops.extend((i..end).map(|k| (Op::Del, k, k)));
        ops.extend((i..end).map(|k| (Op::Ins, k, k)));
        i = end;
    }
    ops
}

/// All of `a` deleted, then all of `b` inserted.
fn coarse(n: usize, m: usize) -> Vec<(Op, usize, usize)> {
    let mut ops: Vec<(Op, usize, usize)> = (0..n).map(|i| (Op::Del, i, 0)).collect();
    ops.extend((0..m).map(|j| (Op::Ins, 0, j)));
    ops
}

/// Myers' shortest edit script. Ops carry the index of the line in `a` (Keep, Del) and
/// in `b` (Keep, Ins) they consume; the other index is where the other side stands.
/// Each step keeps only the diagonals it can still be reached from, 2d-1 numbers, so
/// the memory is O(D squared) and not O(D x (N+M)); it gives `None` when that would be
/// more than `budget` numbers, else the script and how many numbers were kept.
fn myers(a: &[&str], b: &[&str], budget: usize) -> Option<(Script, usize)> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    if n == 0 || m == 0 {
        return Some((coarse(a.len(), b.len()), 0));
    }
    let max = n + m;
    let offset = max;
    let mut v = vec![0i32; (2 * max + 2) as usize];
    let idx = |k: isize| (k + offset) as usize;
    // The band of `v` before step d: diagonals -(d-1) to d-1.
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut kept = 0usize;
    'search: for d in 0..=max {
        if d > 0 {
            kept += (2 * d - 1) as usize;
            if kept > budget {
                return None;
            }
            trace.push(v[idx(-(d - 1))..=idx(d - 1)].to_vec());
        } else {
            trace.push(Vec::new());
        }
        let mut k = -d;
        while k <= d {
            let mut x = if k == -d || (k != d && v[idx(k - 1)] < v[idx(k + 1)]) {
                v[idx(k + 1)]
            } else {
                v[idx(k - 1)] + 1
            } as isize;
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx(k)] = x as i32;
            if x >= n && y >= m {
                break 'search;
            }
            k += 2;
        }
    }
    // Walk the trace back from the end to the start.
    let (mut x, mut y) = (n, m);
    let mut rev: Vec<(Op, usize, usize)> = Vec::new();
    for d in (0..trace.len() as isize).rev() {
        let vd = &trace[d as usize];
        // Diagonal k of the band is at k + d - 1.
        let at = |k: isize| vd[(k + d - 1) as usize] as isize;
        let k = x - y;
        let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let (px, py) = if d == 0 {
            (0, 0)
        } else {
            (at(prev_k), at(prev_k) - prev_k)
        };
        while x > px && y > py {
            x -= 1;
            y -= 1;
            rev.push((Op::Keep, x as usize, y as usize));
        }
        if d > 0 {
            if x == px {
                y -= 1;
                rev.push((Op::Ins, x as usize, y as usize));
            } else {
                x -= 1;
                rev.push((Op::Del, x as usize, y as usize));
            }
        }
    }
    rev.reverse();
    Some((rev, kept))
}

/// The ranges of `ops` that make a hunk: each change with `context` lines around it,
/// merged where they touch.
fn hunks(ops: &[(Op, usize, usize)], context: usize) -> Vec<(usize, usize)> {
    let changed: Vec<usize> = (0..ops.len()).filter(|&i| ops[i].0 != Op::Keep).collect();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &c in &changed {
        let (start, end) = (c.saturating_sub(context), (c + 1 + context).min(ops.len()));
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = end,
            _ => out.push((start, end)),
        }
    }
    out
}

/// One hunk: its header and lines.
fn render(ops: &[(Op, usize, usize)], a: &[&str], b: &[&str]) -> String {
    let count = |side: Op| {
        ops.iter()
            .filter(|o| o.0 == Op::Keep || o.0 == side)
            .count()
    };
    let (old_n, new_n) = (count(Op::Del), count(Op::Ins));
    // The first line of each side the hunk touches, or the line before an empty range.
    let first = |old: bool| {
        ops.iter()
            .find(|o| o.0 == Op::Keep || o.0 == if old { Op::Del } else { Op::Ins })
            .map(|o| if old { o.1 } else { o.2 })
    };
    // An empty side begins after the line the other side's first op stands at.
    let start = |old: bool, n: usize| match first(old) {
        Some(i) if n > 0 => i + 1,
        Some(i) => i,
        None => 0,
    };
    let (os, ns) = (start(true, old_n), start(false, new_n));
    let mut out = format!("@@ -{os},{old_n} +{ns},{new_n} @@\n");
    let line = |sign: char, s: &str| {
        let mut l = format!("{sign}{s}");
        if !s.ends_with('\n') {
            l.push_str("\n\\ No newline at end of file\n");
        }
        l
    };
    for &(op, i, j) in ops {
        match op {
            Op::Keep => out.push_str(&line(' ', a[i])),
            Op::Del => out.push_str(&line('-', a[i])),
            Op::Ins => out.push_str(&line('+', b[j])),
        }
    }
    out
}

/// Runs `git apply` (with `--check` for `check`) on `diff` in `dir`: `None` when there is
/// no `git` to run, which a test reports and skips for; else whether it took the diff, and
/// what it said when not.
#[cfg(test)]
pub(crate) fn git_apply(
    dir: &Path,
    diff: &str,
    check: bool,
) -> Option<std::result::Result<(), String>> {
    use std::io::Write;
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(dir).arg("apply");
    if check {
        cmd.arg("--check");
    }
    let mut child = cmd
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A write that fails shows in the exit status.
        let _ = stdin.write_all(diff.as_bytes());
    }
    let done = child.wait_with_output().ok()?;
    Some(if done.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&done.stderr).into_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies a unified diff made by `diff` to `old` the way `patch` does, for the
    /// hunks this module writes.
    fn apply_diff(old: &str, d: &str) -> String {
        let a: Vec<&str> = old.split_inclusive('\n').collect();
        let mut out: Vec<String> = Vec::new();
        let mut at = 0;
        let mut lines = d.lines().skip(2).peekable();
        while let Some(h) = lines.next() {
            let nums: Vec<usize> = h
                .trim_start_matches("@@ -")
                .split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().unwrap())
                .collect();
            let (os, on) = (nums[0], nums[1]);
            let start = if on == 0 { os } else { os - 1 };
            while at < start {
                out.push(a[at].to_string());
                at += 1;
            }
            while let Some(l) = lines.peek() {
                if l.starts_with("@@") {
                    break;
                }
                let l = lines.next().unwrap();
                let no_nl = lines.peek() == Some(&"\\ No newline at end of file");
                if no_nl {
                    lines.next();
                }
                let body = &l[1..];
                let text = if no_nl {
                    body.to_string()
                } else {
                    format!("{body}\n")
                };
                match &l[..1] {
                    " " => {
                        out.push(text);
                        at += 1;
                    }
                    "-" => at += 1,
                    _ => out.push(text),
                }
            }
        }
        out.extend(a[at..].iter().map(|s| s.to_string()));
        out.concat()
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

    #[test]
    fn an_inserted_line_is_a_hunk_with_one_more_line_on_the_new_side() {
        let d = diff(
            "a.tf",
            "a\nb\nc\nd\ne\nf\ng\n",
            "a\nb\nc\nNEW\nd\ne\nf\ng\n",
        );
        assert_eq!(
            d,
            "--- a/a.tf\n+++ b/a.tf\n@@ -1,6 +1,7 @@\n a\n b\n c\n+NEW\n d\n e\n f\n"
        );
    }

    #[test]
    fn distant_changes_are_separate_hunks_and_near_ones_are_one() {
        let old: String = (1..=30).map(|i| format!("l{i}\n")).collect();
        let far = old.replace("l3\n", "x\n").replace("l28\n", "y\n");
        assert_eq!(diff("f", &old, &far).matches("@@ -").count(), 2);
        let near = old.replace("l3\n", "x\n").replace("l8\n", "y\n");
        assert_eq!(diff("f", &old, &near).matches("@@ -").count(), 1);
    }

    #[test]
    fn insertions_deletions_and_moves_round_trip() {
        let old: String = (1..=40).map(|i| format!("line {i}\n")).collect();
        let cases = [
            old.replacen("line 1\n", "first\nline 1\n", 1),
            old.replacen("line 40\n", "line 40\nlast\n", 1),
            old.replacen("line 20\n", "", 1),
            old.replacen("line 5\n", "a\nb\nc\n", 1)
                .replacen("line 30\n", "", 1),
            format!("{old}tail without newline"),
            String::new(),
            "one\n".to_string(),
        ];
        for new in cases {
            let d = diff("f", &old, &new);
            assert_eq!(apply_diff(&old, &d), new, "{d}");
            let d = diff("f", &new, &old);
            assert_eq!(apply_diff(&new, &d), old, "{d}");
        }
    }

    fn lines_of(text: &str) -> Vec<&str> {
        text.split_inclusive('\n').collect()
    }

    /// A file of `n` lines, and the same file with every `step`th line changed.
    fn big(n: usize, step: usize) -> (String, String) {
        let old: String = (0..n).map(|i| format!("line {i}\n")).collect();
        let new: String = (0..n)
            .map(|i| {
                if i % step == 1 {
                    format!("line {i} edited\n")
                } else {
                    format!("line {i}\n")
                }
            })
            .collect();
        (old, new)
    }

    #[test]
    fn a_big_file_with_many_edits_keeps_a_bounded_search() {
        // Edits that leave the number of lines alone are not searched at all.
        let (old, new) = big(60_000, 30);
        let (ops, how) = edit_script_in(&lines_of(&old), &lines_of(&new), BAND_BUDGET);
        assert_eq!(how, How::Aligned);
        assert_eq!(ops.iter().filter(|o| o.0 == Op::Del).count(), 2_000);
        assert_eq!(apply_diff(&old, &diff("f", &old, &new)), new);
        // One more line forces the search. The band kept per step is 2d-1 numbers, so
        // the total is d squared; the whole trace of the earlier code was d x (n+m).
        let (old, mut new) = big(20_000, 40);
        new.insert_str(0, "extra\n");
        let (a, b) = (lines_of(&old), lines_of(&new));
        let (ops, how) = edit_script_in(&a, &b, BAND_BUDGET);
        let How::Searched(kept) = how else {
            panic!("{how:?}")
        };
        let d = ops.iter().filter(|o| o.0 != Op::Keep).count();
        assert!(kept <= d * d, "kept {kept} numbers for d = {d}");
        assert!(
            kept * 20 < d * (a.len() + b.len()),
            "{kept} is not far below the full trace"
        );
        assert_eq!(apply_diff(&old, &diff("f", &old, &new)), new);
    }

    #[test]
    fn a_search_over_the_budget_gives_one_hunk_that_still_applies() {
        let (old, mut new) = big(3_000, 3);
        new.push_str("tail\n");
        let (a, b) = (lines_of(&old), lines_of(&new));
        let (ops, how) = edit_script_in(&a, &b, 10_000);
        assert_eq!(how, How::Coarse);
        assert!(
            ops.iter().filter(|o| o.0 == Op::Keep).count() < 3,
            "only the ends are kept"
        );
        let d = {
            let mut out = header("f", false);
            for h in hunks(&ops, 3) {
                out.push_str(&render(&ops[h.0..h.1], &a, &b));
            }
            out
        };
        assert_eq!(apply_diff(&old, &d), new);
        // The default budget holds a search this size, which is the smaller diff.
        assert!(matches!(
            edit_script_in(&a, &b, BAND_BUDGET).1,
            How::Searched(_)
        ));
    }

    #[test]
    fn a_diff_with_a_space_or_a_quote_in_the_path_is_quoted_as_git_reads_it() {
        assert_eq!(
            diff("my app/a.tf", "x\n", "y\n"),
            "--- \"a/my app/a.tf\"\n+++ \"b/my app/a.tf\"\n@@ -1,1 +1,1 @@\n-x\n+y\n"
        );
        assert!(diff("a\"b\\c\td", "x\n", "y\n").starts_with("--- \"a/a\\\"b\\\\c\\td\"\n"));
    }

    #[test]
    fn a_diff_with_hunks_of_every_kind_passes_git_apply_check() {
        let dir = crate::test_inputs::TempDir::new("diff-check");
        std::fs::create_dir_all(dir.join("my dir")).unwrap();
        let (old, new) = big(300, 7);
        std::fs::write(dir.join("my dir/f.txt"), &old).unwrap();
        let (ins_old, ins_new) = (
            "a\nb\nc\nd\ne\nf\ng\nh\n",
            "a\nb\nc\nINS1\nINS2\nd\ne\nf\ng\nh\nz\n",
        );
        std::fs::write(dir.join("ins.txt"), ins_old).unwrap();
        let d = diff("my dir/f.txt", &old, &new)
            + &diff("ins.txt", ins_old, ins_new)
            + &diff_new("n.txt", "x\ny");
        match git_apply(&dir, &d, true) {
            None => eprintln!("skipped: git is not installed, so git apply is not run"),
            Some(checked) => {
                checked.unwrap_or_else(|e| panic!("git apply --check: {e}"));
                git_apply(&dir, &d, false).unwrap().unwrap();
                assert_eq!(
                    std::fs::read_to_string(dir.join("my dir/f.txt")).unwrap(),
                    new
                );
                assert_eq!(std::fs::read_to_string(dir.join("n.txt")).unwrap(), "x\ny");
                assert_eq!(
                    std::fs::read_to_string(dir.join("ins.txt")).unwrap(),
                    ins_new
                );
            }
        }
    }

    #[test]
    fn a_new_file_is_a_diff_from_nothing() {
        let d = diff_new("m/esc_data.tf", "a\nb\n");
        assert_eq!(
            d,
            "--- /dev/null\n+++ b/m/esc_data.tf\n@@ -0,0 +1,2 @@\n+a\n+b\n"
        );
    }
}
