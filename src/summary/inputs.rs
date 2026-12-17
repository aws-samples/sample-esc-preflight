//! The summary of a scan of several inputs: the verdict across them, then one line
//! per input. The JSON report has the detail.

use super::plural_n;
use crate::output::{InputOut, InputStatus, InputVerdict, Scan};
use crate::report::clean;
use crate::tui::{Frame, Run, Style, width};

/// Input lines shown before the rest is counted.
const MAX_INPUT_LINES: usize = 20;

pub fn inputs_summary(scan: &Scan, st: Style, run: &Run) -> String {
    let s = &scan.summary;
    let mut f = Frame::new(st);
    let pen = f.pen;
    let dot = pen.dot();
    let target = clean(&scan.run.target_region);
    let count = |status| scan.inputs.iter().filter(|i| i.status == status).count();
    let (scanned, needs, errors) = (
        count(InputStatus::Scanned),
        count(InputStatus::NeedsInput),
        count(InputStatus::Error),
    );
    let mut what = vec![plural_n(scanned, "input") + " scanned"];
    if needs > 0 {
        what.push(format!("{needs} need input"));
    }
    if errors > 0 {
        what.push(plural_n(errors, "error"));
    }
    what.push(plural_n(s.resources, "resource"));
    let mut how = vec![match scan.sources.as_ref().and_then(|x| x.live.as_ref()) {
        Some(l) => format!("live mode, account {}", clean(&l.account_id)),
        None => "public mode".into(),
    }];
    if let Some(e) = run.elapsed {
        how.push(crate::tui::elapsed(e));
    }
    f.blank();
    f.boxed(vec![
        pen.dim(&what.join(dot)),
        format!(
            "{} {}  {}",
            pen.arrow(),
            pen.bold(&target),
            pen.dim(&how.join(dot))
        ),
    ]);
    f.blank();

    let by = |v| scan.inputs.iter().filter(|i| i.verdict == Some(v)).count();
    let (blocked, after, ready) = (
        by(InputVerdict::Blocked),
        by(InputVerdict::ReadyAfterChanges),
        by(InputVerdict::Ready),
    );
    let mut counts = Vec::new();
    if blocked > 0 {
        counts.push(pen.red(&format!("{blocked} blocked")));
    }
    if after > 0 {
        counts.push(format!("{after} ready after changes"));
    }
    if ready > 0 {
        counts.push(pen.acc(&format!("{ready} ready")));
    }
    let (glyph, verdict) = if blocked > 0 {
        (
            pen.block(),
            format!("Not all inputs are ready for {target}"),
        )
    } else if after > 0 {
        (pen.act(), format!("Ready for {target} after the changes"))
    } else if scanned > 0 && needs + errors == 0 {
        (pen.ok(), format!("Ready for {target}"))
    } else {
        (pen.verify(), "Some inputs were not scanned".to_string())
    };
    super::moves::verdict(&mut f, glyph, &verdict, counts);

    // The inputs that need something, worst first; ready ones are counted above.
    let rank = |i: &&InputOut| match (i.status, i.verdict) {
        (InputStatus::Error, _) => 0,
        (_, Some(InputVerdict::Blocked)) => 1,
        (InputStatus::NeedsInput, _) => 2,
        (_, Some(InputVerdict::ReadyAfterChanges)) => 3,
        _ => 4,
    };
    let mut listed: Vec<&InputOut> = scan.inputs.iter().filter(|i| rank(i) < 4).collect();
    listed.sort_by_key(rank);
    if listed.is_empty() {
        f.blank();
        f.fitted("", &crate::tui::json_line(&pen, run, None));
        return f.render(&format!("preflight-cli {}", clean(&scan.run.tool_version)));
    }
    let root = common_dir(scan.inputs.iter().map(|i| i.path.as_str()));
    f.section(
        "Inputs",
        pen.dim(&format!(
            "under {}",
            clean(if root.is_empty() { "." } else { root })
        )),
    );
    for i in listed.iter().take(MAX_INPUT_LINES) {
        let (glyph, detail) = match (i.status, i.verdict) {
            (InputStatus::NeedsInput, _) => (
                pen.verify(),
                format!("needs input: {}", clean(i.command.as_deref().unwrap_or(""))),
            ),
            (InputStatus::Error, _) => (
                pen.block(),
                format!("error: {}", clean(i.error.as_deref().unwrap_or(""))),
            ),
            (_, v) => {
                let mut parts = Vec::new();
                if i.fixes > 0 {
                    parts.push(plural_n(i.fixes, "fix"));
                }
                if i.proposals > 0 {
                    parts.push(plural_n(i.proposals, "proposal"));
                }
                if i.flags > 0 {
                    parts.push(plural_n(i.flags, "flag"));
                }
                let glyph = if v == Some(InputVerdict::Blocked) {
                    pen.block()
                } else {
                    pen.act()
                };
                if v == Some(InputVerdict::Blocked) {
                    parts.insert(0, "blocked".into());
                }
                (glyph, parts.join(dot))
            }
        };
        let path = clean(
            i.path
                .strip_prefix(root)
                .unwrap_or(&i.path)
                .trim_start_matches('/'),
        );
        let room = f.inner().saturating_sub(2);
        if width(&path) + 2 + width(&detail) <= room {
            f.line(format!("{glyph} {path}  {}", pen.dim(&detail)));
        } else {
            f.line(format!("{glyph} {}", tail(&path, room, pen.ellipsis())));
            for l in crate::tui::wrap(&detail, room) {
                f.line(format!("  {}", pen.dim(&l)));
            }
        }
    }
    if listed.len() > MAX_INPUT_LINES {
        f.line(pen.dim(&format!(
            "  and {} more in the JSON report",
            listed.len() - MAX_INPUT_LINES
        )));
    }
    f.blank();
    f.fitted("", &crate::tui::json_line(&pen, run, None));
    f.render(&format!("preflight-cli {}", clean(&scan.run.tool_version)))
}

/// What `--fix` (`written`) or `--diff` did, in one line after the summary.
pub fn fix_line(scan: &Scan, written: bool, to: Option<&std::path::Path>) -> String {
    let fixed: Vec<usize> = scan
        .inputs
        .iter()
        .filter_map(|i| i.fixed)
        .filter(|&n| n > 0)
        .collect();
    let values: usize = fixed.iter().sum();
    let left: usize = scan.inputs.iter().map(|i| i.not_fixed.len()).sum();
    let copies = scan.inputs.iter().filter(|i| i.written.is_some()).count();
    let mut out = match (values, written, to) {
        (n, _, Some(dir)) => format!(
            "Wrote {} to {}, {} edited in {}; the originals are unchanged and the summary above is of the copies",
            plural_n(copies, "template"),
            clean(&dir.display().to_string()),
            plural_n(n, "value"),
            plural_n(fixed.len(), "template")
        ),
        (0, ..) => "No template had a fix to apply".to_string(),
        (n, true, _) => format!(
            "Fixed {} in {}; the summary above is of the edited files",
            plural_n(n, "value"),
            plural_n(fixed.len(), "template")
        ),
        (n, false, _) => format!(
            "The diff on stdout edits {} in {}; nothing was written, the summary above is of the templates as edited",
            plural_n(n, "value"),
            plural_n(fixed.len(), "template")
        ),
    };
    if left > 0 {
        out.push_str(&format!(
            ". {} not made, see `not_fixed` in the JSON report",
            plural_n(left, "edit")
        ));
    }
    out.push_str(".\n");
    out
}

/// What `--accept` did, in one line after the summary.
pub fn accept_line(scan: &Scan) -> String {
    let accepted = scan
        .required_changes
        .iter()
        .flat_map(|g| &g.targets)
        .filter(|t| t.accepted)
        .count();
    let unknown = scan
        .warnings
        .iter()
        .find(|w| w.warning.code == crate::report::WarningCode::AcceptedNotFound)
        .map_or(0, |w| w.warning.items.len());
    let mut out = format!(
        "Accepted {}, which --fail-on does not count",
        plural_n(accepted, "finding")
    );
    if unknown > 0 {
        out.push_str(&format!(
            "; {} in the file not found, the gaps may be fixed",
            plural_n(unknown, "id")
        ));
    }
    out.push_str(".\n");
    out
}

/// The end of `s` in `max` columns, with `ellipsis` where it was cut.
fn tail(s: &str, max: usize, ellipsis: &str) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(width(ellipsis));
    format!("{ellipsis}{}", s.chars().skip(n - keep).collect::<String>())
}

/// The directory every path is under, ending before a `/`; empty when there is none.
fn common_dir<'a>(mut paths: impl Iterator<Item = &'a str>) -> &'a str {
    let Some(first) = paths.next() else {
        return "";
    };
    let mut end = first.len();
    for p in paths {
        end = first[..end]
            .char_indices()
            .zip(p.chars())
            .find(|((_, a), b)| a != b)
            .map_or(end.min(p.len()), |((i, _), _)| i);
    }
    // Back to a whole directory name.
    first[..end].rfind('/').map_or("", |i| &first[..i])
}

#[cfg(test)]
mod tests {
    use super::common_dir;

    #[test]
    fn common_dir_ends_at_a_directory() {
        assert_eq!(common_dir(["r/a/x.yaml", "r/a/y.yaml"].into_iter()), "r/a");
        assert_eq!(common_dir(["r/ab.yaml", "r/ac.yaml"].into_iter()), "r");
        assert_eq!(common_dir(["a.yaml", "b.yaml"].into_iter()), "");
        assert_eq!(common_dir(["r/a/x.yaml"].into_iter()), "r/a");
    }
}
