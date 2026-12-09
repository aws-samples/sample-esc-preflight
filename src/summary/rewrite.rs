//! The summary of `rewrite`, in the same frame as the scan's, with its width: the
//! terminal's, from 72 to 100 columns. Nothing is cut to fit: text wraps, inside a word
//! when it has no space, so a path or an expression stays whole.

use crate::remediation::Tier;
use crate::report::{clean, unique};
use crate::rewrite::Rewrite;
use crate::tui::{Destination, Frame, Pen, Run, Style, elapsed, width, wrap};

use super::{MAX_CHANGE_LINES, change_groups, input_kind_label, plural_n, sources_label};

/// Values listed per section before the rest is left to the JSON report.
const SHOWN: usize = 8;

/// `text` in lines of at most `w` columns: at spaces where possible, else after a `.`,
/// `/` or `]` of a path, else inside a word.
fn wrap_hard(text: &str, w: usize) -> Vec<String> {
    let w = w.max(1);
    let mut out = Vec::new();
    for line in wrap(text, w) {
        let mut rest: &[char] = &line.chars().collect::<Vec<_>>();
        let mut owned;
        while rest.len() > w {
            let cut = rest[..w]
                .iter()
                .rposition(|c| matches!(c, '.' | '/' | ']'))
                .filter(|i| *i + 1 >= w / 2)
                .map_or(w, |i| i + 1);
            out.push(rest[..cut].iter().collect());
            owned = rest[cut..].to_vec();
            rest = &owned;
        }
        out.push(rest.iter().collect());
    }
    out
}

/// `text` after `lead`, wrapped under it, and painted line by line.
fn put(f: &mut Frame, lead: &str, text: &str, paint: impl Fn(&str) -> String) {
    let indent = width(lead);
    for (i, l) in wrap_hard(text, f.inner().saturating_sub(indent))
        .iter()
        .enumerate()
    {
        let head = if i == 0 {
            lead.to_string()
        } else {
            " ".repeat(indent)
        };
        f.line(format!("{head}{}", paint(l)));
    }
}

/// Marks the text that is code to type, in text that is wrapped before it is painted.
const CODE_ON: char = '\u{1}';
const CODE_OFF: char = '\u{2}';

/// Like [`put`], and the text between the code marks is painted as code.
fn put_code(f: &mut Frame, lead: &str, text: &str) {
    let pen = f.pen;
    let on = std::cell::Cell::new(false);
    put(f, lead, text, |line| {
        let mut out = String::new();
        let mut piece = String::new();
        let mut flush = |piece: &mut String, code: bool| {
            if code && !piece.is_empty() {
                out.push_str(&pen.code(piece));
            } else {
                out.push_str(piece);
            }
            piece.clear();
        };
        for c in line.chars() {
            if c == CODE_ON || c == CODE_OFF {
                flush(&mut piece, on.get());
                on.set(c == CODE_ON);
            } else {
                piece.push(c);
            }
        }
        flush(&mut piece, on.get());
        out
    });
}

fn more(f: &mut Frame, pen: &Pen, rest: usize) {
    if rest > 0 {
        f.line(format!(
            "    {}",
            pen.dim(&format!(
                "{} {rest} more in the JSON report",
                pen.ellipsis()
            ))
        ));
    }
}

/// The resource a value belongs to, as the summary names it.
fn place(logical_id: &str, cdk_path: Option<&str>, path: &str) -> String {
    clean(&format!(
        "{}.{path}",
        crate::tui::short_id(logical_id, cdk_path)
    ))
}

/// Entries under one `key`, in the order the keys first appear.
fn by_key<K: PartialEq, V>(items: impl IntoIterator<Item = (K, V)>) -> Vec<(K, Vec<V>)> {
    let mut out: Vec<(K, Vec<V>)> = Vec::new();
    for (k, v) in items {
        match out.iter_mut().find(|(x, _)| *x == k) {
            Some((_, vs)) => vs.push(v),
            None => out.push((k, vec![v])),
        }
    }
    out
}

pub fn rewrite_summary(r: &Rewrite, st: Style, run: &Run) -> String {
    let (s, p) = (&r.report.summary, &r.report.data_provenance);
    let mut f = Frame::new(st);
    let pen = f.pen;
    let dot = pen.dot();
    let target = clean(&p.target_region);

    // What ran: the input, and the target with the sources.
    let what = format!(
        "{}{dot}{}",
        input_kind_label(p.input_kind),
        plural_n(s.resources, "resource")
    );
    let mut how = vec![match &p.live {
        Some(l) => format!("live mode, account {}", clean(&l.account_id)),
        None => "public mode".into(),
    }];
    how.extend(sources_label(p));
    if let Some(e) = run.elapsed {
        how.push(elapsed(e));
    }
    let room = f.inner().saturating_sub(4);
    let mut lines: Vec<String> = wrap_hard(&clean(&r.input), room)
        .iter()
        .map(|l| pen.bold(l))
        .collect();
    lines.extend(wrap_hard(&what, room).iter().map(|l| pen.dim(l)));
    let first = format!("{} {}", pen.arrow(), pen.bold(&target));
    let how = how.join(dot);
    if width(&first) + 2 + width(&how) <= room {
        lines.push(format!("{first}  {}", pen.dim(&how)));
    } else {
        lines.push(first);
        lines.extend(wrap_hard(&how, room).iter().map(|l| pen.dim(l)));
    }
    f.blank();
    f.boxed(lines);
    f.blank();

    // The verdict: what changed, what did not, and what is left.
    let left: Vec<_> = change_groups(&r.after)
        .into_iter()
        .filter(|g| g.tier != Tier::Fix)
        .collect();
    let (flagged, skipped): (Vec<_>, Vec<_>) = r.skipped.iter().partition(|s| s.flag);
    let decisions = r.left().count() + flagged.len();
    let a = &r.after.summary;
    let blockers = a.not_available + a.depth_blockers + a.deviation_blockers + a.account_blockers;
    let head = format!(
        "{} {}",
        if blockers > 0 {
            pen.block()
        } else if decisions + skipped.len() > 0 {
            pen.act()
        } else {
            pen.ok()
        },
        pen.bold(&format!("{} applied", plural_n(r.applied.len(), "fix")))
    );
    let mut counts = vec![format!("{} skipped", skipped.len())];
    counts.push(format!("{decisions} need a decision"));
    if blockers > 0 {
        let verb = if blockers == 1 { "remains" } else { "remain" };
        counts.push(pen.red(&format!("{} {verb}", plural_n(blockers, "blocker"))));
    }
    let joined = counts.join(&pen.dim(dot));
    if width(&head) + 3 + width(&joined) <= f.inner() {
        f.line(format!("{head}   {joined}"));
    } else {
        f.line(head);
        f.line(format!("  {joined}"));
    }
    f.blank();

    // Applied: the value, then each text that was replaced.
    f.section("Applied", plural_n(r.applied.len(), "edit"));
    if r.applied.is_empty() {
        f.line(format!("  {} nothing to apply", pen.ok()));
    }
    let applied = by_key(r.applied.iter().map(|a| {
        (
            place(&a.logical_id, a.cdk_path.as_deref(), &a.path),
            format!(
                "`{}` {} {CODE_ON}{}{CODE_OFF}",
                clean(&a.before),
                pen.arrow(),
                clean(&a.after)
            ),
        )
    }));
    for (key, edits) in applied.iter().take(SHOWN) {
        put(&mut f, &format!("  {} ", pen.ok()), key, |l| pen.bold(l));
        for e in edits {
            put_code(&mut f, &format!("    {} ", pen.elbow()), e);
        }
    }
    more(
        &mut f,
        &pen,
        applied
            .iter()
            .skip(SHOWN)
            .map(|(_, e)| e.len())
            .sum::<usize>(),
    );
    f.blank();

    // Skipped: the value, then why.
    if !skipped.is_empty() {
        f.section("Skipped", plural_n(skipped.len(), "edit"));
        let skipped = by_key(skipped.iter().map(|s| {
            (
                place(&s.logical_id, s.cdk_path.as_deref(), &s.path),
                &s.reason,
            )
        }));
        for (key, reasons) in skipped.iter().take(SHOWN) {
            put(&mut f, &format!("  {} ", pen.verify()), key, |l| {
                pen.bold(l)
            });
            for reason in unique(reasons.iter().copied()) {
                put(
                    &mut f,
                    &format!("    {} ", pen.elbow()),
                    &clean(reason),
                    str::to_string,
                );
            }
        }
        more(
            &mut f,
            &pen,
            skipped
                .iter()
                .skip(SHOWN)
                .map(|(_, e)| e.len())
                .sum::<usize>(),
        );
        f.blank();
    }

    // What the owner or the agent skill decides.
    f.section("Left for you", plural_n(decisions, "change"));
    if left.is_empty() {
        f.line(format!("  {} nothing left to decide", pen.ok()));
    }
    for g in left.iter().take(MAX_CHANGE_LINES) {
        let glyph = if g.blocks { pen.block() } else { pen.act() };
        put(
            &mut f,
            &format!("  {glyph} {}  ", pen.bold(g.tier.label())),
            &format!("{} {} {}", g.what, pen.arrow(), g.action),
            str::to_string,
        );
        put(&mut f, &format!("    {} ", pen.elbow()), &g.place, |l| {
            pen.dim(l)
        });
    }
    more(
        &mut f,
        &pen,
        left.iter()
            .skip(MAX_CHANGE_LINES)
            .map(|g| g.n)
            .sum::<usize>(),
    );
    // Values no edit can change: the owner decides, the skill records a flag.
    let flags = by_key(flagged.iter().map(|s| {
        (
            clean(&s.reason),
            place(&s.logical_id, s.cdk_path.as_deref(), &s.path),
        )
    }));
    for (reason, places) in flags.iter().take(SHOWN) {
        put(
            &mut f,
            &format!("  {} {}  ", pen.act(), pen.bold("flag")),
            &format!("{reason} {} record it for the owner", pen.arrow()),
            str::to_string,
        );
        for pl in places.iter().take(SHOWN) {
            put(&mut f, &format!("    {} ", pen.elbow()), pl, |l| pen.dim(l));
        }
        more(&mut f, &pen, places.len().saturating_sub(SHOWN));
    }
    // Region literals stay proposals while the Region the workload runs in is unknown.
    if p.source_region.is_none()
        && r.left()
            .any(|c| c.tier == Tier::Propose && c.cause.ids.iter().any(|i| i == "region-literal"))
    {
        f.line(format!(
            "  {} {} {}",
            pen.dim("Pass"),
            pen.code("--from <region>"),
            pen.dim("to apply Region literals as fixes.")
        ));
    }
    if decisions > 0 {
        put(
            &mut f,
            "  ",
            "Apply these with the esc-preflight agent skill, on the new template.",
            |l| pen.dim(l),
        );
    }
    f.blank();

    // Where the files went.
    let template = format!("New template  {}", clean(&r.out));
    let json = match &run.json {
        Destination::File(path) => format!("JSON report  {}", clean(path)),
        Destination::Stdout => "JSON report  stdout".into(),
        Destination::Nowhere => {
            "JSON report not written: add --report <file>, or pipe stdout".into()
        }
    };
    let one = format!("{template}   {json}");
    if width(&one) <= f.inner() {
        f.line(pen.dim(&one));
    } else {
        put(&mut f, "", &template, |l| pen.dim(l));
        put(&mut f, "", &json, |l| pen.dim(l));
    }
    f.render(&format!("esc-preflight {}", clean(&p.tool_version)))
}
