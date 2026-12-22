//! The summary of `discover`, in the same frame as the scan's.

use std::time::Duration;

use crate::account_iac::Discovery;
use crate::report::clean;
use crate::tui::{Frame, Style, elapsed};

use super::plural_n;

/// Lines per list before the rest is left to `discovery.json`.
const SHOWN: usize = 8;

/// `next` is the command to run next, if any.
pub fn discovery_summary(
    d: &Discovery,
    out: &str,
    next: Option<&str>,
    st: Style,
    took: Duration,
) -> String {
    let mut f = Frame::new(st);
    let pen = f.pen;
    let dot = pen.dot();
    f.blank();
    f.boxed(vec![
        format!(
            "{}  {}",
            pen.bold(&format!("account {}", clean(&d.account))),
            pen.dim(&clean(&d.region))
        ),
        pen.dim(&format!("{} {dot} {}", clean(out), elapsed(took))),
    ]);
    f.blank();
    f.section("Deployed stacks", plural_n(d.stacks.len(), "template"));
    for s in d.stacks.iter().take(SHOWN) {
        f.line(format!("  {} {}", pen.ok(), clean(&s.stack)));
    }
    more(&mut f, d.stacks.len());
    for u in &d.stacks_unread {
        f.fitted(
            &format!("  {} {}  ", pen.verify(), clean(&u.stack)),
            &clean(&u.reason),
        );
    }
    let sets = d.stacks.iter().filter(|s| s.stack_set).count();
    if sets > 0 {
        f.para(
            &format!("  {} ", pen.note()),
            &format!(
                "{} deployed by a stack set, such as a landing zone baseline: change the stack set in its administrator account.",
                plural_n(sets, "stack")
            ),
        );
    }
    if let Some(s) = &d.resource_scan {
        f.blank();
        let how = if s.reused { "reused scan" } else { "new scan" };
        f.section("Workloads", format!("{how} {dot} {} found", s.resources));
        let mut line = format!(
            "{} included, {} managed by a stack, {} provided by AWS",
            s.included,
            s.managed_by_stack,
            s.aws_managed.len()
        );
        if !s.other_regions.is_empty() {
            line.push_str(&format!(", {} of other Regions", s.other_regions.len()));
        }
        if !s.duplicates.is_empty() {
            line.push_str(&format!(", {} listed twice", s.duplicates.len()));
        }
        f.fitted("  ", &line);
        let mut ws: Vec<_> = d.workloads.iter().collect();
        ws.sort_by(|a, b| b.shared.cmp(&a.shared).then(b.resources.cmp(&a.resources)));
        for w in ws.iter().take(SHOWN) {
            let tag = if w.shared { " (shared)" } else { "" };
            f.line(format!(
                "  {} {}{tag}  {}",
                pen.ok(),
                clean(&w.name),
                pen.dim(&plural_n(w.resources, "resource"))
            ));
        }
        more(&mut f, ws.len());
        for u in &d.not_generated {
            f.fitted(
                &format!("  {} {}  ", pen.block(), clean(&u.stack)),
                &clean(&u.reason),
            );
        }
        // Optional write-only properties the IaC generator cannot see are common and
        // mostly unset; a required one, or a choice between properties, needs a value.
        let needs = d
            .write_only
            .values()
            .filter(|ws| {
                ws.iter()
                    .any(|w| w.required || w.kind.starts_with("MUTUALLY_EXCLUSIVE"))
            })
            .count();
        if needs > 0 {
            f.para(
                &format!("  {} ", pen.note()),
                &format!(
                    "{} need a value the account does not return, such as a password or the code of a Lambda function: the template has a parameter for it or leaves it out, and discovery.json lists them.",
                    plural_n(needs, "resource")
                ),
            );
        }
    }
    if let Some(c) = &d.coverage {
        let missing: usize = c.not_covered.iter().map(|t| t.count).sum();
        let records = c.record_sets.as_ref().map_or(0, |r| r.records);
        if missing + records > 0 || c.note.is_some() {
            f.blank();
            f.section(
                "Not in the templates",
                plural_n(missing + records, "resource"),
            );
            if let Some(r) = c.record_sets.as_ref().filter(|r| r.records > 0) {
                f.line(format!(
                    "  {} {} in {}",
                    pen.verify(),
                    plural_n(r.records, "DNS record set"),
                    plural_n(r.zones, "hosted zone")
                ));
            }
            for t in c.not_covered.iter().take(SHOWN) {
                f.line(format!(
                    "  {} {}  {}",
                    pen.verify(),
                    clean(&t.resource_type),
                    pen.dim(&t.count.to_string())
                ));
            }
            more(&mut f, c.not_covered.len());
            if let Some(n) = &c.note {
                f.para(&format!("  {} ", pen.note()), &clean(n));
            }
        }
    }
    if let Some(app) = &d.cdk {
        f.blank();
        f.section("CDK app", plural_n(app.stacks.len(), "stack"));
        f.line(format!("  {} {}", pen.ok(), clean(&format!("{out}/cdk"))));
        let context: usize = app.stacks.iter().map(|s| s.context.len()).sum();
        if context > 0 {
            f.para(
                &format!("  {} ", pen.note()),
                &format!(
                    "cdk synth needs {} from the context; discovery.json names them.",
                    plural_n(context, "value")
                ),
            );
        }
        for u in &app.not_converted {
            f.fitted(
                &format!("  {} {}  ", pen.block(), clean(&u.stack)),
                &clean(&u.reason),
            );
        }
    }
    if !d.notes.is_empty() {
        f.blank();
        for n in &d.notes {
            f.para(&format!("{} ", pen.note()), &clean(n));
        }
    }
    if let Some(next) = next {
        f.blank();
        f.line(format!("{}  {}", pen.bold("Next"), pen.code(&clean(next))));
    }
    f.blank();
    f.para(
        &format!("{} ", pen.note()),
        "discover is in preview: review the templates before you deploy them.",
    );
    f.render(&format!("preflight-cli {}", env!("CARGO_PKG_VERSION")))
}

fn more(f: &mut Frame, rest_of: usize) {
    if rest_of > SHOWN {
        let pen = f.pen;
        f.line(format!(
            "    {}",
            pen.dim(&format!("{} more in discovery.json", rest_of - SHOWN))
        ));
    }
}
