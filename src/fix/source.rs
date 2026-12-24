//! `scan --fix`, `--diff` and `--fix-to` for inputs that are generated from source: the
//! source directory a plan or cloud assembly belongs to, the copy for `--fix-to`, and
//! writing the edits. What an edit is, per kind, is in `terraform` and `cdk`.

use std::path::{Path, PathBuf};

use crate::discover::{Input, Status};
use crate::error::{Result, ScanError};
use crate::model::InputKind;
use crate::output::{Fixed, NotFixed};
use crate::remediation::{RequiredChange, Tier};

use super::Skipped;

/// The source directory of one input.
#[derive(Debug, Clone)]
pub struct Source {
    pub dir: PathBuf,
    /// What the copy under `--fix-to` is called.
    pub copy_name: String,
    /// The command that produces the input again.
    pub regenerate: String,
}

/// How the edits are delivered.
#[derive(Debug, Clone, Copy)]
pub enum Delivery<'a> {
    /// `--fix`: in the source files.
    InPlace,
    /// `--diff`: as a diff, nothing written.
    Diff,
    /// `--fix-to`: in a copy of the source directory under this directory.
    Copy(&'a Path),
}

/// The directory of the Terraform configuration the plan `found[i]` was made from. The
/// plan is named after the configuration's path under the scanned directory, so it pairs
/// with the directory that needs a plan of that name; `--source` is the way out when no
/// directory or several do.
pub fn terraform_dir(
    found: &[Input],
    i: usize,
    ids: &[String],
    source: Option<&Path>,
    target: &str,
) -> std::result::Result<Source, String> {
    let plan = Path::new(&found[i].path);
    let name = plan
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let named: Vec<usize> = found
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.kind == Some(InputKind::TerraformPlan)
                && matches!(f.status, Status::NeedsInput { .. })
                && f.plan_name.as_deref() == Some(name.as_str())
        })
        .map(|(j, _)| j)
        .collect();
    match named.as_slice() {
        [j] => {
            let dir = PathBuf::from(&found[*j].path);
            let command = match &found[*j].status {
                Status::NeedsInput { command } => command.clone(),
                _ => crate::discover::terraform_command(&name, target),
            };
            return Ok(Source {
                copy_name: ids[*j].clone(),
                dir,
                regenerate: command,
            });
        }
        [_, ..] if source.is_none() => {
            return Err(
                "more than one configuration directory matches the plan; name it with --source"
                    .into(),
            );
        }
        _ => {}
    }
    let dir = match source {
        Some(d) => d.to_path_buf(),
        // A plan written into its configuration directory.
        None => match plan.parent() {
            Some(p) if has_tf(p) => p.to_path_buf(),
            _ => {
                return Err(
                    "no Terraform configuration found for the plan; name its directory with --source"
                        .into(),
                );
            }
        },
    };
    if !has_tf(&dir) {
        return Err(format!(
            "{} has no .tf file; name the root module's directory with --source",
            dir.display()
        ));
    }
    Ok(Source {
        copy_name: dir
            .file_name()
            .map_or_else(|| name.clone(), |n| n.to_string_lossy().into_owned()),
        regenerate: crate::discover::terraform_command(&name, target),
        dir,
    })
}

fn has_tf(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|r| {
        r.filter_map(std::result::Result::ok)
            .any(|e| e.file_name().to_string_lossy().ends_with(".tf"))
    })
}

pub fn not_fixed(skipped: Vec<Skipped>) -> Vec<NotFixed> {
    skipped
        .into_iter()
        .map(|s| NotFixed {
            logical_id: s.logical_id,
            path: Some(s.path),
            find: (!s.find.is_empty()).then_some(s.find),
            reason: s.reason,
            owner_decides: s.flag,
        })
        .collect()
}

/// The directory of the CDK app a cloud assembly was synthesized from: the directory
/// that holds the assembly's `cdk.out` and a `cdk.json`, or `--source`.
pub fn cdk_dir(
    found: &[Input],
    i: usize,
    source: Option<&Path>,
    target: &str,
) -> std::result::Result<Source, String> {
    let parent = Path::new(&found[i].path).parent().map(|p| {
        if p.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            p.to_path_buf()
        }
    });
    let dir = match (parent, source) {
        (Some(p), _) if p.join("cdk.json").is_file() => p,
        (_, Some(d)) => d.to_path_buf(),
        _ => {
            return Err(
                "no CDK app found next to the cloud assembly; name its directory with --source"
                    .into(),
            );
        }
    };
    if !dir.join("cdk.json").is_file() {
        return Err(format!(
            "{} has no cdk.json; name the app's directory with --source",
            dir.display()
        ));
    }
    Ok(Source {
        copy_name: dir
            .canonicalize()
            .ok()
            .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "app".into()),
        regenerate: crate::discover::cdk_synth(target),
        dir,
    })
}

/// Whether each file is still as the scan read it (and a file to create is still
/// missing), so an edit made in an editor since then is not written over.
fn unchanged(files: &[super::FileChange]) -> std::result::Result<(), String> {
    for f in files {
        let same = match &f.old {
            Some(old) => std::fs::read(&f.path).is_ok_and(|b| b == old.as_bytes()),
            None => std::fs::symlink_metadata(&f.path).is_err(),
        };
        if !same {
            return Err(format!(
                "cannot write {}: the file changed since it was read; nothing was changed",
                f.path.display()
            ));
        }
    }
    Ok(())
}

/// Writes `files`; when a write fails, the files written before it are put back, and the
/// error says which could not be. `write` and `remove` are the writes, so a test can fail
/// them.
fn write_all(
    files: &[super::FileChange],
    write: &dyn Fn(&Path, &str) -> std::io::Result<()>,
    remove: &dyn Fn(&Path) -> std::io::Result<()>,
) -> std::result::Result<(), String> {
    for (n, f) in files.iter().enumerate() {
        let Err(e) = write(&f.path, &f.new) else {
            continue;
        };
        let mut stuck = Vec::new();
        for done in &files[..n] {
            let back = match &done.old {
                Some(old) => write(&done.path, old),
                None => remove(&done.path),
            };
            if let Err(e) = back {
                stuck.push(format!("{} ({e})", done.path.display()));
            }
        }
        return Err(if stuck.is_empty() {
            format!(
                "cannot write {}: {e}; nothing was changed",
                f.path.display()
            )
        } else {
            format!(
                "cannot write {}: {e}; these files could not be put back and hold the new text: {}",
                f.path.display(),
                stuck.join(", ")
            )
        });
    }
    Ok(())
}

/// What `--fix`, `--diff` or `--fix-to` does for a plan or cloud assembly.
pub enum Kind<'a> {
    /// The plan's JSON file, and the directories a module outside the configuration
    /// directory may lie under: the scanned paths and `--source`.
    Terraform(&'a str, &'a [PathBuf]),
    /// With the string at a path of a resource, as the synthesized template has it.
    Cdk(super::cdk::Leaf<'a>),
}

/// `--fix`, `--diff` or `--fix-to` on a plan or cloud assembly: the edits in the source
/// it was made from.
pub fn fix(
    kind: Kind<'_>,
    source: &Source,
    changes: &[RequiredChange],
    delivery: Delivery<'_>,
) -> Result<Fixed> {
    let mut out = Fixed::default();
    let mut copied = None;
    if let Delivery::Copy(base) = delivery {
        let (scanned, deps): (&[PathBuf], bool) = match &kind {
            Kind::Terraform(_, allowed) => (allowed, true),
            Kind::Cdk(_) => (&[], false),
        };
        // A second input of the same source edits the copy that is there.
        let root = base.join(&source.copy_name);
        let plans: Vec<PathBuf> = match &kind {
            Kind::Terraform(plan, _) => vec![PathBuf::from(plan)],
            Kind::Cdk(_) => Vec::new(),
        };
        let c = super::copy::copy_with(
            &source.dir,
            &root,
            base,
            scanned,
            deps,
            &plans,
            super::copy::MAX_BYTES,
        )?;
        out.not_fixed.extend(c.left_out.iter().map(|l| NotFixed {
            logical_id: "*".into(),
            path: Some(l.path.clone()),
            find: None,
            reason: l.reason.into(),
            owner_decides: false,
        }));
        copied = Some(c);
    }
    out.written = copied.as_ref().map(|c| c.config.display().to_string());
    if !changes.iter().any(|c| c.tier == Tier::Fix) {
        return Ok(out);
    }
    let root = copied
        .as_ref()
        .map_or(source.dir.as_path(), |c| c.config.as_path());
    let done = match kind {
        Kind::Terraform(plan, allowed) => {
            let text =
                crate::reader::read_bounded(Path::new(plan), crate::reader::MAX_INPUT_BYTES)?;
            let doc: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| ScanError::Input(format!("{plan}: cannot read the plan: {e}")))?;
            let reach = super::terraform::Reach {
                original: Some(&source.dir),
                allowed,
                copy: copied.is_some(),
                top: copied.as_ref().map(|c| c.root.as_path()),
            };
            super::terraform::fix_with(&doc, root, changes, &reach)
        }
        Kind::Cdk(leaf) => super::cdk::fix(root, changes, leaf),
    };
    out.applied = done.applied;
    out.not_fixed.extend(not_fixed(done.skipped));
    out.places = done
        .resolved
        .iter()
        .map(|r| crate::output::FixedPlace {
            id: None,
            logical_id: r.logical_id.clone(),
            path: r.path.clone(),
            find: (!r.find.is_empty()).then(|| r.find.clone()),
            edits: r
                .edits
                .iter()
                .map(|(f, line)| crate::output::EditLine {
                    file: f.display().to_string(),
                    line: *line,
                })
                .collect(),
        })
        .collect();
    out.also_edited = done
        .also
        .iter()
        .map(|(f, line, find)| crate::output::AlsoEdited {
            file: f.display().to_string(),
            line: *line,
            find: find.clone(),
        })
        .collect();
    if done.applied == 0 {
        return Ok(out);
    }
    match delivery {
        Delivery::Diff => {
            out.edits_in = done.edits_in;
            out.files = done.files;
        }
        Delivery::InPlace | Delivery::Copy(_) => {
            // All files or none: a failed write puts the earlier ones back, and a file
            // that cannot be put back is named.
            if let Err(e) = unchanged(&done.files).and_then(|()| {
                write_all(&done.files, &crate::cli::replace_atomic, &|p: &Path| {
                    std::fs::remove_file(p)
                })
            }) {
                return Err(ScanError::Input(e));
            }
        }
    }
    out.regenerate = Some(source.regenerate.clone());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fix::FileChange;
    use std::cell::RefCell;

    fn files() -> Vec<FileChange> {
        ["a", "b", "c"]
            .iter()
            .map(|n| FileChange {
                path: PathBuf::from(n),
                old: (*n != "c").then(|| format!("old {n}")),
                new: format!("new {n}"),
            })
            .collect()
    }

    #[test]
    fn a_failed_write_puts_the_earlier_files_back_and_names_one_that_stays() {
        let log = RefCell::new(Vec::new());
        let write = |p: &Path, t: &str| {
            log.borrow_mut().push(format!("{} <- {t}", p.display()));
            if p == Path::new("c") && t.starts_with("new") {
                Err(std::io::Error::other("disk full"))
            } else {
                Ok(())
            }
        };
        let remove = |_: &Path| Ok(());
        let e = write_all(&files()[..], &write, &remove).unwrap_err();
        assert_eq!(e, "cannot write c: disk full; nothing was changed");
        // The files before it are written again with their old text.
        let log = log.into_inner();
        assert_eq!(
            log,
            [
                "a <- new a",
                "b <- new b",
                "c <- new c",
                "a <- old a",
                "b <- old b"
            ]
        );
        // A file that cannot be put back is in the error, and a new file is removed.
        let write = |p: &Path, t: &str| {
            if p == Path::new("c") || (p == Path::new("a") && t.starts_with("old")) {
                Err(std::io::Error::other(format!("{} refused", p.display())))
            } else {
                Ok(())
            }
        };
        let mut list = files();
        list.swap(0, 2);
        list.push(FileChange {
            path: PathBuf::from("d"),
            old: Some("old d".into()),
            new: "new d".into(),
        });
        let removed = RefCell::new(Vec::new());
        let remove = |p: &Path| {
            removed.borrow_mut().push(p.display().to_string());
            Err(std::io::Error::other("busy"))
        };
        // c (new) is first and fails at once: nothing was written before it.
        let e = write_all(&list, &write, &remove).unwrap_err();
        assert_eq!(e, "cannot write c: c refused; nothing was changed");
        // With a first, b second and c third, a fails to come back.
        let e = write_all(&files()[..], &write, &remove).unwrap_err();
        assert_eq!(
            e,
            "cannot write c: c refused; these files could not be put back and hold the new text: a (a refused)"
        );
        let e = write_all(&files()[..2], &|_, _| Ok(()), &remove);
        assert!(e.is_ok());
        assert!(removed.borrow().is_empty());
    }

    #[test]
    fn a_file_that_changed_since_it_was_read_is_not_written() {
        let d = crate::test_inputs::TempDir::new("unchanged");
        let a = d.join("a.tf");
        std::fs::write(&a, "old a").unwrap();
        let list = |old: Option<&str>, name: &str| {
            vec![FileChange {
                path: d.join(name),
                old: old.map(String::from),
                new: "new".into(),
            }]
        };
        assert!(unchanged(&list(Some("old a"), "a.tf")).is_ok());
        // A new file for a name nobody has.
        assert!(unchanged(&list(None, "b.tf")).is_ok());
        // An editor saved the file after the scan read it.
        std::fs::write(&a, "saved in an editor").unwrap();
        let e = unchanged(&list(Some("old a"), "a.tf")).unwrap_err();
        assert_eq!(
            e,
            format!(
                "cannot write {}: the file changed since it was read; nothing was changed",
                a.display()
            )
        );
        // A file that exists where a new one was to be made.
        let e = unchanged(&list(None, "a.tf")).unwrap_err();
        assert!(e.ends_with("the file changed since it was read; nothing was changed"));
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "saved in an editor");
    }
}
