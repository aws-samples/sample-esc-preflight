//! The copy `--fix-to` makes of a configuration: the directory the plan was made from
//! and what it needs to build, laid out as in the original.
//!
//! What it needs is what the configuration names and the scan reaches: local modules
//! (`source = "../modules/x"`), paths in strings (`archive_file`, `file()`,
//! `templatefile()`, `${path.module}/...`) and the targets of links. Each is copied
//! only when it lies under a scanned path, and each keeps its place relative to the
//! others, so the copy sits at the common ancestor's layout and `terraform init`,
//! `validate` and `plan` find the same relative paths there. The rest of the
//! repository is not copied.

use std::path::{Path, PathBuf};

use super::hcl;
use crate::error::{Result, ScanError};

/// Directories no copy contains: dependencies, build output, tool state. Other hidden
/// directories are copied: a repository may need them to build (a `.github` directory),
/// and nothing is edited in them that `--diff` would not edit as well.
const SKIP: &[&str] = &[
    "node_modules",
    "build",
    "dist",
    "cdk.out",
    "target",
    ".git",
    ".terraform",
];
const MAX_ENTRIES: usize = 100_000;
/// The files of a copy hold at most this many bytes together.
pub const MAX_BYTES: u64 = 512 << 20;

/// Why the copy stopped, and why a file is not in it.
pub const TOO_BIG: &str = "the copy would hold more than 512 MiB";
pub const NOT_REGULAR: &str = "not a regular file";

/// Whether a directory of this name is left out of every copy.
fn skipped_dir(name: &str) -> bool {
    SKIP.contains(&name)
}

/// Whether a file of this name is left out of every copy: Terraform state and plans, and
/// files that hold secrets. Only these names, by their end or whole: `my-tfplan` and a
/// directory named `x.tfstate` are copied.
fn skipped_file(name: &str) -> bool {
    const ENDS: &[&str] = &[
        ".tfstate",
        ".tfstate.backup",
        ".tfplan",
        ".auto.tfvars",
        ".auto.tfvars.json",
        ".pem",
    ];
    const SAMPLES: &[&str] = &[".env.example", ".env.sample", ".env.template"];
    name == "tfplan"
        || ENDS.iter().any(|e| name.ends_with(e))
        || name == ".env"
        || (name.starts_with(".env.") && !SAMPLES.contains(&name))
}

/// Whether the file is a Terraform plan in JSON, as `terraform show -json` writes it.
fn is_plan_json(path: &Path) -> bool {
    use std::io::Read;
    if path.extension().is_none_or(|e| e != "json") {
        return false;
    }
    let mut head = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(8192).read_to_end(&mut head));
    let head = String::from_utf8_lossy(&head);
    read.is_ok()
        && head.contains("\"terraform_version\"")
        && [
            "\"planned_values\"",
            "\"resource_changes\"",
            "\"configuration\"",
        ]
        .iter()
        .any(|k| head.contains(k))
}

/// Why a link is not in the copy.
pub const LINK_OUTSIDE: &str = "link points outside the copy";
pub const LINK_NOTHING: &str = "link points to nothing";

/// A link the copy leaves out, and why.
#[derive(Debug)]
pub struct LeftOut {
    /// The link's path, from the configuration directory.
    pub path: String,
    pub reason: &'static str,
}

/// What `copy` made.
#[derive(Debug)]
pub struct Copied {
    /// The directory the copy is laid out under: the original's common ancestor.
    pub root: PathBuf,
    /// The configuration directory in the copy.
    pub config: PathBuf,
    pub left_out: Vec<LeftOut>,
}

#[derive(Debug, Clone)]
struct Item {
    /// Canonical.
    path: PathBuf,
    dir: bool,
}

fn canon(p: &Path) -> std::io::Result<PathBuf> {
    if p.as_os_str().is_empty() {
        Path::new(".").canonicalize()
    } else {
        p.canonicalize()
    }
}

fn fail(what: &Path, e: &std::io::Error) -> ScanError {
    ScanError::Input(format!("cannot copy {}: {e}", what.display()))
}

/// `root` with `rel` below it; `root` itself for an empty `rel`.
fn below(root: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    }
}

/// The path that leads from the directory `base` to `target`, both canonical.
pub fn relative(base: &Path, target: &Path) -> PathBuf {
    let (a, b): (Vec<_>, Vec<_>) = (base.components().collect(), target.components().collect());
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let mut out = PathBuf::new();
    for _ in common..a.len() {
        out.push("..");
    }
    for c in &b[common..] {
        out.push(c.as_os_str());
    }
    out
}

/// Whether the path `rel` (from the root of an item) holds a name no copy contains;
/// `dir` says what its last name is.
fn skipped_path(rel: &Path, dir: bool) -> bool {
    let names: Vec<_> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    names.iter().enumerate().any(|(i, n)| {
        if i + 1 == names.len() && !dir {
            skipped_file(n)
        } else {
            skipped_dir(n)
        }
    })
}

/// Whether `p` is in one of the (canonical) `roots`.
fn within(p: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    roots.iter().find(|r| p.starts_with(r)).cloned()
}

fn link_names(from: &Path, count: &mut usize, out: &mut Vec<PathBuf>) -> Result<()> {
    let list = std::fs::read_dir(from).map_err(|e| fail(from, &e))?;
    for e in list.filter_map(std::result::Result::ok) {
        *count += 1;
        if *count > MAX_ENTRIES {
            return Err(too_many(from));
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(ft) = e.file_type() else { continue };
        if skipped_dir(&name) && !ft.is_file() || skipped_file(&name) && !ft.is_dir() {
            continue;
        }
        if ft.is_dir() {
            link_names(&e.path(), count, out)?;
        } else if ft.is_symlink() {
            out.push(e.path());
        }
    }
    Ok(())
}

fn too_many(from: &Path) -> ScanError {
    ScanError::Input(format!(
        "{} has more than {MAX_ENTRIES} entries; name a smaller directory",
        from.display()
    ))
}

/// What a `.tf` string names as a local path, when it does: the paths it can stand for,
/// the first that exists. `module` is a module block's `source`, which Terraform reads
/// from the module's own directory; a plain relative path in a function is read from
/// the directory Terraform runs in.
fn local_paths(raw: &str, module_dir: &Path, config: &Path, module: bool) -> Vec<PathBuf> {
    let (bases, rest): (Vec<&Path>, &str) = if let Some(r) = raw.strip_prefix("${path.module}/") {
        (vec![module_dir], r)
    } else if let Some(r) = raw
        .strip_prefix("${path.root}/")
        .or_else(|| raw.strip_prefix("${path.cwd}/"))
    {
        (vec![config], r)
    } else if module && (raw == "." || raw == "..") {
        (vec![module_dir], raw)
    } else if raw.starts_with("./") || raw.starts_with("../") {
        if module {
            (vec![module_dir], raw)
        } else {
            (vec![config, module_dir], raw)
        }
    } else {
        return Vec::new();
    };
    // Up to the first interpolation, and then only whole path segments.
    let cut = ["${", "%{"].iter().filter_map(|m| rest.find(m)).min();
    let rest = match cut {
        Some(i) => &rest[..rest[..i].rfind('/').unwrap_or(0)],
        None => rest,
    };
    for b in bases {
        let p = super::terraform::normalize(&b.join(rest));
        if let Ok(c) = p.canonicalize() {
            return vec![c];
        }
    }
    Vec::new()
}

/// The local paths the `.tf` files of one directory name, and whether each is a module.
fn tf_paths(dir: &Path, config: &Path) -> Vec<(PathBuf, bool)> {
    let mut out = Vec::new();
    let Ok(read) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut files: Vec<PathBuf> = read
        .filter_map(std::result::Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "tf") && p.is_file())
        .collect();
    files.sort();
    for f in files {
        let Ok(text) = crate::reader::read_bounded(&f, super::MAX_SOURCE_BYTES) else {
            continue;
        };
        let Ok(lx) = hcl::lex(&text) else { continue };
        let Ok(body) = hcl::parse(&text, &lx) else {
            continue;
        };
        let toks: std::collections::BTreeMap<usize, (usize, usize)> = lx
            .toks
            .iter()
            .filter_map(|t| match t.kind {
                hcl::Kind::Str(k) => Some((k, (t.start, t.end))),
                _ => None,
            })
            .collect();
        for b in &body.blocks {
            for s in hcl::strings(&lx, b) {
                if s.label || lx.strs[s.str].heredoc {
                    continue;
                }
                let Some(&(a, z)) = toks.get(&s.str) else {
                    continue;
                };
                let raw = text[a..z].trim_matches('"');
                let module = b.ident == "module" && s.attr == "source";
                for p in local_paths(raw, dir, config, module) {
                    out.push((p, module));
                }
            }
        }
    }
    out
}

/// The paths of the copy: the configuration directory, what it names under a scanned
/// path, and the targets of links, until nothing new is named.
fn discover(config: &Path, allowed: &[PathBuf], deps: bool) -> Result<Vec<Item>> {
    let mut items = vec![Item {
        path: config.to_path_buf(),
        dir: true,
    }];
    let mut walked: Vec<PathBuf> = Vec::new();
    let mut parsed: Vec<PathBuf> = Vec::new();
    let mut modules: Vec<PathBuf> = if deps {
        vec![config.to_path_buf()]
    } else {
        Vec::new()
    };
    let mut count = 0;
    let in_scan = |p: &Path| {
        within(p, allowed).is_some_and(|root| !skipped_path(&relative(&root, p), p.is_dir()))
    };
    let covered = |items: &[Item], p: &Path| {
        items.iter().any(|i| {
            if i.dir {
                p.starts_with(&i.path)
            } else {
                p == i.path
            }
        })
    };
    loop {
        let mut progress = false;
        for item in items.clone() {
            if !item.dir || walked.contains(&item.path) {
                continue;
            }
            walked.push(item.path.clone());
            progress = true;
            let mut links = Vec::new();
            link_names(&item.path, &mut count, &mut links)?;
            for l in links {
                if let Ok(t) = l.canonicalize()
                    && in_scan(&t)
                    && !covered(&items, &t)
                {
                    items.push(Item {
                        dir: t.is_dir(),
                        path: t,
                    });
                }
            }
        }
        while let Some(m) = modules.pop() {
            if parsed.contains(&m) {
                continue;
            }
            parsed.push(m.clone());
            progress = true;
            for (p, module) in tf_paths(&m, config) {
                // A path that holds the configuration is not a dependency of it, a
                // module that does is (a repository whose examples use its root).
                if (!module && config.starts_with(&p)) || !in_scan(&p) {
                    continue;
                }
                if module && p.is_dir() {
                    modules.push(p.clone());
                }
                if !covered(&items, &p) {
                    items.push(Item {
                        dir: p.is_dir(),
                        path: p,
                    });
                }
            }
        }
        if !progress {
            break;
        }
    }
    // An item inside another is part of it.
    let dirs: Vec<PathBuf> = items
        .iter()
        .filter(|i| i.dir)
        .map(|i| i.path.clone())
        .collect();
    let mut out: Vec<Item> = Vec::new();
    for i in items {
        let inside = dirs.iter().any(|d| *d != i.path && i.path.starts_with(d));
        if !inside {
            out.push(i);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// The deepest directory that holds every item.
fn ancestor(items: &[Item]) -> PathBuf {
    let dirs: Vec<PathBuf> = items
        .iter()
        .map(|i| {
            if i.dir {
                i.path.clone()
            } else {
                i.path.parent().unwrap_or(&i.path).to_path_buf()
            }
        })
        .collect();
    let mut common: Vec<_> = dirs[0].components().collect();
    for d in &dirs[1..] {
        let n = common
            .iter()
            .zip(d.components())
            .take_while(|(a, b)| *a == b)
            .count();
        common.truncate(n);
    }
    common.iter().collect()
}

/// The copy of `from` under `root`, with what it needs from under the `allowed` (scanned)
/// paths; a copy that is there already is kept. `base` is the directory every copy goes
/// to, which is never copied itself. Without `deps` no `.tf` file is read for paths.
#[cfg(test)]
pub fn copy(
    from: &Path,
    root: &Path,
    base: &Path,
    allowed: &[PathBuf],
    deps: bool,
) -> Result<Copied> {
    copy_with(from, root, base, allowed, deps, &[], MAX_BYTES)
}

/// `copy` that also leaves out the files `plans` names (the plan the scan reads) and
/// stops with `TOO_BIG` when the files it copies hold more than `budget` bytes, after it
/// removes what it had made.
pub fn copy_with(
    from: &Path,
    root: &Path,
    base: &Path,
    allowed: &[PathBuf],
    deps: bool,
    plans: &[PathBuf],
    budget: u64,
) -> Result<Copied> {
    let config = canon(from).map_err(|e| fail(from, &e))?;
    let allowed: Vec<PathBuf> = allowed.iter().filter_map(|a| canon(a).ok()).collect();
    let items = discover(&config, &allowed, deps)?;
    let top = ancestor(&items);
    let dest = below(root, &relative(&top, &config));
    if root.exists() {
        return Ok(Copied {
            root: root.to_path_buf(),
            config: dest,
            left_out: Vec::new(),
        });
    }
    std::fs::create_dir_all(base).map_err(|e| fail(base, &e))?;
    let tree = Tree {
        items: items.clone(),
        config: config.clone(),
        exclude: canon(base).ok(),
        plans: plans.iter().filter_map(|p| canon(p).ok()).collect(),
        budget,
        copied: std::cell::Cell::new(0),
        left_out: std::cell::RefCell::new(Vec::new()),
    };
    let made = (|| -> Result<()> {
        let mut entries = 0;
        for i in &items {
            let to = below(root, &relative(&top, &i.path));
            if i.dir {
                copy_dir(&i.path, &to, &tree, &mut entries)?;
            } else if !i
                .path
                .file_name()
                .is_some_and(|n| skipped_file(&n.to_string_lossy()))
            {
                if let Some(p) = to.parent() {
                    std::fs::create_dir_all(p).map_err(|e| fail(p, &e))?;
                }
                tree.file(&i.path, &to)?;
            }
        }
        Ok(())
    })();
    if let Err(e) = made {
        // A half copy is not a result.
        let _ = std::fs::remove_dir_all(root);
        return Err(e);
    }
    let mut left_out = tree.left_out.into_inner();
    left_out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Copied {
        root: root.to_path_buf(),
        config: dest,
        left_out,
    })
}

/// What the copy holds, and what it leaves out.
struct Tree {
    items: Vec<Item>,
    config: PathBuf,
    /// The directory the copies go to.
    exclude: Option<PathBuf>,
    /// The plan files of the scan, which are not copied.
    plans: Vec<PathBuf>,
    /// How many bytes of files the copy may hold, and how many it holds.
    budget: u64,
    copied: std::cell::Cell<u64>,
    left_out: std::cell::RefCell<Vec<LeftOut>>,
}

impl Tree {
    /// Whether the (canonical) path is in the copy: under an item, with no skipped name
    /// on the way.
    fn copied(&self, target: &Path) -> bool {
        self.items.iter().any(|i| {
            if i.dir {
                target
                    .strip_prefix(&i.path)
                    .is_ok_and(|rel| !skipped_path(rel, target.is_dir()))
            } else {
                target == i.path
            }
        })
    }

    fn leave_out(&self, link: &Path, reason: &'static str) {
        let rel = relative(&self.config, link)
            .to_string_lossy()
            .replace('\\', "/");
        self.left_out
            .borrow_mut()
            .push(LeftOut { path: rel, reason });
    }

    /// Copies the regular file `from` to `to`, unless it is a plan of the scan; a file of
    /// another kind (a FIFO or a device, which a copy would wait on) is left out.
    fn file(&self, from: &Path, to: &Path) -> Result<()> {
        let meta = std::fs::metadata(from).map_err(|e| fail(from, &e))?;
        if !meta.is_file() {
            self.leave_out(from, NOT_REGULAR);
            return Ok(());
        }
        if from.canonicalize().is_ok_and(|c| self.plans.contains(&c)) || is_plan_json(from) {
            return Ok(());
        }
        let total = self.copied.get() + meta.len();
        if total > self.budget {
            return Err(ScanError::Input(format!(
                "{TOO_BIG}; name a smaller scan path ({} stopped it)",
                from.display()
            )));
        }
        self.copied.set(total);
        std::fs::copy(from, to).map_err(|e| fail(from, &e))?;
        Ok(())
    }
}

fn copy_dir(from: &Path, to: &Path, tree: &Tree, entries: &mut usize) -> Result<()> {
    std::fs::create_dir_all(to).map_err(|e| fail(to, &e))?;
    let mut list: Vec<_> = std::fs::read_dir(from)
        .map_err(|e| fail(from, &e))?
        .filter_map(std::result::Result::ok)
        .collect();
    list.sort_by_key(std::fs::DirEntry::file_name);
    for e in list {
        *entries += 1;
        if *entries > MAX_ENTRIES {
            return Err(too_many(from));
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            if skipped_dir(&name) {
                continue;
            }
            // The directory the copies go to may lie in a directory that is copied.
            if tree
                .exclude
                .as_ref()
                .is_some_and(|x| e.path().canonicalize().is_ok_and(|p| p == *x))
            {
                continue;
            }
            copy_dir(&e.path(), &to.join(&name), tree, entries)?;
        } else if ft.is_file() {
            if !skipped_file(&name) {
                tree.file(&e.path(), &to.join(&name))?;
            }
        } else if ft.is_symlink() {
            if !skipped_file(&name) && !skipped_dir(&name) {
                copy_link(&e.path(), &to.join(&name), tree)?;
            }
        } else if !skipped_file(&name) {
            // A FIFO, a socket or a device.
            tree.leave_out(&e.path(), NOT_REGULAR);
        }
    }
    Ok(())
}

/// One link of a copied directory: a (relative) link again when what it names is in the
/// copy, and otherwise left out and reported.
fn copy_link(link: &Path, to: &Path, tree: &Tree) -> Result<()> {
    let Ok(target) = link.canonicalize() else {
        tree.leave_out(link, LINK_NOTHING);
        return Ok(());
    };
    if !tree.copied(&target) {
        tree.leave_out(link, LINK_OUTSIDE);
        return Ok(());
    }
    // A link to a FIFO or a device would name a file the copy does not hold.
    if !target.is_dir() && !target.is_file() {
        tree.leave_out(link, NOT_REGULAR);
        return Ok(());
    }
    let parent = link.parent().unwrap_or(Path::new("."));
    let Ok(parent) = parent.canonicalize() else {
        tree.leave_out(link, LINK_NOTHING);
        return Ok(());
    };
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(relative(&parent, &target), to).map_err(|e| fail(to, &e))
    }
    #[cfg(not(unix))]
    {
        // Links need rights a build machine may not have: the file is copied.
        if target.is_file() {
            std::fs::copy(&target, to)
                .map(|_| ())
                .map_err(|e| fail(link, &e))
        } else {
            tree.leave_out(link, LINK_OUTSIDE);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(name: &str, files: &[(&str, &str)]) -> crate::test_inputs::TempDir {
        let d = crate::test_inputs::TempDir::new(&format!("copy-{name}"));
        for (p, t) in files {
            let f = d.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        }
        d
    }

    fn names(root: &Path) -> Vec<String> {
        fn walk(base: &Path, at: &Path, out: &mut Vec<String>) {
            for e in std::fs::read_dir(at).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    walk(base, &e.path(), out);
                } else {
                    out.push(
                        e.path()
                            .strip_prefix(base)
                            .unwrap()
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    const MAIN: &str = r#"
module "m" {
  source = "../../modules/m"
}
data "archive_file" "z" {
  source_dir = "${path.module}/../../lambda/src/"
  other      = "${path.module}/../../assets/${var.name}/x.zip"
}
locals {
  t = templatefile("${path.root}/../../tpl/a.tpl", {})
  u = file("../../../elsewhere/outside/x.txt")
  v = file("./nothing-here.txt")
}
"#;

    #[test]
    fn the_copy_holds_the_configuration_and_what_it_names_under_a_scanned_path() {
        let d = tree(
            "deps",
            &[
                ("repo/envs/prod/main.tf", MAIN),
                ("repo/envs/prod/.terraform/x", "x"),
                ("repo/envs/prod/terraform.tfstate", "{}"),
                (
                    "repo/modules/m/main.tf",
                    "module \"n\" {\n  source = \"../n\"\n}\n",
                ),
                ("repo/modules/n/main.tf", "# n\n"),
                ("repo/modules/n/node_modules/p/x.js", "x"),
                ("repo/modules/unused/main.tf", "# unused\n"),
                ("repo/lambda/src/handler.py", "x"),
                ("repo/assets/a/x.zip", "x"),
                ("repo/assets/b/x.zip", "x"),
                ("repo/tpl/a.tpl", "x"),
                ("repo/docs/readme.md", "x"),
                ("repo/.git/HEAD", "x"),
                ("elsewhere/outside/x.txt", "x"),
            ],
        );
        let (cfg, scan) = (d.join("repo/envs/prod"), vec![d.join("repo")]);
        let out = d.join("out");
        let c = copy(&cfg, &out.join("prod"), &out, &scan, true).unwrap();
        assert_eq!(c.config, out.join("prod/envs/prod"));
        assert_eq!(
            names(&out.join("prod")),
            [
                "assets/a/x.zip",
                "assets/b/x.zip",
                "envs/prod/main.tf",
                "lambda/src/handler.py",
                "modules/m/main.tf",
                "modules/n/main.tf",
                "tpl/a.tpl",
            ]
        );
        // A path with an interpolation in it takes its fixed directory.
        // Not the repository: what the configuration does not name stays out.
        assert!(!out.join("prod/docs").exists() && !out.join("prod/modules/unused").exists());
        assert!(!out.join("prod/elsewhere").exists());
        // A path under no scanned path is not named at all.
        let out2 = d.join("out2");
        let only = vec![d.join("repo/envs")];
        let c = copy(&cfg, &out2.join("prod"), &out2, &only, true).unwrap();
        assert_eq!(names(&out2.join("prod")), ["main.tf"]);
        assert_eq!(c.config, out2.join("prod"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn state_plans_and_secrets_are_not_copied_and_a_name_that_only_looks_like_one_is() {
        let plan = r#"{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{}}"#;
        let d = tree(
            "names",
            &[
                ("cfg/main.tf", "# main\n"),
                ("cfg/terraform.tfstate", "{}"),
                ("cfg/terraform.tfstate.backup", "{}"),
                ("cfg/prod.tfplan", "x"),
                ("cfg/tfplan", "x"),
                ("cfg/prod.auto.tfvars", "k = 1"),
                ("cfg/.env", "K=V"),
                ("cfg/.env.local", "K=V"),
                ("cfg/key.pem", "x"),
                ("cfg/root.json", plan),
                // Names that only look like those, or are directories, or are samples.
                ("cfg/my-tfplan", "keep"),
                ("cfg/x.tfstate/inner.txt", "keep"),
                ("cfg/.env.example", "keep"),
                ("cfg/data.json", r#"{"terraform_version":"1"}"#),
                ("cfg/terraform.tfvars", "k = 1"),
            ],
        );
        let out = d.join("out");
        copy(
            &d.join("cfg"),
            &out.join("c"),
            &out,
            &[d.to_path_buf()],
            true,
        )
        .unwrap();
        assert_eq!(
            names(&out.join("c")),
            [
                ".env.example",
                "data.json",
                "main.tf",
                "my-tfplan",
                "terraform.tfvars",
                "x.tfstate/inner.txt"
            ]
        );
        // The plan the scan reads is not copied, whatever it is called.
        let d = tree("plan", &[("cfg/main.tf", "# main\n"), ("cfg/p.json", "{}")]);
        let out = d.join("out");
        copy_with(
            &d.join("cfg"),
            &out.join("c"),
            &out,
            &[d.to_path_buf()],
            true,
            &[d.join("cfg/p.json")],
            MAX_BYTES,
        )
        .unwrap();
        assert_eq!(names(&out.join("c")), ["main.tf"]);
    }

    #[test]
    fn a_copy_over_the_byte_budget_stops_and_leaves_nothing_behind() {
        let d = tree(
            "budget",
            &[
                ("cfg/main.tf", "# main\n"),
                ("cfg/big.bin", &"x".repeat(2000)),
            ],
        );
        let out = d.join("out");
        let run = |budget| {
            copy_with(
                &d.join("cfg"),
                &out.join("c"),
                &out,
                &[d.to_path_buf()],
                true,
                &[],
                budget,
            )
        };
        let e = run(1000).unwrap_err().to_string();
        assert!(e.contains(TOO_BIG), "{e}");
        assert!(!out.join("c").exists(), "a half copy is removed");
        assert!(run(5000).is_ok());
        assert_eq!(names(&out.join("c")), ["big.bin", "main.tf"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_left_out_with_a_reason_and_the_copy_does_not_wait_on_it() {
        let d = tree(
            "fifo",
            &[
                (
                    "cfg/main.tf",
                    "data \"x\" \"y\" {\n  src = \"${path.module}/pipe\"\n}\n",
                ),
                ("cfg/ok.txt", "x"),
            ],
        );
        let made = std::process::Command::new("mkfifo")
            .arg(d.join("cfg/pipe"))
            .status();
        if !made.is_ok_and(|s| s.success()) {
            eprintln!("skipped: mkfifo is not available");
            return;
        }
        // Another FIFO, which a link names.
        std::process::Command::new("mkfifo")
            .arg(d.join("cfg/pipe2"))
            .status()
            .unwrap();
        std::os::unix::fs::symlink("pipe2", d.join("cfg/link")).unwrap();
        let out = d.join("out");
        let c = copy(
            &d.join("cfg"),
            &out.join("c"),
            &out,
            &[d.to_path_buf()],
            true,
        )
        .unwrap();
        assert_eq!(names(&out.join("c")), ["main.tf", "ok.txt"]);
        let left: Vec<(&str, &str)> = c
            .left_out
            .iter()
            .map(|l| (l.path.as_str(), l.reason))
            .collect();
        assert!(left.contains(&("pipe", NOT_REGULAR)), "{left:?}");
        assert!(left.contains(&("pipe2", NOT_REGULAR)), "{left:?}");
        // A path a string names that is a FIFO is no item to copy.
        let d = tree(
            "fifo-item",
            &[("cfg/main.tf", "locals {\n  p = file(\"../pipe\")\n}\n")],
        );
        if !std::process::Command::new("mkfifo")
            .arg(d.join("pipe"))
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
        let out = d.join("out");
        let c = copy(
            &d.join("cfg"),
            &out.join("c"),
            &out,
            &[d.to_path_buf()],
            true,
        )
        .unwrap();
        assert!(
            c.left_out.iter().any(|l| l.reason == NOT_REGULAR),
            "{:?}",
            c.left_out
        );
        assert!(!out.join("c/pipe").exists());
    }

    #[test]
    fn a_module_with_an_indented_heredoc_end_still_names_its_paths() {
        // As in a real configuration: `<<EOF` closed by an indented `EOF`, then a path.
        let module = "resource \"null_resource\" \"p\" {\n  provisioner \"local-exec\" {\n    command = <<EOF\n    echo x\n    EOF\n  }\n}\nlocals {\n  src = \"${path.root}/../../src/\"\n}\ndata \"archive_file\" \"z\" {\n  source_dir = local.src\n}\n";
        let d = tree(
            "heredoc",
            &[
                (
                    "repo/cfg/x/main.tf",
                    "module \"m\" {\n  source = \"./m\"\n}\n",
                ),
                ("repo/cfg/x/m/main.tf", module),
                ("repo/src/app.py", "x"),
            ],
        );
        let out = d.join("out");
        copy(
            &d.join("repo/cfg/x"),
            &out.join("c"),
            &out,
            &[d.join("repo")],
            true,
        )
        .unwrap();
        assert_eq!(
            names(&out.join("c")),
            ["cfg/x/m/main.tf", "cfg/x/main.tf", "src/app.py"]
        );
    }

    #[test]
    fn a_copy_directory_inside_a_copied_module_is_not_copied_into_itself() {
        let d = tree(
            "self",
            &[
                (
                    "repo/cfg/main.tf",
                    "module \"r\" {\n  source = \"../\"\n}\n",
                ),
                ("repo/main.tf", "# root\n"),
            ],
        );
        let out = d.join("repo/out");
        let scan = vec![d.join("repo")];
        copy(&d.join("repo/cfg"), &out.join("c"), &out, &scan, true).unwrap();
        assert_eq!(names(&out.join("c")), ["cfg/main.tf", "main.tf"]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
