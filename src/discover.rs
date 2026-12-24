//! Finds the inputs under the paths a scan names: CloudFormation and AWS SAM templates,
//! CDK cloud assemblies and Terraform plans in JSON. A CDK app or Terraform
//! configuration that has not been synthesized or planned yet is reported with the
//! command that produces its input; that command is never run here. An input that
//! cannot be read is reported with its error, and the others are still read.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex_lite::Regex;

use crate::model::{InputKind, Template};
use crate::reader;

/// Directories never searched: dependencies, build output, tool state.
const SKIP: &[&str] = &[
    "node_modules",
    "build",
    "dist",
    "target",
    "vendor",
    "__pycache__",
];
/// Bounds that keep a scan of a large or hostile tree finite.
const MAX_DEPTH: usize = 25;
const MAX_ENTRIES: usize = 200_000;
const MAX_INPUTS: usize = 5_000;

#[derive(Debug)]
pub enum Status {
    Read(Box<Template>),
    /// Not produced yet: run `command` (in the input's directory) and scan again.
    NeedsInput {
        command: String,
    },
    Error(String),
}

#[derive(Debug)]
pub struct Input {
    /// As found: under a named path, or the path itself.
    pub path: String,
    pub kind: Option<InputKind>,
    pub status: Status,
    /// For a Terraform configuration that needs its plan: the name the plan's file
    /// must have, which pairs the plan with the configuration's directory.
    pub plan_name: Option<String>,
}

/// The command, run in a Terraform configuration's directory, that produces its plan's
/// JSON outside the project, since the plan holds sensitive values unencrypted, and
/// prints the file to scan. The file is `<name>.json`; the scan names it after the
/// configuration's path under the scanned directory, so its finding ids stay the same
/// in every run and apart from other configurations'.
pub fn tf_plan(name: &str) -> String {
    format!(
        "d=$(mktemp -d) && terraform init && terraform plan -out \"$d/tfplan\" && terraform show -json \"$d/tfplan\" > \"$d/{name}.json\" && echo \"$d/{name}.json\""
    )
}

/// `tf_plan` with the note of the Region the scan is for.
pub fn terraform_command(name: &str, target: &str) -> String {
    format!("{}   # provider Region {target}", tf_plan(name))
}

/// The command, run in a CDK app's directory, that synthesizes its cloud assembly.
pub fn cdk_synth(target: &str) -> String {
    format!("AWS_REGION={target} npx cdk synth")
}

/// The plan file name for a configuration at `rel` under its scanned directory: the
/// path with `-` for `/`, or `root` for the directory itself.
fn plan_name(rel: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        "root".into()
    } else {
        parts.join("-")
    }
}

/// The inputs under `paths`, in path order. A path that is a file is one input.
#[cfg(test)]
pub fn discover(paths: &[String], target_region: &str) -> Vec<Input> {
    discover_with(paths, target_region, None)
}

/// As `discover`, with stdin already read for `-` when `stdin` is given.
pub fn discover_with(
    paths: &[String],
    target_region: &str,
    mut stdin: Option<String>,
) -> Vec<Input> {
    let mut w = Walk {
        target: target_region,
        out: Vec::new(),
        tf_dirs: Vec::new(),
        root: PathBuf::new(),
        local_modules: BTreeSet::new(),
        seen: BTreeSet::new(),
        entries: 0,
        truncated: false,
    };
    for p in paths {
        if p == "-" {
            let input = match stdin.take() {
                Some(t) => reader::parse_text(&t),
                None => reader::read_stdin().and_then(|t| reader::parse_text(&t)),
            };
            w.push(Path::new("-"), input.map(Box::new));
            continue;
        }
        let path = Path::new(p);
        match std::fs::metadata(path) {
            Ok(m) if m.is_dir() => {
                w.root = path.to_path_buf();
                w.dir(path, 0)
            }
            Ok(_) => {
                w.file(path, true);
            }
            Err(e) => w.out.push(Input {
                path: p.clone(),
                kind: None,
                status: Status::Error(e.to_string()),
                plan_name: None,
            }),
        }
    }
    w.terraform_roots();
    w.out.sort_by(|a, b| a.path.cmp(&b.path));
    // A partial scan must not read as a complete one.
    if w.truncated {
        w.out.push(Input {
            path: paths.join(", "),
            kind: None,
            status: Status::Error(format!(
                "the search stopped after {MAX_INPUTS} inputs or {MAX_ENTRIES} directory entries; scan the subdirectories separately"
            )),
            plan_name: None,
        });
    }
    w.out
}

struct Walk<'a> {
    target: &'a str,
    out: Vec<Input>,
    /// Directories with Terraform configuration, and whether a plan was found there.
    tf_dirs: Vec<(PathBuf, bool, PathBuf)>,
    /// The scanned directory the walk is in.
    root: PathBuf,
    /// Directories other configuration calls as a local module.
    local_modules: BTreeSet<PathBuf>,
    /// Canonical paths already taken, so a path named twice is one input.
    seen: BTreeSet<PathBuf>,
    entries: usize,
    /// A bound stopped the walk.
    truncated: bool,
}

impl Walk<'_> {
    fn push(&mut self, path: &Path, read: crate::error::Result<Box<Template>>) {
        if self.out.len() >= MAX_INPUTS {
            self.truncated = true;
            return;
        }
        let (kind, status) = match read {
            Ok(t) => (Some(t.kind()), Status::Read(t)),
            Err(e) => (None, Status::Error(e.to_string())),
        };
        self.out.push(Input {
            path: path.display().to_string(),
            kind,
            status,
            plan_name: None,
        });
    }

    fn first_time(&mut self, path: &Path) -> bool {
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.seen.insert(key)
    }

    fn dir(&mut self, dir: &Path, depth: usize) {
        if depth > MAX_DEPTH || !self.first_time(dir) {
            return;
        }
        // A cloud assembly is one input, whatever its directory is called.
        if dir.join("manifest.json").is_file() {
            self.push(dir, reader::read_assembly(dir).map(Box::new));
            return;
        }
        // A CDK app: its assembly if synthesized, else the command that synthesizes it.
        if dir.join("cdk.json").is_file() {
            let out = dir.join("cdk.out");
            if out.join("manifest.json").is_file() {
                self.dir(&out, depth + 1);
            } else {
                self.out.push(Input {
                    path: dir.display().to_string(),
                    kind: Some(InputKind::CdkAssembly),
                    status: Status::NeedsInput {
                        command: cdk_synth(self.target),
                    },
                    plan_name: None,
                });
            }
            return;
        }
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = read.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        let (mut tf, mut plan) = (false, false);
        let mut subdirs = Vec::new();
        for e in entries {
            self.entries += 1;
            if self.entries > MAX_ENTRIES {
                self.truncated = true;
                return;
            }
            // Symbolic links are not followed, so the walk stays inside the tree.
            let Ok(ft) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if ft.is_dir() {
                if !name.starts_with('.') && !SKIP.contains(&name.as_str()) {
                    subdirs.push(e.path());
                }
            } else if ft.is_file() {
                if name.ends_with(".tf") {
                    tf = true;
                    self.modules_called(dir, &e.path());
                } else if self.file(&e.path(), false) {
                    plan = true;
                }
            }
        }
        if tf {
            self.tf_dirs
                .push((dir.to_path_buf(), plan, self.root.clone()));
        }
        for d in subdirs {
            self.dir(&d, depth + 1);
        }
    }

    /// Reads a candidate file; `named` when the user named it, so any file is tried and
    /// an error reported. Returns whether it was a Terraform plan.
    fn file(&mut self, path: &Path, named: bool) -> bool {
        let ext = path
            .extension()
            .and_then(|x| x.to_str())
            .unwrap_or_default();
        if !named && !["json", "yaml", "yml", "template"].contains(&ext) {
            return false;
        }
        if !self.first_time(path) {
            return false;
        }
        let max = if named {
            reader::MAX_INPUT_BYTES
        } else {
            reader::MAX_CANDIDATE_BYTES
        };
        let text = match reader::read_bounded(path, max) {
            Ok(t) => t,
            Err(e) if named => {
                self.push(path, Err(e));
                return false;
            }
            Err(_) => return false,
        };
        let kind = candidate(&text);
        if kind == Candidate::No && !named {
            return false;
        }
        match reader::parse_file(path, &text) {
            Ok(t) => {
                let plan = t.kind() == InputKind::TerraformPlan;
                self.push(path, Ok(Box::new(t)));
                plan
            }
            // A file that only might be a template is skipped when it is not one.
            Err(_) if kind == Candidate::Maybe && !named => false,
            Err(e) => {
                self.push(path, Err(e));
                false
            }
        }
    }

    fn modules_called(&mut self, dir: &Path, tf: &Path) {
        let Ok(text) = reader::read_bounded(tf, reader::MAX_CANDIDATE_BYTES) else {
            return;
        };
        for c in local_source().captures_iter(&text) {
            let p = dir.join(&c[1]);
            self.local_modules
                .insert(std::fs::canonicalize(&p).unwrap_or(p));
        }
    }

    /// A Terraform directory no other configuration calls is a root module; without a
    /// plan found in it, it needs one.
    fn terraform_roots(&mut self) {
        for (dir, planned, root) in std::mem::take(&mut self.tf_dirs) {
            let key = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if planned || self.local_modules.contains(&key) {
                continue;
            }
            let name = plan_name(dir.strip_prefix(&root).unwrap_or(&dir));
            self.out.push(Input {
                path: dir.display().to_string(),
                kind: Some(InputKind::TerraformPlan),
                status: Status::NeedsInput {
                    command: terraform_command(&name, self.target),
                },
                plan_name: Some(name),
            });
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Candidate {
    /// Says it is a template or a plan: a parse error is reported.
    Yes,
    /// Could be a template: skipped when it does not parse as one.
    Maybe,
    No,
}

fn candidate(text: &str) -> Candidate {
    if text.contains("AWSTemplateFormatVersion")
        || text.contains("AWS::Serverless-2016-10-31")
        || text.contains("\"planned_values\"")
    {
        Candidate::Yes
    } else if text.contains("Resources") && text.contains("Type") {
        Candidate::Maybe
    } else {
        Candidate::No
    }
}

fn local_source() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?m)^\s*source\s*=\s*"(\.{1,2}/[^"]+)""#).expect("valid"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_plan_is_named_after_its_configuration_path() {
        assert_eq!(plan_name(Path::new("")), "root");
        assert_eq!(plan_name(Path::new("svc/a/terraform")), "svc-a-terraform");
        assert!(tf_plan("infra").contains("\"$d/infra.json\""));
    }

    use super::*;

    struct Tree(PathBuf);
    impl Tree {
        fn new(name: &str) -> Self {
            let d =
                std::env::temp_dir().join(format!("esc-discover-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Self(d)
        }
        fn put(&self, rel: &str, text: &str) {
            let p = self.0.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        fn root(&self) -> String {
            self.0.display().to_string()
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const CFN: &str =
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n";

    fn names(inputs: &[Input], root: &str) -> Vec<(String, &'static str)> {
        inputs
            .iter()
            .map(|i| {
                let s = match i.status {
                    Status::Read(_) => "read",
                    Status::NeedsInput { .. } => "needs",
                    Status::Error(_) => "error",
                };
                (
                    i.path
                        .trim_start_matches(root)
                        .trim_start_matches('/')
                        .to_string(),
                    s,
                )
            })
            .collect()
    }

    #[test]
    fn a_repository_yields_every_input_and_what_it_still_needs() {
        let t = Tree::new("repo");
        t.put("a.yaml", CFN);
        t.put(
            "infra/b.json",
            r#"{"Resources":{"Q":{"Type":"AWS::SQS::Queue"}}}"#,
        );
        t.put("infra/config.yaml", "name: not a template\n");
        t.put(
            "infra/broken.yaml",
            "AWSTemplateFormatVersion: x\nResources: 3\n",
        );
        t.put("node_modules/x/c.yaml", CFN);
        t.put(".aws-sam/build/template.yaml", CFN);
        t.put("app/cdk.json", "{}");
        t.put("app/lib/inner.yaml", CFN);
        t.put(
            "tf/main.tf",
            "module \"m\" {\n  source = \"./modules/m\"\n}\n",
        );
        t.put(
            "tf/modules/m/main.tf",
            "resource \"aws_s3_bucket\" \"b\" {}\n",
        );
        let found = discover(&[t.root()], "eusc-de-east-1");
        assert_eq!(
            names(&found, &t.root()),
            [
                ("a.yaml".to_string(), "read"),
                ("app".to_string(), "needs"),
                ("infra/b.json".to_string(), "read"),
                ("infra/broken.yaml".to_string(), "error"),
                ("tf".to_string(), "needs"),
            ]
        );
        let Status::NeedsInput { command } = &found[1].status else {
            panic!()
        };
        assert!(command.contains("AWS_REGION=eusc-de-east-1"), "{command}");
    }

    #[test]
    fn a_path_named_twice_is_one_input_and_a_named_file_must_parse() {
        let t = Tree::new("named");
        t.put("a.yaml", CFN);
        t.put("notes.txt", "hello");
        let a = format!("{}/a.yaml", t.root());
        let found = discover(
            &[t.root(), a.clone(), format!("{}/notes.txt", t.root())],
            "x",
        );
        assert_eq!(found.len(), 2);
        assert!(matches!(found[0].status, Status::Read(_)));
        assert!(matches!(found[1].status, Status::Error(_)));
        let missing = discover(&[format!("{}/nope.yaml", t.root())], "x");
        assert!(matches!(missing[0].status, Status::Error(_)));
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_are_not_followed() {
        let t = Tree::new("links");
        let outside = Tree::new("outside");
        outside.put("x.yaml", CFN);
        std::os::unix::fs::symlink(&outside.0, t.0.join("out")).unwrap();
        assert!(discover(&[t.root()], "x").is_empty());
    }
}
