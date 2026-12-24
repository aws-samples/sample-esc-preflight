//! Whether a CDK app is TypeScript, from its files alone.
//!
//! `cdk.json` names the command that runs the app. `npx ts-node bin/app.ts` says it. A
//! compiled app, `node dist/bin/app.js`, does not, so the entry is mapped back through
//! `tsconfig.json` (`outDir`, `rootDir`, `include`, `extends`) and `package.json`
//! (`main`) to the `.ts` file it was built from. Nothing is run: not `npm`, `tsc` or
//! `ts-node`.

use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::reader::{MAX_INPUT_BYTES, read_bounded};

/// How many `extends` a `tsconfig.json` is followed through.
const MAX_EXTENDS: usize = 8;
/// The suffixes of a TypeScript source file.
const TS_SUFFIXES: &[&str] = &["ts", "tsx", "mts", "cts"];
/// The suffixes of compiled output.
const JS_SUFFIXES: &[&str] = &["js", "mjs", "cjs"];

/// Whether the app command in `cdk.json`, run in `root`, is TypeScript: it runs `.ts`
/// directly, or it runs compiled output of a `.ts` file of the app.
pub fn is_typescript(root: &Path, app: &str) -> bool {
    let words: Vec<&str> = app
        .split_whitespace()
        .map(|w| w.trim_matches(['"', '\'']))
        .collect();
    if words
        .iter()
        .any(|w| w.ends_with(".ts") || w.contains("ts-node") || *w == "tsx" || w.ends_with("/tsx"))
    {
        return true;
    }
    if !root.join("tsconfig.json").is_file() {
        return false;
    }
    let Some(entry) = node_entry(root, &words) else {
        return false;
    };
    let config = TsConfig::read(root);
    sources(root, &entry, &config)
        .iter()
        .any(|candidate| candidate.is_file())
}

/// The file `node` runs: the first argument that is not an option, or `main` of
/// `package.json` for `node .`. Other launchers are not followed.
fn node_entry(root: &Path, words: &[&str]) -> Option<String> {
    let at = words
        .iter()
        .position(|w| matches!(*w, "node" | "node.exe") || w.ends_with("/node"))?;
    let arg = words[at + 1..].iter().find(|w| !w.starts_with('-'))?;
    if *arg == "." || *arg == "./" {
        let text = read_bounded(&root.join("package.json"), MAX_INPUT_BYTES).ok()?;
        let doc: Value = serde_json::from_str(&text).ok()?;
        return doc["main"].as_str().map(String::from);
    }
    Some((*arg).to_string())
}

/// What `tsconfig.json` says about where sources and output are, as paths in the
/// app directory.
#[derive(Default)]
struct TsConfig {
    out_dir: Option<PathBuf>,
    root_dir: Option<PathBuf>,
    include: Vec<PathBuf>,
}

impl TsConfig {
    fn read(root: &Path) -> TsConfig {
        let mut c = TsConfig::default();
        let mut path = root.join("tsconfig.json");
        // The nearest file wins, so `extends` only fills what is still missing.
        for _ in 0..MAX_EXTENDS {
            let Some(doc) = read_jsonc(&path) else { break };
            let dir = path.parent().unwrap_or(root).to_path_buf();
            let options = &doc["compilerOptions"];
            let join = |v: &Value| v.as_str().map(|s| normalize(&dir.join(s)));
            if c.out_dir.is_none() {
                c.out_dir = join(&options["outDir"]);
            }
            if c.root_dir.is_none() {
                c.root_dir = join(&options["rootDir"]);
            }
            if c.include.is_empty() {
                c.include = doc["include"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(|s| normalize(&dir.join(include_dir(s))))
                    .collect();
            }
            // Only a relative `extends` is a file of the app; a package name is not.
            match doc["extends"].as_str() {
                Some(e) if e.starts_with('.') => {
                    let mut next = normalize(&dir.join(e));
                    if next.extension().is_none_or(|x| x != "json") {
                        next.as_mut_os_string().push(".json");
                    }
                    path = next;
                }
                _ => break,
            }
        }
        c
    }
}

/// The directory an `include` pattern starts in: `src/**/*` is `src`.
fn include_dir(pattern: &str) -> &str {
    let stop = pattern.find(['*', '?', '[']).unwrap_or(pattern.len());
    let dir = pattern[..stop].trim_end_matches('/');
    match dir.rsplit_once('/') {
        // `bin/app` has no wildcard: the directory is `bin`, the pattern a file.
        Some((d, f)) if stop == pattern.len() && f.contains('.') => d,
        _ if stop == pattern.len() && dir.contains('.') => "",
        _ => dir,
    }
}

/// The `.ts` files an entry `entry` of compiled output can come from.
fn sources(root: &Path, entry: &str, config: &TsConfig) -> Vec<PathBuf> {
    let entry = normalize(&root.join(entry));
    let mut stem = entry.clone();
    if stem
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| JS_SUFFIXES.contains(&e))
    {
        stem.set_extension("");
    }
    // The directories the source tree can start in: where `rootDir` says, else the
    // app directory, `src` and the `include` directories, since the compiler takes
    // the common root of its inputs.
    let mut bases: Vec<PathBuf> = Vec::new();
    match &config.root_dir {
        Some(r) => bases.push(r.clone()),
        None => {
            bases.push(normalize(root));
            bases.push(normalize(&root.join("src")));
            bases.extend(config.include.iter().cloned());
        }
    }
    let mut relatives: Vec<PathBuf> = Vec::new();
    match &config.out_dir {
        Some(out) => {
            if let Ok(rel) = stem.strip_prefix(out) {
                relatives.push(rel.to_path_buf());
            }
        }
        // No `outDir`: the output is next to its source.
        None => {
            if let Ok(rel) = stem.strip_prefix(normalize(root)) {
                relatives.push(rel.to_path_buf());
            }
        }
    }
    let mut out = Vec::new();
    for rel in &relatives {
        if config.out_dir.is_none() {
            // Next to its source: the base is the app directory.
            out.extend(with_suffixes(&normalize(root).join(rel)));
            continue;
        }
        for base in &bases {
            out.extend(with_suffixes(&base.join(rel)));
        }
    }
    out
}

/// `stem` with each TypeScript suffix, and as a directory with an `index` file.
fn with_suffixes(stem: &Path) -> Vec<PathBuf> {
    let name = stem
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut out: Vec<PathBuf> = TS_SUFFIXES
        .iter()
        .map(|s| stem.with_file_name(format!("{name}.{s}")))
        .collect();
    out.extend(TS_SUFFIXES.iter().map(|s| stem.join(format!("index.{s}"))));
    out
}

/// A path with `.` and `..` resolved without touching the file system.
fn normalize(p: &Path) -> PathBuf {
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

/// A JSON file that may hold comments and trailing commas, as `tsconfig.json` does.
fn read_jsonc(path: &Path) -> Option<Value> {
    let text = read_bounded(path, MAX_INPUT_BYTES).ok()?;
    serde_json::from_str(&strip_jsonc(&text)).ok()
}

fn strip_jsonc(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    let mut from = 0;
    while i < b.len() {
        let c = b[i];
        if in_string {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            out.push_str(&text[from..i]);
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            from = i;
            continue;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            out.push_str(&text[from..i]);
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            from = i.min(b.len());
            continue;
        }
        i += 1;
    }
    out.push_str(&text[from..]);
    remove_trailing_commas(&out)
}

fn remove_trailing_commas(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut from = 0;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if in_string {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b',' {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if matches!(b.get(j), Some(b'}' | b']')) {
                out.push_str(&text[from..i]);
                from = i + 1;
            }
        }
        i += 1;
    }
    out.push_str(&text[from..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, files: &[(&str, &str)]) -> crate::test_inputs::TempDir {
        let d = crate::test_inputs::TempDir::new(&format!("tsapp-{name}"));
        for (f, t) in files {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        }
        d
    }

    #[test]
    fn a_command_that_runs_typescript_is_typescript() {
        let d = app("direct", &[]);
        for app in [
            "npx ts-node --prefer-ts-exts bin/app.ts",
            "ts-node bin/app",
            "tsx bin/app",
            "bun run bin/app.ts",
        ] {
            assert!(is_typescript(&d, app), "{app}");
        }
        assert!(!is_typescript(&d, "python3 app.py"));
    }

    #[test]
    fn compiled_output_maps_back_through_out_dir_and_root_dir() {
        let tsconfig = r#"{
            // compiler options
            "compilerOptions": { "outDir": "dist", "rootDir": ".", /* all */ "strict": true, },
            "include": ["bin", "lib"],
        }"#;
        let d = app(
            "compiled",
            &[("tsconfig.json", tsconfig), ("bin/app.ts", "")],
        );
        assert!(is_typescript(&d, "node dist/bin/app.js"));
        assert!(is_typescript(&d, "node ./dist/bin/app"));
        assert!(is_typescript(
            &d,
            "node --enable-source-maps dist/bin/app.js"
        ));
        // No such source.
        assert!(!is_typescript(&d, "node dist/bin/other.js"));
        // Not under the output directory.
        assert!(!is_typescript(&d, "node build/bin/app.js"));
    }

    #[test]
    fn without_root_dir_the_source_may_be_under_src_or_an_include_directory() {
        let d = app(
            "src",
            &[
                ("tsconfig.json", r#"{"compilerOptions":{"outDir":"dist"}}"#),
                ("src/app.ts", ""),
            ],
        );
        assert!(is_typescript(&d, "node dist/app"));
        let d = app(
            "include",
            &[
                (
                    "tsconfig.json",
                    r#"{"compilerOptions":{"outDir":"out"},"include":["infra/**/*.ts"]}"#,
                ),
                ("infra/main/app.ts", ""),
            ],
        );
        assert!(is_typescript(&d, "node out/main/app.js"));
    }

    #[test]
    fn output_next_to_the_source_and_an_index_file_are_found() {
        let d = app(
            "beside",
            &[
                ("tsconfig.json", "{}"),
                ("bin/app.ts", ""),
                ("app/index.ts", ""),
            ],
        );
        assert!(is_typescript(&d, "node bin/app.js"));
        assert!(is_typescript(&d, "node app"));
        assert!(!is_typescript(&d, "node bin/none.js"));
    }

    #[test]
    fn the_entry_can_come_from_main_in_package_json_and_the_config_from_extends() {
        let d = app(
            "main",
            &[
                ("package.json", r#"{"main": "dist/app.js"}"#),
                ("tsconfig.json", r#"{"extends": "./tsconfig.base"}"#),
                (
                    "tsconfig.base.json",
                    r#"{"compilerOptions":{"outDir":"dist","rootDir":"src"}}"#,
                ),
                ("src/app.ts", ""),
            ],
        );
        assert!(is_typescript(&d, "node ."));
        assert!(!is_typescript(&d, "node dist/missing.js"));
    }

    #[test]
    fn javascript_apps_and_other_launchers_are_not_typescript() {
        // A tsconfig for `allowJs`, with no `.ts` entry.
        let d = app(
            "js",
            &[
                ("tsconfig.json", r#"{"compilerOptions":{"outDir":"dist"}}"#),
                ("bin/app.js", ""),
            ],
        );
        assert!(!is_typescript(&d, "node bin/app.js"));
        assert!(!is_typescript(&d, "node dist/bin/app.js"));
        // A `.ts` file elsewhere does not make the app TypeScript.
        let d = app(
            "other",
            &[("tsconfig.json", "{}"), ("lib/x.ts", ""), ("app.js", "")],
        );
        assert!(!is_typescript(&d, "node app.js"));
        assert!(!is_typescript(&d, "npm run start"));
        // No tsconfig.
        let d = app("none", &[("bin/app.ts", "")]);
        assert!(!is_typescript(&d, "node dist/bin/app.js"));
    }

    #[test]
    fn jsonc_loses_comments_and_trailing_commas_but_not_strings() {
        let v: Value = serde_json::from_str(&strip_jsonc(
            "{\"a\": \"x // y, }\", // c\n \"b\": [1, 2,], /* d */ }",
        ))
        .unwrap();
        assert_eq!(v["a"], "x // y, }");
        assert_eq!(v["b"], serde_json::json!([1, 2]));
    }
}
