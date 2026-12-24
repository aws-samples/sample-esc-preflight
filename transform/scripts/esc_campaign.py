#!/usr/bin/env python3
"""Runs Preflight CLI over a repository, for the AWS Transform transformation
definitions in this folder.

  esc_campaign.py analyze <repo>    scan every input, print findings (JSON)
  esc_campaign.py fix     <repo>    apply the `fix` changes to templates, CDK apps and Terraform configurations
  esc_campaign.py check   <repo>    exit 1 while a change is neither applied nor in PREFLIGHT-GAPS.md

Findings accepted in PREFLIGHT-GAPS.md (ids under a heading that starts with
"Accepted") are left out, as `preflight-cli scan --accept` leaves them out of a gate.

Preflight CLI finds the inputs. This script only produces the inputs it reports as
`needs_input` (CDK apps are synthesized, Terraform configurations planned) and maps
the report to findings. Options come from the environment or from a JSON file named
by ESC_CAMPAIGN_CONFIG, keyed by repository directory name, with keys: target, from,
profile (read-only, in the target; also AWS_PROFILE for the Terraform plan), fromProfile (for a Terraform plan in the source
Region when the plan for the target fails), prepare (shell command run in the
repository copy before inputs are produced), cdkContext (object; a value starting
with `./` is a path in the copy), terraformVars (object; `region` is set to the planned Region where the root
module declares a `region` variable). `analyze` and `check` work on a copy, so the repository itself is not changed.
`fix` produces the inputs in a copy too, has `preflight-cli scan --diff` write the edits of templates and of the
CDK and Terraform source as a diff, and applies the diff to the repository with `git apply`; no generated file is copied back.
It prints the edits it could not make, with the reason; `analyze` adds the reason to the finding, and the file and line
of the source for a CDK app or Terraform configuration when the diff scan names them.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GAPS = "PREFLIGHT-GAPS.md"
SEVERITY = {"flag": "high", "propose": "medium", "fix": "low"}


def config(repo: Path) -> dict:
    c = {"target": os.environ.get("ESC_TARGET", "eusc-de-east-1")}
    for key, env in (("from", "ESC_FROM"), ("profile", "ESC_PROFILE")):
        if os.environ.get(env):
            c[key] = os.environ[env]
    path = os.environ.get("ESC_CAMPAIGN_CONFIG")
    if path:
        c.update(json.loads(Path(path).read_text()).get(repo.name, {}))
    return c


def run(cmd, cwd, env=None, timeout=1800):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout,
                       shell=isinstance(cmd, str))
    return r.returncode, (r.stdout + r.stderr).strip()


def last_line(log: str) -> str:
    lines = [l for l in log.splitlines() if l.strip()]
    errs = [l for l in lines if "rror" in l]
    return (errs or lines or ["no output"])[0][:300]


def scan(paths: list, c: dict, report: Path, cwd: Path, *extra) -> dict:
    cmd = ["preflight-cli", "scan", *map(str, paths), "--to", c["target"], "-q", "--out", str(report), *extra]
    if c.get("from"):
        cmd += ["--from", c["from"]]
    if c.get("profile"):
        cmd += ["--profile", c["profile"]]
    rc, log = run(cmd, cwd)
    # 1 is also an input that could not be read; the report lists it.
    if rc not in (0, 1, 2) or not report.exists():
        raise SystemExit("preflight-cli scan failed: " + last_line(log))
    return json.loads(report.read_text())


def produce(where: Path, kind: str, c: dict, copy: Path) -> tuple:
    """The input for a CDK app or Terraform configuration, written next to it in the
    copy so the next scan finds it there, or (None, error)."""
    out = where
    target = c["target"]
    env = dict(os.environ, AWS_REGION=target, CDK_DEFAULT_REGION=target)
    if kind == "cdk-assembly":
        pkg = where / "package.json"
        if pkg.exists() and not (where / "node_modules").exists():
            # `npm ci` needs a lock file; an app without one is installed with `npm install`.
            locked = (where / "package-lock.json").exists() or (where / "npm-shrinkwrap.json").exists()
            install = "ci" if locked else "install"
            rc, log = run(["npm", install, "--no-audit", "--no-fund"], where)
            if rc:
                return None, f"npm {install} failed: " + last_line(log)
        if pkg.exists() and "build" in json.loads(pkg.read_text()).get("scripts", {}):
            rc, log = run(["npm", "run", "build"], where)
            if rc:
                return None, "npm run build failed: " + last_line(log)
        cmd = ["npx", "cdk", "synth", "-q", "-o", str(out / "cdk.out")]
        for k, v in c.get("cdkContext", {}).items():
            v = str(v)
            cmd += ["-c", f"{k}={copy / v[2:] if v.startswith('./') else v}"]
        env.setdefault("CDK_DEFAULT_ACCOUNT", "111111111111")
        rc, log = run(cmd, where, env)
        return (out / "cdk.out", None) if rc == 0 else (None, "cdk synth failed: " + last_line(log))
    rc, log = run(["terraform", "init", "-input=false", "-backend=false", "-no-color"], where)
    if rc:
        return None, "terraform init failed: " + last_line(log)
    err = ""
    # Plan for the target, else for the source Region, which the scan then reports.
    for region in [target] + ([c["from"]] if c.get("from") else []):
        cmd = ["terraform", "plan", "-input=false", "-lock=false", "-refresh=false", "-no-color",
               "-out", str(out / "tfplan")]
        tf_vars = dict(c.get("terraformVars", {}))
        if declares_region(where):
            tf_vars["region"] = region
        for k, v in tf_vars.items():
            cmd += ["-var", f"{k}={v}"]
        penv = dict(env, AWS_REGION=region)
        profile = c.get("profile") if region == target else c.get("fromProfile")
        if profile:
            penv["AWS_PROFILE"] = profile
        rc, log = run(cmd, where, penv)
        if rc == 0:
            rc, js = run(["terraform", "show", "-json", str(out / "tfplan")], where)
            if rc == 0:
                (out / "plan.json").write_text(js)
                return out / "plan.json", None
        err = last_line(log)
    return None, "terraform plan failed: " + err


def declares_region(where: Path) -> bool:
    """Whether the Terraform root module in `where` declares a `region` variable."""
    pattern = re.compile(r'^\s*variable\s+"?region"?\s*\{', re.M)
    if any(pattern.search(f.read_text(errors="replace")) for f in where.glob("*.tf")):
        return True
    for f in where.glob("*.tf.json"):
        try:
            v = json.loads(f.read_text()).get("variable", {})
        except (ValueError, AttributeError):
            continue
        if "region" in (v if isinstance(v, dict) else {k for d in v for k in d}):
            return True
    return False


def produced_copy(repo: Path, tmp: Path) -> tuple:
    """A copy of `repo` in `tmp` with its CDK and Terraform inputs produced in it:
    the copy, the options, the produced inputs by the app or configuration they came
    from, and what failed."""
    copy = tmp / repo.name
    shutil.copytree(repo, copy, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    c = config(repo)
    if c.get("prepare"):
        rc, log = run(c["prepare"], copy)
        if rc:
            raise SystemExit("prepare failed: " + last_line(log))
    first = scan(["."], c, tmp / "first.json", copy)
    origin, failed = {}, []
    for i in first.get("inputs", []):
        if i["status"] != "needs_input":
            continue
        got, err = produce(copy / i["path"], i.get("kind", ""), c, copy)
        if got is None:
            failed.append((i["path"], err))
        else:
            origin[os.path.normpath(os.path.relpath(got, copy))] = os.path.normpath(i["path"])
    return copy, c, origin, failed


def report(repo: Path, *extra) -> tuple:
    """The scan of every input of a copy of `repo`, with its CDK and Terraform inputs
    produced in the copy: the report, the produced inputs by the app or configuration
    they came from, and what failed. Finding ids name paths in the copy, which are the
    repository's paths, so they are the same in every run."""
    tmp = Path(tempfile.mkdtemp(prefix="esc-campaign-"))
    try:
        copy, c, origin, failed = produced_copy(repo, tmp)
        accept = ["--accept", GAPS] if (copy / GAPS).is_file() else []
        data = tmp / "data.json"
        d = scan(["."], c, tmp / "report.json", copy, *accept, "--data-out", str(data), *extra)
        # The values only their owner can decide, which `--diff` lists without writing.
        dry = scan(["."], c, tmp / "diff.json", copy, "--diff", "--data", str(data))
        d["owner_decides"] = [[n, nf.get("logical_id"), nf.get("path")]
                              for n, i in enumerate(dry.get("inputs", []))
                              for nf in i.get("not_fixed", []) if nf.get("owner_decides")]
        # Why an edit was not made, and where the edits of a place are in the source of a
        # CDK app or Terraform configuration, by input, resource and place path.
        d["not_made"] = [[n, nf.get("logical_id"), nf.get("path"), nf.get("reason")]
                         for n, i in enumerate(dry.get("inputs", []))
                         for nf in i.get("not_fixed", []) if nf.get("path")]
        d["edited_at"] = [[n, fp.get("logical_id"), fp.get("path"), e["file"], e["line"]]
                          for n, i in enumerate(dry.get("inputs", []))
                          for fp in i.get("fixed_places", []) for e in fp.get("edits", [])[:1]]
        return d, origin, failed
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def fix(repo: Path) -> int:
    """Applies the `fix` changes of every input to the repository: templates, and the
    source of the CDK apps and Terraform configurations, whose inputs are produced in a
    copy. The edits come as one diff, which is applied with `git apply`."""
    tmp = Path(tempfile.mkdtemp(prefix="esc-campaign-"))
    try:
        copy, c, origin, failed = produced_copy(repo, tmp)
        cmd = ["preflight-cli", "scan", ".", "--to", c["target"], "-q", "--diff",
               "--out", str(tmp / "fix.json")]
        if c.get("from"):
            cmd += ["--from", c["from"]]
        if c.get("profile"):
            cmd += ["--profile", c["profile"]]
        r = subprocess.run(cmd, cwd=copy, capture_output=True, text=True, timeout=1800)
        if r.returncode not in (0, 1, 2) or not (tmp / "fix.json").exists():
            raise SystemExit("preflight-cli scan failed: " + last_line(r.stdout + r.stderr))
        d = json.loads((tmp / "fix.json").read_text())
        fixed = [i for i in d.get("inputs", []) if i.get("fixed")]
        if r.stdout.strip():
            ok = subprocess.run(["git", "apply", "-"], input=r.stdout, cwd=repo, text=True,
                                capture_output=True)
            if ok.returncode:
                raise SystemExit("the edits do not apply to the repository: " + last_line(ok.stderr))
        n = sum(i["fixed"] for i in fixed)
        print(f"{n} edits made in {len(fixed)} inputs")
        left = [(nf.get("logical_id"), nf.get("path"), nf.get("reason"))
                for i in d.get("inputs", []) for nf in i.get("not_fixed", []) if nf.get("path")]
        if left:
            print(f"{len(left)} edits not made (see analyze):")
            for lid, path, why in left:
                print(f"  {lid} {path}: {why}")
        also = [a for i in d.get("inputs", []) for a in i.get("also_edited", [])]
        if also:
            print(f"{len(also)} identical literals edited that no place of the report names, review them:")
            for a in also:
                print(f"  {a['file']}:{a['line']}")
        for p, e in failed:
            print(f"not checked: {p}: {e}")
        run = d.get("run", {})
        print(f"preflight-cli {run.get('tool_version', '?')} | mode {run.get('mode', '?')} | "
              f"target {run.get('target_region', c['target'])}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def where(d: dict, t: dict, origin: dict) -> tuple:
    """The repository file and line of a target."""
    i = d["inputs"][t["input"]] if t.get("input") is not None else {}
    path = i.get("path", ".")
    loc = t.get("location") or {}
    # The source file and line the fix edits for a place of a CDK app or Terraform
    # configuration, when the CLI has them.
    at = {(n, lid, p): (f, ln) for n, lid, p, f, ln in d.get("edited_at", [])}
    for p in t.get("places", []):
        hit = at.get((t.get("input"), t["logical_id"], p["path"]))
        if hit:
            return os.path.normpath(hit[0]), hit[1]
    for produced, src in origin.items():
        if os.path.normpath(path) == produced:
            if i.get("kind") == "terraform-plan":
                # A module the root calls directly maps to its directory here; a nested
                # or remote module's source is not a path in this repository.
                s = loc.get("module_source", "")
                direct = s.startswith(("./", "../")) and loc.get("module", "").count("module.") == 1
                return (os.path.normpath(Path(src) / s) if direct else src), None
            # A synthesized template: the line is in generated code, not in the app.
            return src, None
    return os.path.normpath(loc.get("file") or path), loc.get("line")


def findings(d: dict, origin: dict, failed: list) -> list:
    """The open findings: inputs that could not be produced or read, and every target of
    a required change that is not accepted, with the scanner's full text."""
    out = [{"file": p, "line": None, "severity": "high", "category": "input",
            "title": "input could not be produced", "description": e,
            "recommendation": "Produce the input by hand and scan it, or list the path under "
                              "\"Not checked\" in " + GAPS + "."} for p, e in failed]
    owner = {tuple(o) for o in d.get("owner_decides", [])}
    not_made = {(n, lid, p): why for n, lid, p, why in d.get("not_made", [])}
    for i in d.get("inputs", []):
        if i["status"] == "error":
            out.append({"file": i["path"], "line": None, "severity": "high", "category": "input",
                        "title": "input could not be read", "description": i.get("error", ""),
                        "recommendation": "Fix the file so it parses, or exclude it."})
    for g in d.get("required_changes", []):
        for t in g.get("targets", []):
            if t.get("accepted"):
                continue
            places = t.get("places", [])
            what = t.get("resource_type") or t.get("cdk_path") or t["logical_id"]
            desc = [t["logical_id"] + (f" ({t['cdk_path']})" if t.get("cdk_path") else "")]
            desc += [p["path"] + (f": `{p['find']}`" if p.get("find") else "") for p in places]
            if t.get("reason"):
                desc.append(t["reason"])
            why = sorted({not_made[(t.get("input"), t["logical_id"], p["path"])] for p in places
                          if (t.get("input"), t["logical_id"], p["path"]) in not_made})
            if why:
                desc.append("the fix does not edit it: " + "; ".join(why))
            decides = any((t.get("input"), t["logical_id"], p["path"]) in owner for p in places)
            replace = [{"path": p["path"], "find": p.get("find"), "replace": p["replace"]}
                       for p in places if p.get("replace")]
            if decides:
                rec = "Do not edit: the owner decides this value. Record it in " + GAPS + "."
            elif replace and len(replace) == len(places):
                rec = "; ".join(f"{r['path']}: replace with `{r['replace']}`" for r in replace)
            else:
                rec = g["change"]
            file, line = where(d, t, origin)
            f = {
                "id": t.get("id"),
                "legacy_id": t.get("legacy_id"),
                "file": file,
                "line": line,
                "severity": SEVERITY.get(g["tier"], "low"),
                "category": g["cause"]["type"],
                "tier": g["tier"],
                "title": f"{g['change'].split('. ')[0].rstrip('.')} ({what})",
                "change": g["change"],
                "description": "; ".join(desc),
                "recommendation": rec,
                "replacements": replace,
                "owner_decides": decides,
            }
            if why:
                f["not_fixed"] = why
            for k in ("precondition", "consequence", "doc", "candidates"):
                if g.get(k):
                    f[k] = g[k]
            if g.get("mitigations"):
                f["mitigations"] = [m.get("summary") for m in g["mitigations"]]
            out.append(f)
    return out


def not_checked(gaps: str) -> set:
    """The paths the gap register's "Not checked" section lists, one per list item, as
    the item's text before its first colon."""
    m = re.search(r"^(#+)\s+Not checked.*$", gaps, re.M | re.I)
    if not m:
        return set()
    rest = gaps[m.end():]
    end = re.search(rf"^#{{1,{len(m.group(1))}}}\s", rest, re.M)
    paths = set()
    for line in (rest[:end.start()] if end else rest).splitlines():
        item = re.match(r"\s*[-*]\s+(.+)", line)
        if item:
            paths.add(os.path.normpath(item.group(1).split(":")[0].strip().strip("`")))
    return paths


def check(repo: Path) -> int:
    """Fails while a change is neither applied, accepted nor recorded by its id in
    PREFLIGHT-GAPS.md, or an input that could not be produced is not listed under
    "Not checked" there."""
    gaps = (repo / GAPS).read_text() if (repo / GAPS).exists() else ""
    d, origin, failed = report(repo)
    unchecked = not_checked(gaps)
    left = [f"{p}: {e}" for p, e in failed if os.path.normpath(p) not in unchecked]
    for f in findings(d, origin, []):
        if not f.get("id") or not any(i and i in gaps for i in (f["id"], f.get("legacy_id"))):
            left.append(f"{f['file']}: {f.get('tier', f['category'])} {f.get('id') or ''} {f['title']}")
    for line in left:
        print(line)
    print("ESC readiness check: " + ("passed" if not left else f"{len(left)} open"))
    return 1 if left else 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(sys.argv) != 3 or sys.argv[1] not in ("analyze", "fix", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    repo = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "analyze":
        print(json.dumps(findings(*report(repo)), indent=1))
        return 0
    if sys.argv[1] == "fix":
        return fix(repo)
    return check(repo)


if __name__ == "__main__":
    sys.exit(main())
