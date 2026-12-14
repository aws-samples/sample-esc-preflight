#!/usr/bin/env python3
"""Runs esc-preflight over a repository, for the AWS Transform transformation
definitions in this folder.

  esc_campaign.py analyze <repo>    scan every input, print findings (JSON)
  esc_campaign.py fix     <repo>    apply the `fix` changes to CloudFormation and SAM templates
  esc_campaign.py check   <repo>    exit 1 while a change is neither applied nor in PREFLIGHT-GAPS.md

esc-preflight finds the inputs. This script only produces the inputs it reports as
`needs_input` (CDK apps are synthesized, Terraform configurations planned) and maps
the report to findings. Options come from the environment or from a JSON file named
by ESC_CAMPAIGN_CONFIG, keyed by repository directory name, with keys: target, from,
profile (read-only, in the target), fromProfile (for a Terraform plan in the source
Region when the plan for the target fails), prepare (shell command run in the
repository copy before inputs are produced), cdkContext (object; a value starting
with `./` is a path in the copy), terraformVars (object). `analyze` and `check` work
on a copy, so the repository itself is not changed.
"""

import json
import os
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
    cmd = ["esc-preflight", "scan", *map(str, paths), "--to", c["target"], "-q", "--out", str(report), *extra]
    if c.get("from"):
        cmd += ["--from", c["from"]]
    if c.get("profile"):
        cmd += ["--profile", c["profile"]]
    rc, log = run(cmd, cwd)
    # 1 is also an input that could not be read; the report lists it.
    if rc not in (0, 1, 2) or not report.exists():
        raise SystemExit("esc-preflight scan failed: " + last_line(log))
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
            rc, log = run(["npm", "ci", "--no-audit", "--no-fund"], where)
            if rc:
                return None, "npm ci failed: " + last_line(log)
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
    rc, log = run(["terraform", "init", "-input=false", "-backend=false"], where)
    if rc:
        return None, "terraform init failed: " + last_line(log)
    err = ""
    # Plan for the target, else for the source Region, which the scan then reports.
    for region in [target] + ([c["from"]] if c.get("from") else []):
        cmd = ["terraform", "plan", "-input=false", "-lock=false", "-refresh=false", "-out", str(out / "tfplan")]
        for k, v in dict(c.get("terraformVars", {}), region=region).items():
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


def report(repo: Path, *extra) -> tuple:
    """The scan of every input of a copy of `repo`, with its CDK and Terraform inputs
    produced in the copy: the report, the produced inputs by the app or configuration
    they came from, and what failed. Finding ids name paths in the copy, which are the
    repository's paths, so they are the same in every run."""
    tmp = Path(tempfile.mkdtemp(prefix="esc-campaign-"))
    try:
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
        d = scan(["."], c, tmp / "report.json", copy, *extra)
        return d, origin, failed
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def where(d: dict, t: dict, origin: dict) -> tuple:
    """The repository file and line of a target."""
    i = d["inputs"][t["input"]] if t.get("input") is not None else {}
    path = i.get("path", ".")
    loc = t.get("location") or {}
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
    out = [{"file": p, "line": None, "severity": "high", "category": "input",
            "title": "input could not be produced", "description": e,
            "recommendation": "Produce the input by hand and scan it."} for p, e in failed]
    for i in d.get("inputs", []):
        if i["status"] == "error":
            out.append({"file": i["path"], "line": None, "severity": "high", "category": "input",
                        "title": "input could not be read", "description": i.get("error", ""),
                        "recommendation": "Fix the file so it parses, or exclude it."})
    for g in d.get("required_changes", []):
        for t in g.get("targets", []):
            places = t.get("places", [])
            replace = next((p["replace"] for p in places if p.get("replace")), None)
            what = t.get("resource_type") or t.get("cdk_path") or t["logical_id"]
            desc = [t["logical_id"] + (f" ({t['cdk_path']})" if t.get("cdk_path") else "")]
            desc += [p["path"] + (f": `{p['find']}`" if p.get("find") else "") for p in places]
            if t.get("reason"):
                desc.append(t["reason"])
            file, line = where(d, t, origin)
            out.append({
                "id": t.get("id"),
                "file": file,
                "line": line,
                "severity": SEVERITY.get(g["tier"], "low"),
                "category": g["cause"]["type"],
                "tier": g["tier"],
                "title": g["change"].split(". ")[0][:120] + f" ({what})",
                "description": "; ".join(desc),
                "recommendation": f"Replace with `{replace}`." if replace else g["change"],
            })
    return out


def check(repo: Path) -> int:
    """Fails while a change is neither applied nor recorded by its id in PREFLIGHT-GAPS.md."""
    gaps = (repo / GAPS).read_text() if (repo / GAPS).exists() else ""
    d, origin, failed = report(repo)
    left = [f"{p}: {e}" for p, e in failed]
    for f in findings(d, origin, []):
        if not f.get("id") or f["id"] not in gaps:
            left.append(f"{f['file']}: {f.get('tier', f['category'])} {f.get('id') or ''} {f['title']}")
    for l in left:
        print(l)
    print("ESC readiness check: " + ("passed" if not left else f"{len(left)} open"))
    return 1 if left else 0


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("analyze", "fix", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    repo = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "analyze":
        print(json.dumps(findings(*report(repo)), indent=1))
        return 0
    if sys.argv[1] == "fix":
        c = config(repo)
        with tempfile.TemporaryDirectory() as tmp:
            d = scan(["."], c, Path(tmp) / "fix.json", repo, "--fix")
        n = sum(i.get("fixed", 0) for i in d.get("inputs", []))
        print(f"{n} values fixed in {sum(1 for i in d['inputs'] if i.get('fixed'))} templates")
        return 0
    return check(repo)


if __name__ == "__main__":
    sys.exit(main())
