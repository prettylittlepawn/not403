"""External tool adapters + result importers: BountyOps as the conductor.

Every adapter runs a specialist binary as a subprocess (never copies its code),
parses its machine-readable output, and imports the results as findings in the
engagement database. Targets are scope-checked before anything is executed.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

from . import core
from .db import connect, now


# ------------------------------------------------------------------ parsers
def parse_nuclei_jsonl(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        info = d.get("info") or {}
        out.append({
            "title": info.get("name") or d.get("template-id") or "nuclei finding",
            "severity": (info.get("severity") or "info").lower(),
            "endpoint": d.get("matched-at") or d.get("host") or "",
            "detail": {"template": d.get("template-id"), "type": d.get("type"),
                       "matcher": d.get("matcher-name"),
                       "description": (info.get("description") or "")[:400]},
            "source": "nuclei",
        })
    return out


def _sarif_severity(level):
    return {"error": "high", "warning": "medium", "note": "low", "none": "info"}.get((level or "").lower(), "medium")


def parse_sarif(text):
    try:
        d = json.loads(text)
    except Exception:
        return []
    out = []
    for run in d.get("runs", []):
        rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules") or [])}
        for res in run.get("results", []):
            rid = res.get("ruleId") or ""
            rule = rules.get(rid, {})
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri") or ""
            out.append({
                "title": (rule.get("shortDescription") or {}).get("text") or (res.get("message") or {}).get("text") or rid or "sarif finding",
                "severity": _sarif_severity(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")),
                "endpoint": uri,
                "detail": {"rule": rid, "message": (res.get("message") or {}).get("text"),
                           "properties": res.get("properties")},
                "source": "sarif",
            })
    return out


# ------------------------------------------------------------------ importers
def import_results(slug, results, source="external"):
    """Turn parsed tool results into findings, skipping anything out of scope."""
    c = connect()
    n = skipped = 0
    for r in results:
        ep = r.get("endpoint") or ""
        if ep:
            target = ep if "://" in ep else "https://" + ep
            ok, _ = core.scope_match(c, slug, target)
            if not ok:
                skipped += 1
                continue
        c.execute("INSERT INTO findings (slug, title, severity, endpoint, created_at, notes, state) VALUES (?,?,?,?,?,?,?)",
                  (slug, (r.get("title") or "finding")[:200], r.get("severity") or "medium", ep, now(),
                   json.dumps({"source": source, "detail": r.get("detail") or {}}), "candidate"))
        n += 1
    c.commit(); c.close()
    return {"imported": n, "skipped": skipped}


def parse_gatecrash(text):
    """gatecrash check --format json -> reviewed access-control leads."""
    try:
        d = json.loads(text)
    except Exception:
        return []
    origin = ((d.get("run") or {}).get("targetOrigin") or "").rstrip("/")
    out = []
    for f in d.get("findings") or []:
        path = f.get("path") or ""
        confidence = (f.get("confidence") or "medium").lower()
        out.append({
            "title": f"Gatecrash {confidence}: {f.get('method','GET')} {path}",
            "severity": {"high": "high", "medium": "medium", "low": "low"}.get(confidence, "medium"),
            "endpoint": origin + path,
            "detail": {"gatecrash_id": f.get("id"), "reason": f.get("reason"),
                       "evidence": f.get("evidence"), "similarity": f.get("similarity"),
                       "exact": f.get("exact"), "baseline": f.get("baseline"),
                       "crossings": f.get("crossings")},
            "source": "gatecrash",
        })
    return out


def parse_kai_next(_stdout, payload):
    """kai next <program> -> the ranked queue written to next.json."""
    home = payload.get("home") or os.environ.get("KAI_HOME") or ""
    program = payload.get("program") or ""
    path = Path(home) / program / "next.json"
    try:
        d = json.loads(path.read_text())
    except Exception:
        return []
    return d.get("items") or []


def import_hypotheses(slug, items):
    """kai hypotheses -> the engagement's ranked test queue."""
    c = connect()
    n = 0
    for it in items:
        target = it.get("target") or ""
        if not target:
            continue
        url = target if "://" in target else "https://" + target
        ok, _ = core.scope_match(c, slug, url)
        if not ok:
            continue
        c.execute("INSERT OR IGNORE INTO hypotheses (slug, endpoint, kind, rationale, score, created_at) VALUES (?,?,?,?,?,?)",
                  (slug, target, it.get("class") or "external",
                   "; ".join(it.get("why") or []) or it.get("probe") or "",
                   int(it.get("score") or 0), now()))
        n += 1
    c.commit(); c.close()
    return n


# ------------------------------------------------------------------ adapters
ADAPTERS = {}


def register(name, binary, description, build_args, parser, import_kind="finding"):
    ADAPTERS[name] = {"name": name, "binary": binary, "description": description,
                      "build_args": build_args, "parser": parser, "import_kind": import_kind}


def adapter_list():
    return [{"name": a["name"], "binary": a["binary"], "installed": bool(shutil.which(a["binary"])),
             "description": a["description"]} for a in ADAPTERS.values()]


def run_adapter(job):
    spec = ADAPTERS.get(job["kind"])
    if not spec:
        return {"error": "unknown adapter: " + str(job["kind"])}
    payload = job.get("payload") or {}
    exe = shutil.which(spec["binary"])
    if not exe:
        return {"skipped": spec["binary"] + " not installed - nothing ran"}
    url = payload.get("url", "")
    if url:
        with core.scope_guard(job["slug"]):
            v = core.scope_verdict(job["slug"], url)
        if not v["allowed"]:
            return {"error": "scope: " + v["reason"]}
    argv = spec["build_args"](payload)
    env = dict(os.environ)
    env.update(payload.get("env") or {})
    try:
        proc = subprocess.run([exe] + argv, capture_output=True, text=True,
                              timeout=int(payload.get("timeout", 900)),
                              cwd=payload.get("workdir") or None, env=env)
    except subprocess.TimeoutExpired:
        return {"error": "adapter timed out"}
    except OSError as e:
        return {"error": str(e)[:200]}
    results = spec["parser"](proc.stdout, payload)
    out = {"tool": spec["name"], "results": results[:20], "count": len(results),
           "stderr": (proc.stderr or "")[-300:]}
    if payload.get("import", True) and results:
        if spec["import_kind"] == "hypothesis":
            out["import"] = {"hypotheses": import_hypotheses(job["slug"], results)}
        else:
            out["import"] = import_results(job["slug"], results, spec["name"])
    return out


def _nuclei_args(p):
    argv = ["-u", p["url"], "-jsonl", "-silent", "-nc"]
    if p.get("templates"):
        argv += ["-t", p["templates"]]
    if p.get("severity"):
        argv += ["-severity", p["severity"]]
    return argv


def _possession_args(p):
    return ["scan", p["har"], "--matrix", p["matrix"], "--report", "sarif",
            "--out", p.get("out") or "/tmp/possession.sarif"]


def _possession_parse(_stdout, p):
    try:
        return parse_sarif(Path(p.get("out") or "/tmp/possession.sarif").read_text())
    except Exception:
        return []


def _gatecrash_args(p):
    argv = ["check", p["har"], "--format", "json", "--no-save"]
    return argv


def _kai_args(p):
    return [p.get("phase") or "next", p["program"]]


register("nuclei", "nuclei", "Run nuclei templates and import matches as findings.",
         _nuclei_args, lambda out, p: parse_nuclei_jsonl(out))
register("possession", "possession", "Deep authz replay (HAR + role matrix); imports SARIF findings.",
         _possession_args, _possession_parse)
register("gatecrash", "gatecrash", "Replay a HAR across sessions; imports access-control leads.",
         _gatecrash_args, lambda out, p: parse_gatecrash(out))
register("kai", "kai", "Run a kai phase and import its ranked queue as hypotheses.",
         _kai_args, parse_kai_next, import_kind="hypothesis")
