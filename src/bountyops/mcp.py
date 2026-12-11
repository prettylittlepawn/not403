"""Minimal MCP server (stdio JSON-RPC) exposing BountyOps actions to agents."""
import json
import sys

from . import __version__, core
from .config import active_workspace


def _slug():
    s = active_workspace()
    if not s:
        raise RuntimeError("no active workspace - run: bountyops init <program>")
    return s


def _scope_check(args):
    from .db import connect
    c = connect()
    ok, why = core.scope_match(c, _slug(), args["url"])
    c.close()
    return {"allowed": ok, "reason": why, "url": args["url"]}


def _har_import(args):
    n, skipped = core.har_import(_slug(), args["file"], args.get("as_identity"))
    return {"imported": n, "skipped": skipped}


def _endpoints(args):
    return core.endpoints(_slug())


def _authz_run(args):
    n = core.authz_run(_slug(), int(args.get("limit", 100)), bool(args.get("unsafe_methods")))
    return {"replayed": n, "candidates": core.authz_candidates(_slug())}


def _authz_matrix(args):
    return core.authz_matrix(_slug())


def _hunt_generate(args):
    return {"added": core.hunt_generate(_slug())}


def _hunt_list(args):
    return core.hunt_list(_slug())


def _hunt_chains(args):
    return core.hunt_chains(_slug())


def _job_add(args):
    return {"job_id": core.job_add(_slug(), args["module"], args.get("url", ""))}


def _worker_once(args):
    return {"job_id": core.job_run_once(verbose=False)}


def _finding_gate(args):
    g = core.finding_gate(int(args["finding_id"]))
    return {"clear": g["clear"], "checks": g["checks"]} if g else {"error": "not found"}


def _ledger_summary(args):
    return core.ledger_summary()


def _findings(args):
    return core.findings_list(_slug())


def _finding_add(args):
    fid = core.finding_add(_slug(), args["title"], args.get("severity", "medium"),
                           args.get("endpoint"), args.get("notes"))
    return {"finding_id": fid}


def _verify(args):
    from .verify import verify_finding
    r = verify_finding(int(args["finding_id"]), args.get("owner"), args.get("attacker"),
                       int(args.get("runs", 2)))
    if not r:
        return {"error": "not found"}
    return {"verdict": r["verdict"], "confirmed": r["confirmed"], "match_type": r["match_type"],
            "stable": r["stable"], "anonymous_same": r["anonymous_same"], "generic": r["generic"]}


def _evidence(args):
    return core.evidence_list(_slug())


def _adapters(args):
    from .adapters import adapter_list
    return adapter_list()


TOOLS = {
    "scope_check": ("Check whether a URL is in scope before testing.", {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}, _scope_check),
    "har_import": ("Import a HAR file into the app model (scope-guarded).", {"type": "object", "properties": {"file": {"type": "string"}, "as_identity": {"type": "string"}}, "required": ["file"]}, _har_import),
    "endpoints": ("List the mapped API endpoints.", {"type": "object", "properties": {}}, _endpoints),
    "authz_run": ("Replay captured requests as every identity and anonymous.", {"type": "object", "properties": {"limit": {"type": "integer"}, "unsafe_methods": {"type": "boolean"}}}, _authz_run),
    "authz_matrix": ("Endpoint x identity authorization matrix.", {"type": "object", "properties": {}}, _authz_matrix),
    "hunt_generate": ("Derive ranked hypotheses from endpoints.", {"type": "object", "properties": {}}, _hunt_generate),
    "hunt_list": ("List ranked hypotheses.", {"type": "object", "properties": {}}, _hunt_list),
    "hunt_chains": ("Ranked exploit-chain candidates.", {"type": "object", "properties": {}}, _hunt_chains),
    "job_add": ("Queue a check module job.", {"type": "object", "properties": {"module": {"type": "string"}, "url": {"type": "string"}}, "required": ["module"]}, _job_add),
    "worker_once": ("Execute the next queued job.", {"type": "object", "properties": {}}, _worker_once),
    "finding_gate": ("Run the 5-check pre-submission gate on a finding.", {"type": "object", "properties": {"finding_id": {"type": "integer"}}, "required": ["finding_id"]}, _finding_gate),
    "ledger_summary": ("Earnings totals by state.", {"type": "object", "properties": {}}, _ledger_summary),
    "findings_list": ("List findings in the active workspace.", {"type": "object", "properties": {}}, _findings),
    "finding_add": ("Create a finding.", {"type": "object", "properties": {"title": {"type": "string"}, "severity": {"type": "string"}, "endpoint": {"type": "string"}, "notes": {"type": "string"}}, "required": ["title"]}, _finding_add),
    "verify_finding": ("Reproduce a finding across identities and store the verdict.", {"type": "object", "properties": {"finding_id": {"type": "integer"}, "owner": {"type": "string"}, "attacker": {"type": "string"}, "runs": {"type": "integer"}}, "required": ["finding_id"]}, _verify),
    "evidence_list": ("Saved evidence for the active workspace.", {"type": "object", "properties": {}}, _evidence),
    "adapter_list": ("External tool adapters and whether their binary is installed.", {"type": "object", "properties": {}}, _adapters),
}


def _send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def handle(msg):
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "bountyops", "version": __version__}}}
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": k, "description": v[0], "inputSchema": v[1]} for k, v in TOOLS.items()]}}
    if method == "tools/call":
        name = msg.get("params", {}).get("name")
        args = msg.get("params", {}).get("arguments", {}) or {}
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown tool: " + str(name)}}
        try:
            result = TOOLS[name][2](args)
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(result, default=str, indent=1)}], "isError": False}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "error: " + str(e)}], "isError": True}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: " + str(method)}}
    return None


def serve():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        resp = handle(msg)
        if resp is not None:
            _send(resp)
