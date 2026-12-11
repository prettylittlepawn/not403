"""BountyOps test suite: unit + integration against a local fixture server."""
import http.server
import json
import os
import socketserver
import tempfile
import threading

import pytest
from click.testing import CliRunner

TMP = tempfile.mkdtemp(prefix="bo_test_")  # isolated per run
os.environ["BOUNTOPS_HOME"] = TMP

from bountyops import core
from bountyops.cli import cli
from bountyops.db import connect


@pytest.fixture(scope="module")
def server():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            auth = self.headers.get("Cookie", "")
            if self.path.startswith("/private"):
                if "session=owner" in auth:
                    body = b'{"secret":"owner data"}'; code = 200
                else:
                    body = b'{"error":"forbidden"}'; code = 403
            elif self.path.startswith("/leaky"):
                if "session=" in auth:
                    body = b'{"secret":"leaked data"}'; code = 200
                else:
                    body = b'{"error":"forbidden"}'; code = 403
            elif self.path.startswith("/reflect"):
                body = ("echo " + self.path).encode(); code = 200
            else:
                body = b'{"ok":true}'; code = 200
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", ""))
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers(); self.wfile.write(body)
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(ln)
            body = b'{"data":{"__schema":{"queryType":{"name":"Query"}}}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    srv = socketserver.TCPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def run(*args):
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def test_init_and_switch():
    assert run("init", "testprog").exit_code == 0
    assert run("init", "other").exit_code == 0
    assert run("use", "testprog").exit_code == 0


def test_scope_guard():
    run("init", "testprog")
    assert run("scope", "add", "*.example.com", "--kind", "in").exit_code == 0
    assert run("scope", "add", "bad.example.com", "--kind", "out").exit_code == 0
    c = connect()
    assert core.scope_match(c, "testprog", "https://a.example.com/x")[0] is True
    assert core.scope_match(c, "testprog", "https://bad.example.com/x")[0] is False
    assert core.scope_match(c, "testprog", "https://other.com/")[0] is False
    c.close()


def test_scope_import_txt(tmp_path):
    run("init", "testprog")
    f = tmp_path / "s.txt"; f.write_text("alpha.test\nbeta.test\n")
    assert run("scope", "import", str(f)).exit_code == 0
    c = connect()
    assert core.scope_match(c, "testprog", "https://alpha.test/")[0] is True
    c.close()


def test_har_import_and_endpoints(tmp_path, server):
    run("init", "testprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    har = {"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": server + "/private/42", "headers": [{"name": "Cookie", "value": "session=owner"}]},
         "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}], "content": {"text": '{"secret":"owner data"}'}}},
        {"request": {"method": "GET", "url": "https://out-of-scope.test/x", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"text": "nope"}}},
    ]}}
    p = tmp_path / "c.har"; p.write_text(json.dumps(har))
    n, skipped = core.har_import("testprog", str(p), owner="A")
    assert n == 1 and skipped == 1
    eps = core.endpoints("testprog")
    assert any(e["template"] == "/private/{id}" for e in eps)


def test_authz_matrix(server, tmp_path):
    run("init", "authzprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    run("identity", "add", "A", "--header", "Cookie: session=owner")
    run("identity", "add", "B", "--header", "Cookie: session=other")
    har = {"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": server + "/private/42", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"text": '{"secret":"owner data"}'}}}]}}
    p = tmp_path / "a.har"; p.write_text(json.dumps(har))
    core.har_import("authzprog", str(p), owner="A")
    n = core.authz_run("authzprog")
    assert n == 3  # A, B, anonymous
    cands = core.authz_candidates("authzprog")
    assert cands == []  # B gets 403 -> no candidate
    m = core.authz_matrix("authzprog")
    b = next(r for r in m if r["identity"] == "B")
    assert b["status"] == 403 and b["same_as_owner"] == 0


def test_vault_roundtrip():
    from bountyops import core as C
    C.vault_set("unit-test-login", {"email": "x@y.z", "password": "supersecret123"})
    d = C.vault_get("unit-test-login")
    assert d["password"] == "supersecret123"
    names = [r["name"] for r in C.vault_list()]
    assert "unit-test-login" in names
    C.vault_rm("unit-test-login")


def test_hunt_and_jobs(server):
    run("init", "testprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    c = connect()
    c.execute("INSERT INTO endpoints (slug, host, method, template, params, hits) VALUES (?,?,?,?,?,1)", ("testprog", "127.0.0.1", "GET", "/api/files/{id}", "", ))
    c.commit(); c.close()
    assert core.hunt_generate("testprog") >= 1
    hyps = core.hunt_list("testprog")
    assert any(h["kind"] == "IDOR" for h in hyps)
    jid = core.job_add("testprog", "headers", server + "/")
    assert jid
    assert core.job_run_once(verbose=False) == jid
    c = connect(); st = c.execute("SELECT state, result FROM jobs WHERE id=?", (jid,)).fetchone(); c.close()
    assert st["state"] == "done" and "missing" in st["result"]


def test_finding_gate(server):
    run("init", "gateprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    run("identity", "add", "A", "--header", "Cookie: session=owner")
    run("identity", "add", "B", "--header", "Cookie: session=other")
    fid = core.finding_add("gateprog", "Example IDOR", "high", server + "/leaky/1")
    g = core.finding_gate(fid)
    assert g["clear"] is False  # not verified yet
    core.finding_state(fid, "verified")  # state alone must not clear the gate
    assert core.finding_gate(fid)["clear"] is False
    from bountyops.verify import verify_finding
    assert verify_finding(fid)["confirmed"] is True
    c = connect(); c.execute("UPDATE findings SET cvss='5.3' WHERE id=?", (fid,)); c.commit(); c.close()
    g = core.finding_gate(fid)
    assert g["clear"] is True, g["checks"]


def test_ledger():
    run("init", "testprog")
    core.ledger_add("testprog", 500.0, "hackerone", "high", "paid")
    s = core.ledger_summary()
    assert any(r["state"] == "paid" and r["total"] >= 500.0 for r in s)


def test_graphql_module(server):
    run("init", "graphqlprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    jid = core.job_add("graphqlprog", "graphql", server + "/graphql")
    core.job_run_once(verbose=False)
    c = connect(); row = c.execute("SELECT state, result FROM jobs WHERE id=?", (jid,)).fetchone(); c.close()
    assert row["state"] == "done"
    res = json.loads(row["result"])
    assert res["introspection"] is True


def test_chain_builder():
    run("init", "chainprog")
    c = connect()
    for kind, ep in [("OPEN_REDIRECT", "a/open"), ("AUTH", "a/oauth"), ("INFO_LEAK", "a/info"), ("IDOR", "a/files/{id}")]:
        c.execute("INSERT OR IGNORE INTO hypotheses (slug, endpoint, kind, rationale, score, created_at) VALUES (?,?,?,?,?,?)", ("chainprog", ep, kind, "x", 10, "now"))
    c.commit(); c.close()
    chains = core.hunt_chains("chainprog")
    names = [ch["chain"] for ch in chains]
    assert "OPEN_REDIRECT -> AUTH" in names
    assert "INFO_LEAK -> IDOR" in names


def test_scheduler():
    run("init", "schedprog")
    core.schedule_add("schedprog", "bountyops hunt enqueue", 60)
    lst = core.schedule_list()
    assert any(s["command"] == "bountyops hunt enqueue" for s in lst)
    ran = core.schedule_run_due()
    assert "bountyops hunt enqueue" in ran
    ran2 = core.schedule_run_due()  # just ran -> not due
    assert "bountyops hunt enqueue" not in ran2


def test_cvss():
    from bountyops.cvss import band, base_score
    assert base_score("N", "L", "N", "N", "U", "H", "H", "H") == 9.8
    assert base_score("N", "L", "L", "N", "U", "L", "L", "N") < 9.0
    assert band(9.8) == "critical" and band(0) == "none"


def test_schema_and_mcp():
    r = run("schema", "--json")
    import json as _j
    spec = _j.loads(r.output)
    names = [x["command"] for x in spec]
    assert "bountyops authz run" in names and "bountyops mcp" in names
    from bountyops import mcp
    init = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "bountyops"
    tl = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert any(x["name"] == "scope_check" for x in tl["result"]["tools"])
    run("init", "mcpprog"); run("scope", "add", "*.mcp.test", "--kind", "in")
    sc = mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "scope_check", "arguments": {"url": "https://a.mcp.test/x"}}})
    import json as _j2
    assert _j2.loads(sc["result"]["content"][0]["text"])["allowed"] is True


def test_endpoint_diff(tmp_path, server):
    run("init", "diffprog"); run("scope", "add", "127.0.0.1", "--kind", "in")
    def har(path):
        e = {"request": {"method": "GET", "url": server + path, "headers": []},
             "response": {"status": 200, "headers": [], "content": {"text": "ok"}}}
        p = tmp_path / ("h" + str(abs(hash(path))) + ".har")
        p.write_text(json.dumps({"log": {"version": "1.2", "entries": [e]}}))
        return p
    core.har_import("diffprog", str(har("/api/a")), owner="A")
    core.har_import("diffprog", str(har("/api/b")), owner="A")
    d = core.endpoint_diff("diffprog")
    assert any("/api/b" in x for x in d["new"]), d


def test_report_templates():
    run("init", "reportprog")
    fid = core.finding_add("reportprog", "Some bug", "high", "https://x.test/a", "details here")
    for fmt, marker in [("h1", "# Some bug"), ("bc", "## Title"), ("intigriti", "## Summary")]:
        p = core.report_draft(fid, fmt)
        with open(p) as fh:
            assert marker in fh.read()


def test_cookie_jar_parse():
    jar = "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t0\tsession\tabc123\n.example.com\tTRUE\t/\tFALSE\t0\tlang\ten\n"
    hdr = core.parse_cookie_jar(jar)
    assert "session=abc123" in hdr and "lang=en" in hdr


def test_burp_xml_import(tmp_path, server):
    run("init", "burpprog"); run("scope", "add", "127.0.0.1", "--kind", "in")
    import base64
    req = "GET /api/x/1 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: session=owner\r\n\r\n"
    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}"
    xml = f"""<?xml version="1.0"?>
<items><item><url>{server}/api/x/1</url>
<request base64="true">{base64.b64encode(req.encode()).decode()}</request>
<response base64="true">{base64.b64encode(resp.encode()).decode()}</response>
</item></items>"""
    p = tmp_path / "burp.xml"; p.write_text(xml)
    n, skipped = core.import_burp_xml("burpprog", str(p), owner="A")
    assert n == 1 and skipped == 0
    assert any(e["template"] == "/api/x/{id}" for e in core.endpoints("burpprog"))


def test_inbox_scan(tmp_path, server):
    run("init", "inboxprog"); run("scope", "add", "127.0.0.1", "--kind", "in")
    from bountyops.config import home
    inbox = home() / "inbox"; inbox.mkdir(parents=True, exist_ok=True)
    har = {"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": server + "/api/inbox/1", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"text": "ok"}}}]}}
    (inbox / "drop.har").write_text(json.dumps(har))
    res = core.inbox_scan("inboxprog")
    assert res and res[0]["imported"] == 1
    assert not (inbox / "drop.har").exists()  # moved to processed


def test_next_action_and_autopilot(server):
    run("init", "nextprog")
    nx = core.next_action("nextprog")
    assert nx["action"] == "scope import"
    run("scope", "add", "127.0.0.1", "--kind", "in")
    nx = core.next_action("nextprog")
    assert nx["action"] == "capture traffic"
    steps = core.autopilot("nextprog", max_jobs=2)
    assert any(s["step"] == "next" for s in steps)


# ---------------------------------------------------------------- hardening
def test_scope_engine():
    from bountyops.scope import check
    entries = [
        {"pattern": "*.example.com", "kind": "in"},
        {"pattern": "bad.example.com", "kind": "out"},
        {"pattern": "10.0.0.0/8", "kind": "in"},
        {"pattern": "https://api.other.test/v1", "kind": "in"},
    ]
    assert check(entries, "https://a.example.com/x")["verdict"] == "in"
    assert check(entries, "https://example.com/x")["verdict"] == "unlisted"  # apex not covered by wildcard
    assert check(entries, "https://bad.example.com/x")["verdict"] == "out"   # deny always wins
    assert check(entries, "http://10.1.2.3/")["verdict"] == "in"
    assert check(entries, "https://api.other.test/v1/users")["verdict"] == "in"
    assert check(entries, "https://api.other.test/v2/users")["verdict"] == "unlisted"


def test_scope_chokepoint():
    run("init", "guardprog")
    run("scope", "add", "example.com", "--kind", "in")
    with pytest.raises(core.ScopeViolation), core.scope_guard("guardprog"):
        core.http("GET", "http://127.0.0.1:9/")  # must fail before any network call


def test_verify_finding(server):
    run("init", "verifyprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    run("identity", "add", "A", "--header", "Cookie: session=owner")
    run("identity", "add", "B", "--header", "Cookie: session=other")
    from bountyops.verify import verify_finding
    fid = core.finding_add("verifyprog", "Leaky endpoint", "high", server + "/leaky/9")
    ok = verify_finding(fid)
    assert ok["confirmed"] is True and ok["stable"] is True and ok["generic"] is False
    fid2 = core.finding_add("verifyprog", "Properly guarded", "low", server + "/private/9")
    bad = verify_finding(fid2)
    assert bad["confirmed"] is False


def test_importers():
    run("init", "importprog")
    run("scope", "add", "*.example.test", "--kind", "in")
    from bountyops.adapters import import_results, parse_nuclei_jsonl, parse_sarif
    nuclei = "\n".join([
        json.dumps({"template-id": "xss", "matched-at": "https://a.example.test/x", "info": {"name": "XSS", "severity": "high"}}),
        json.dumps({"template-id": "other", "matched-at": "https://evil.test/y", "info": {"name": "Nope", "severity": "low"}}),
    ])
    out = import_results("importprog", parse_nuclei_jsonl(nuclei))
    assert out["imported"] == 1 and out["skipped"] == 1
    sarif = json.dumps({"runs": [{
        "tool": {"driver": {"rules": [{"id": "r1", "shortDescription": {"text": "BOLA"}}]}},
        "results": [{"ruleId": "r1", "level": "error", "message": {"text": "m"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "https://b.example.test/api/1"}}}]}],
    }]})
    out2 = import_results("importprog", parse_sarif(sarif))
    assert out2["imported"] == 1
    assert len(core.findings_list("importprog")) == 2


def test_adapter_registry():
    from bountyops.adapters import ADAPTERS, adapter_list
    assert {"nuclei", "possession"} <= set(ADAPTERS)
    listing = adapter_list()
    assert all(set(r) == {"name", "binary", "installed", "description"} for r in listing)
    run("init", "adapterprog")
    assert "nuclei" in core.load_modules()


def test_hunt_enqueue_uses_captured_origin(server, tmp_path):
    run("init", "enqprog"); run("scope", "add", "127.0.0.1", "--kind", "in")
    har = {"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": server + "/api/orders/7", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"text": "{}"}}}]}}
    p = tmp_path / "e.har"; p.write_text(json.dumps(har))
    core.har_import("enqprog", str(p))
    core.hunt_generate("enqprog")
    assert core.hunt_enqueue("enqprog") >= 1
    payload = json.loads(core.jobs_list("enqprog")[0]["payload"])
    assert payload["url"].startswith(server + "/api/orders/")
    core.worker_loop(once=True, verbose=False)  # drain, the queue is global


def test_gatecrash_parser():
    from bountyops.adapters import parse_gatecrash
    report = json.dumps({
        "schemaVersion": 2, "toolVersion": "0.6.0",
        "run": {"id": "r1", "targetOrigin": "https://app.example.test"},
        "findings": [{"id": "GTC-ABC123", "routeId": "1", "method": "GET", "path": "/api/account/alice",
                      "baseline": "alice", "baselineStatus": 200, "crossings": [], "similarity": 1.0,
                      "exact": True, "confidence": "high", "reason": "bob received alice's response",
                      "evidence": ["alice 200 -> bob 200"]}],
    })
    res = parse_gatecrash(report)
    assert res and res[0]["endpoint"] == "https://app.example.test/api/account/alice"
    assert res[0]["severity"] == "high" and res[0]["detail"]["gatecrash_id"] == "GTC-ABC123"


def test_kai_adapter(tmp_path):
    from bountyops.adapters import import_hypotheses, parse_kai_next
    home = tmp_path / "kai"; prog = home / "acme"; prog.mkdir(parents=True)
    (prog / "next.json").write_text(json.dumps({"program": "acme", "generated": "x", "items": [
        {"target": "https://a.example.test/api/orders/1", "class": "IDOR/BOLA", "score": 90,
         "why": ["object id in path"], "probe": "two accounts"},
        {"target": "https://evil.test/x", "class": "other", "score": 10, "why": [], "probe": ""}]}))
    items = parse_kai_next("", {"home": str(home), "program": "acme"})
    assert len(items) == 2
    run("init", "kaiprog"); run("scope", "add", "*.example.test", "--kind", "in")
    assert import_hypotheses("kaiprog", items) == 1
    assert any(h["kind"] == "IDOR/BOLA" for h in core.hunt_list("kaiprog"))


def test_race_unsafe(server):
    run("init", "raceprog"); run("scope", "add", "127.0.0.1", "--kind", "in")
    jid = core.job_add("raceprog", "race", server + "/reflect?x=1",
                       payload={"unsafe": True, "method": "GET", "count": 4})
    core.job_run_once(verbose=False)
    c = connect(); row = c.execute("SELECT state, result FROM jobs WHERE id=?", (jid,)).fetchone(); c.close()
    assert row["state"] == "done"
    res = json.loads(row["result"])
    assert res["mode"] == "http1-last-byte-sync" and len(res["responses"]) == 4
    assert all(r["status"] == 200 for r in res["responses"])
    jid2 = core.job_add("raceprog", "race", server + "/reflect?x=1",
                        payload={"unsafe": True, "http2": True, "count": 2})
    core.job_run_once(verbose=False)
    c = connect(); row2 = c.execute("SELECT state, result FROM jobs WHERE id=?", (jid2,)).fetchone(); c.close()
    assert row2["state"] == "done" and "skipped" in json.loads(row2["result"])["result"]


def test_adapter_registry_installed():
    from bountyops.adapters import ADAPTERS
    assert {"nuclei", "possession", "gatecrash", "kai"} <= set(ADAPTERS)


def test_worker_concurrency(server):
    run("init", "concprog")
    run("scope", "add", "127.0.0.1", "--kind", "in")
    ids = [core.job_add("concprog", "headers", server + "/") for _ in range(2)]
    core.worker_loop(once=True, concurrency=2, verbose=False)
    c = connect()
    states = [c.execute("SELECT state FROM jobs WHERE id=?", (i,)).fetchone()["state"] for i in ids]
    logged = c.execute("SELECT COUNT(*) FROM request_log WHERE slug='concprog'").fetchone()[0]
    c.close()
    assert states == ["done", "done"]
    assert logged >= 2
