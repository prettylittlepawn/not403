"""BountyOps domain engine."""
import csv
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from cryptography.fernet import Fernet

from . import scope as scope_engine
from .config import home, modules_dir, vault_key_path
from .db import connect, now, rows


# ------------------------------------------------------------------ helpers
def _slug_required(slug):
    if not slug:
        raise SystemExit("no active workspace - run: bountyops init <program>")


def scope_match(c, slug, url):
    entries = rows(c, "SELECT pattern, kind FROM scope WHERE slug=?", (slug,))
    return scope_engine.allowed(entries, url)


_SCOPE_CTX = threading.local()
_RATE_LOCK = threading.Lock()
_RATE_LAST = {}


class ScopeViolation(RuntimeError):
    """Raised when a request would leave the program's scope."""


def _scope_ctx():
    return getattr(_SCOPE_CTX, "ctx", None)


def scope_entries(slug):
    c = connect()
    e = rows(c, "SELECT pattern, kind FROM scope WHERE slug=?", (slug,))
    c.close()
    return e


def scope_verdict(slug, url):
    return scope_engine.check(scope_entries(slug), url)


@contextmanager
def scope_guard(slug, allow_out_of_scope=False, rate_limit=None):
    """Enforce scope + rate limit for every http() call inside the block."""
    prev = _scope_ctx()
    rl = rate_limit
    if rl is None:
        rl = setting_get(slug, "rate_limit", 5) if slug else 5
    _SCOPE_CTX.ctx = {
        "slug": slug,
        "allow": allow_out_of_scope,
        "entries": scope_entries(slug) if slug else [],
        "rate": float(rl or 0),
    }
    try:
        yield
    finally:
        _SCOPE_CTX.ctx = prev


def _guard_for(slug):
    ctx = _scope_ctx()
    if ctx and ctx["slug"] == slug:
        return nullcontext()
    return scope_guard(slug)


def _enforce_scope(url):
    ctx = _scope_ctx()
    if not ctx or not ctx["slug"] or ctx["allow"]:
        return
    r = scope_engine.check(ctx["entries"], url)
    if not r["allowed"]:
        raise ScopeViolation(f"{r['verdict']}: {r['reason']} - {url}")


def _throttle(url):
    ctx = _scope_ctx()
    rate = ctx["rate"] if ctx else 0
    if not rate or rate <= 0:
        return
    host = urlparse(url).hostname or ""
    with _RATE_LOCK:
        now = time.monotonic()
        nxt = _RATE_LAST.get(host, 0)
        wait = nxt - now
        _RATE_LAST[host] = max(now, nxt) + 1.0 / rate
    if wait > 0:
        time.sleep(wait)


def _log_request(method, url, status, length, error=None):
    ctx = _scope_ctx()
    if not ctx or not ctx["slug"]:
        return
    try:
        c = connect()
        c.execute("INSERT INTO request_log (slug, method, url, status, length, error, created_at) VALUES (?,?,?,?,?,?,?)",
                  (ctx["slug"], method, url, status, length, error, now()))
        c.commit(); c.close()
    except Exception:
        pass


def http(method, url, headers=None, body=None, follow=False, timeout=25):
    _enforce_scope(url)
    _throttle(url)
    with tempfile.NamedTemporaryFile(delete=False) as hf:
        hpath = hf.name
    with tempfile.NamedTemporaryFile(delete=False) as bf:
        bpath = bf.name
    try:
        cmd = ["curl", "-sS", "--max-time", str(timeout), "-X", method, "-D", hpath, "-o", bpath, url]
        if follow: cmd.insert(2, "-L")
        for k, v in (headers or {}).items(): cmd += ["-H", f"{k}: {v}"]
        if body is not None: cmd += ["-d", body]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        try: rb = Path(bpath).read_text(encoding="utf-8", errors="replace")
        except Exception: rb = ""
        status, rh = 0, {}
        try:
            for line in Path(hpath).read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("HTTP/"):
                    p = line.split(" "); status = int(p[1]) if len(p) > 1 else 0; rh = {}
                elif ": " in line:
                    k, v = line.split(": ", 1); rh[k.lower()] = v.strip()
        except Exception: pass
        _log_request(method, url, status, len(rb), (proc.stderr or "").strip()[:300] or None)
        return {"status": status, "headers": rh, "body": rb}
    finally:
        for p in (hpath, bpath):
            try: os.unlink(p)
            except OSError: pass


def norm_template(path):
    out = []
    for s in [x for x in path.split("/") if x]:
        if re.fullmatch(r"[0-9a-fA-F-]{8,}", s) or re.fullmatch(r"\d+", s) or (re.fullmatch(r"[A-Za-z0-9_-]{10,}", s) and any(ch.isdigit() for ch in s)):
            out.append("{id}")
        else:
            out.append(s)
    return "/" + "/".join(out)


# ------------------------------------------------------------------ workspace
def init_workspace(slug, name=None, platform=None):
    c = connect()
    c.execute("INSERT OR IGNORE INTO workspaces (slug, name, platform, created_at) VALUES (?,?,?,?)", (slug, name or slug, platform, now()))
    c.commit(); c.close()


def list_workspaces():
    c = connect(); r = rows(c, "SELECT slug, name, platform, created_at, (SELECT COUNT(*) FROM scope s WHERE s.slug=w.slug) scopes, (SELECT COUNT(*) FROM findings f WHERE f.slug=w.slug) findings FROM workspaces w ORDER BY slug"); c.close()
    return r


# ------------------------------------------------------------------ scope
def scope_add(slug, patterns, kind="in", asset_type=None, notes=None):
    c = connect()
    for p in patterns:
        c.execute("INSERT OR REPLACE INTO scope (slug, pattern, kind, asset_type, notes) VALUES (?,?,?,?,?)", (slug, p, kind, asset_type, notes))
    c.commit(); c.close()


def scope_import(slug, path, kind="in"):
    """Import scope from HackerOne CSV, advanced-scope JSON, or a TXT list."""
    p = Path(path); n = 0
    if not p.exists():
        raise SystemExit(f"no such file: {path}")
    text = p.read_text(errors="replace")
    pats = []
    if p.suffix.lower() == ".csv":
        for row in csv.DictReader(text.splitlines()):
            ident = (row.get("identifier") or "").strip()
            if not ident: continue
            host = ident.split("/")[0].split(":")[0].strip().lower()
            if host.startswith("http"): host = urlparse(ident).hostname or host
            if host and " " not in host: pats.append((host, row.get("asset_type")))
    elif p.suffix.lower() == ".json":
        d = json.loads(text)
        include = d.get("target", {}).get("scope", {}).get("include", []) if isinstance(d, dict) else []
        exclude = d.get("target", {}).get("scope", {}).get("exclude", []) if isinstance(d, dict) else []
        for e in include:
            h = (e.get("host") or "").replace("\\\\", "")
            if h: pats.append((h, e.get("protocol")))
        for e in exclude:
            h = (e.get("host") or "").replace("\\\\", "")
            if h: scope_add(slug, [h], "out")
    else:
        for line in text.splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"): pats.append((line, None))
    for host, atype in pats:
        scope_add(slug, [host], kind, atype)
        n += 1
    return n


def scope_list(slug):
    c = connect(); r = rows(c, "SELECT pattern, kind, asset_type, notes FROM scope WHERE slug=? ORDER BY kind, pattern", (slug,)); c.close()
    return r


# ------------------------------------------------------------------ identities
def identity_add(slug, name, headers):
    c = connect()
    c.execute("INSERT OR REPLACE INTO identities (slug, name, headers, created_at) VALUES (?,?,?,?)", (slug, name, json.dumps(headers), now()))
    c.commit(); c.close()


def identities(slug):
    c = connect(); r = rows(c, "SELECT name, headers, created_at FROM identities WHERE slug=? ORDER BY name", (slug,)); c.close()
    for x in r: x["headers"] = json.loads(x["headers"])
    return r


# ------------------------------------------------------------------ vault
def _cipher():
    """Vault cipher: passphrase-derived key if BOUNTOPS_VAULT_PASSPHRASE is set, else key file."""
    passphrase = os.environ.get("BOUNTOPS_VAULT_PASSPHRASE")
    if passphrase:
        import base64
        import hashlib
        salt_path = home() / "vault.salt"
        if not salt_path.exists():
            salt_path.write_bytes(os.urandom(16)); os.chmod(salt_path, 0o600)
        salt = salt_path.read_bytes()
        key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return Fernet(base64.urlsafe_b64encode(key))
    kp = vault_key_path()
    if not kp.exists():
        k = Fernet.generate_key(); kp.write_bytes(k); os.chmod(kp, 0o600)
    return Fernet(kp.read_bytes())


def vault_set(name, data):
    c = connect(); blob = _cipher().encrypt(json.dumps(data).encode())
    c.execute("INSERT OR REPLACE INTO vault (name, blob, updated_at) VALUES (?,?,?)", (name, blob, now()))
    c.commit(); c.close()


def vault_get(name):
    c = connect(); r = c.execute("SELECT blob FROM vault WHERE name=?", (name,)).fetchone(); c.close()
    return json.loads(_cipher().decrypt(r["blob"])) if r else None


def vault_list():
    c = connect(); r = rows(c, "SELECT name, updated_at FROM vault ORDER BY name"); c.close(); return r


def vault_rm(name):
    c = connect(); c.execute("DELETE FROM vault WHERE name=?", (name,)); c.commit(); c.close()


# ------------------------------------------------------------------ profiles
def profile_add(platform, username, email=None, password=None, totp=None, notes=None):
    """Save a hunter profile; password/totp go to the vault under <platform>:<username>."""
    platform = platform.strip().lower()
    vk = f"{platform}:{username}"
    if password or totp:
        data = vault_get(vk) or {}
        if password: data["password"] = password
        if totp: data["totp"] = totp
        vault_set(vk, data)
    c = connect()
    c.execute("INSERT OR REPLACE INTO profiles (platform, username, email, vault_key, has_totp, notes, created_at) VALUES (?,?,?,?,?,?,?)",
              (platform, username, email, vk, 1 if totp else 0, notes, now()))
    c.commit(); c.close()
    return vk


def profile_list():
    c = connect()
    r = rows(c, "SELECT platform, username, email, vault_key, has_totp, created_at FROM profiles ORDER BY platform, username")
    c.close()
    for x in r:
        x["has_password"] = bool((vault_get(x["vault_key"]) or {}).get("password"))
    return r


def profile_remove(platform, username):
    platform = platform.strip().lower()
    vault_rm(f"{platform}:{username}")
    c = connect()
    c.execute("DELETE FROM profiles WHERE platform=? AND username=?", (platform, username))
    c.commit(); c.close()


def profile_get(platform, username):
    platform = platform.strip().lower()
    c = connect()
    r = c.execute("SELECT * FROM profiles WHERE platform=? AND username=?", (platform, username)).fetchone()
    c.close()
    if not r:
        return None
    out = dict(r)
    out["secrets"] = vault_get(out["vault_key"]) or {}
    return out


# ------------------------------------------------------------------ HAR
def har_import(slug, har_file, owner=None):
    c = connect()
    if owner:
        c.execute("UPDATE workspaces SET notes=? WHERE slug=?", (json.dumps({"owner_identity": owner}), slug)); c.commit()
    data = json.loads(Path(har_file).read_text())
    n = skipped = 0
    for e in data.get("log", {}).get("entries", []):
        rq, rs = e.get("request", {}), e.get("response", {})
        ok, _ = scope_match(c, slug, rq.get("url", ""))
        if not ok: skipped += 1; continue
        hdrs = {h.get("name"): h.get("value") for h in rq.get("headers", [])}
        body = (rs.get("content") or {}).get("text") or ""
        c.execute("INSERT INTO requests (slug, method, url, status, req_headers, req_body, resp_headers, resp_body, captured_at, source) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (slug, rq.get("method"), rq.get("url"), rs.get("status", 0), json.dumps(hdrs), (rq.get("postData") or {}).get("text"),
                   json.dumps({h.get("name"): h.get("value") for h in rs.get("headers", [])}), body, now(), "har"))
        u = urlparse(rq.get("url", ""))
        c.execute("INSERT INTO endpoints (slug, host, method, template, params, hits) VALUES (?,?,?,?,?,1) ON CONFLICT(slug,host,method,template) DO UPDATE SET hits=hits+1",
                  (slug, u.hostname, rq.get("method"), norm_template(u.path), ",".join(k for k, _ in parse_qsl(u.query))))
        n += 1
    _snapshot(c, slug)
    c.commit(); c.close()
    return n, skipped


def _snapshot(c, slug):
    cap = c.execute("INSERT INTO captures (slug, imported_at) VALUES (?,?)", (slug, now()))
    cap_id = cap.lastrowid
    for e in c.execute("SELECT host, method, template, params FROM endpoints WHERE slug=?", (slug,)).fetchall():
        c.execute("INSERT INTO endpoint_snapshots (capture_id, slug, host, method, template, params) VALUES (?,?,?,?,?,?)",
                  (cap_id, slug, e["host"], e["method"], e["template"], e["params"]))
    return cap_id

def endpoint_diff(slug):
    c = connect()
    caps = [r["id"] for r in c.execute("SELECT id FROM captures WHERE slug=? ORDER BY id DESC LIMIT 2", (slug,))]
    if len(caps) < 2:
        c.close(); return {"error": "need at least 2 captures"}
    new, old = caps[0], caps[1]
    cur = {(r["host"], r["method"], r["template"]): r["params"] for r in c.execute("SELECT host, method, template, params FROM endpoint_snapshots WHERE capture_id=?", (new,))}
    prev = {(r["host"], r["method"], r["template"]): r["params"] for r in c.execute("SELECT host, method, template, params FROM endpoint_snapshots WHERE capture_id=?", (old,))}
    c.close()
    return {"new": sorted(" ".join(k) for k in set(cur) - set(prev)),
            "removed": sorted(" ".join(k) for k in set(prev) - set(cur)),
            "param_changed": sorted(" ".join(k) for k in set(cur) & set(prev) if cur[k] != prev[k])}

def endpoints(slug):
    c = connect(); r = rows(c, "SELECT host, method, template, params, hits FROM endpoints WHERE slug=? ORDER BY host, template", (slug,)); c.close(); return r


def requests_list(slug, limit=50):
    c = connect(); r = rows(c, "SELECT id, method, url, status, captured_at FROM requests WHERE slug=? ORDER BY id DESC LIMIT ?", (slug, limit)); c.close(); return r


# ------------------------------------------------------------------ response matching
VOLATILE_KEY = re.compile(r"(csrf|token|nonce|timestamp|time|date|request|trace|span|session|expires|etag|hash|signature|idempotency)", re.IGNORECASE)

def normalize_body(body):
    """Drop volatile fields so two responses with the same data compare equal."""
    if not body:
        return ""
    try:
        data = json.loads(body)
    except Exception:
        s = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<uuid>", body)
        s = re.sub(r"\d{10,}", "<num>", s)
        s = re.sub(r"\d{4}-\d{2}-\d{2}[T ][0-9:.]+Z?", "<ts>", s)
        return s
    def scrub(x):
        if isinstance(x, dict):
            return {k: ("<vol>" if VOLATILE_KEY.search(k) else scrub(v)) for k, v in sorted(x.items())}
        if isinstance(x, list):
            return [scrub(v) for v in x]
        return x
    return json.dumps(scrub(data), sort_keys=True)

def similarity(a, b):
    import difflib
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


# ------------------------------------------------------------------ authz
def owner_identity(slug):
    c = connect(); r = c.execute("SELECT notes FROM workspaces WHERE slug=?", (slug,)).fetchone(); c.close()
    try: return json.loads(r["notes"]).get("owner_identity") if r and r["notes"] else None
    except Exception: return None


def classify_match(owner_status, owner_body, status, body):
    """exact | similar | denied | different + same flag."""
    if status == owner_status and owner_status == 200 and (body or "") == (owner_body or ""):
        return "exact", 1
    if status == owner_status and owner_status == 200 and similarity(normalize_body(body), normalize_body(owner_body)) >= 0.9:
        return "similar", 1
    if status in (401, 403, 404) and owner_status == 200:
        return "denied", 0
    return "different", 0


def setting_get(slug, key, default=None):
    """Per-program setting (bo_config), falling back to a default."""
    c = connect()
    row = c.execute("SELECT value FROM bo_config WHERE slug=? AND key=?", (slug, key)).fetchone()
    c.close()
    return row["value"] if row else default


def setting_set(slug, key, value):
    c = connect()
    c.execute("INSERT OR REPLACE INTO bo_config (slug, key, value) VALUES (?,?,?)", (slug, key, str(value)))
    c.commit(); c.close()


def setting_list(slug):
    c = connect()
    r = rows(c, "SELECT key, value FROM bo_config WHERE slug=? ORDER BY key", (slug,))
    c.close(); return r


class CDP:
    """Tiny Chrome DevTools Protocol client for browser-context work."""
    def __init__(self):
        import websocket as wsc

        from .config import cdp_url
        tabs = json.load(urllib.request.urlopen(cdp_url() + "/json", timeout=10))
        tab = next(t for t in tabs if t.get("type") == "page")
        self.ws = wsc.create_connection(tab["webSocketDebuggerUrl"], timeout=60)
        self.n = 0

    def call(self, method, params=None):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params or {}}))
        while True:
            r = json.loads(self.ws.recv())
            if r.get("id") == self.n:
                return r

    def eval(self, expr):
        r = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
        return r.get("result", {}).get("result", {}).get("value")

    def close(self):
        try: self.ws.close()
        except Exception: pass


def authz_run_browser(slug, limit=50, progress=None):
    """Replay captured GETs as every identity using the real browser (WAF-safe)."""
    with _guard_for(slug):
        return _authz_run_browser(slug, limit, progress)


def _authz_run_browser(slug, limit=50, progress=None):
    import time as _t
    c = connect()
    ids = identities(slug)
    reqs = rows(c, "SELECT * FROM requests WHERE slug=? AND method='GET' ORDER BY id DESC LIMIT ?", (slug, limit))
    if not reqs:
        c.close(); return 0
    first = urlparse(reqs[0]["url"])
    host, scheme = first.hostname, first.scheme or "https"
    origin = f"{scheme}://{first.netloc}"  # keep port for the page origin
    cookie_origin = f"{scheme}://{host}"
    cdp = CDP()
    n = 0
    try:
        cdp.call("Network.enable"); cdp.call("Page.enable")
        cdp.call("Page.navigate", {"url": origin + "/"})
        _t.sleep(4)
        snap = cdp.call("Network.getCookies", {"urls": [cookie_origin]}).get("result", {}).get("cookies", [])
        for ident, hdr in [("anonymous", {})] + [(i["name"], i["headers"]) for i in ids]:
            for ck in snap:
                cdp.call("Network.deleteCookies", {"name": ck["name"], "domain": ck["domain"], "path": ck["path"]})
            for pair in (hdr.get("Cookie") or "").split(";"):
                if "=" in pair:
                    k, v = pair.strip().split("=", 1)
                    cdp.call("Network.setCookie", {"name": k, "value": v, "url": cookie_origin})
            for rq in reqs:
                _enforce_scope(rq["url"])
                _throttle(rq["url"])
                expr = ("(async()=>{try{const x=await fetch(" + json.dumps(rq["url"]) + ",{credentials:'include'});"
                        "const t=await x.text();return JSON.stringify({s:x.status,b:t.slice(0,200000)});}"
                        "catch(e){return JSON.stringify({e:String(e)});}})()")
                raw = cdp.eval(expr)
                try: data = json.loads(raw)
                except Exception: data = {"e": str(raw)[:120]}
                status, body = data.get("s", 0), data.get("b", "")
                mt, same = classify_match(rq["status"], rq["resp_body"], status, body)
                c.execute("INSERT INTO authz_results (slug, endpoint, identity, status, same_as_owner, response_hash, created_at, match_type) VALUES (?,?,?,?,?,?,?,?)",
                          (slug, rq["url"], ident, status, same, hashlib.sha256((body or "").encode()).hexdigest()[:16], now(), mt))
                n += 1
                if progress: progress()
        # restore the original cookie jar exactly (drop anything the replay added)
        keep = {(ck["name"], ck["domain"], ck["path"]) for ck in snap}
        now_cookies = cdp.call("Network.getCookies", {"urls": [cookie_origin]}).get("result", {}).get("cookies", [])
        for ck in now_cookies:
            if (ck["name"], ck["domain"], ck["path"]) not in keep:
                cdp.call("Network.deleteCookies", {"name": ck["name"], "domain": ck["domain"], "path": ck["path"]})
        for ck in snap:
            cdp.call("Network.setCookie", {"name": ck["name"], "value": ck["value"], "domain": ck["domain"], "path": ck["path"],
                                           "secure": bool(ck.get("secure")), "httpOnly": bool(ck.get("httpOnly"))})
    finally:
        cdp.close()
    c.commit(); c.close()
    return n


def authz_run(slug, limit=100, unsafe=False, progress=None):
    with _guard_for(slug):
        return _authz_run(slug, limit, unsafe, progress)


def _authz_run(slug, limit=100, unsafe=False, progress=None):
    c = connect()
    ids = identities(slug)
    methods = ("GET", "POST", "PUT", "PATCH", "DELETE") if unsafe else ("GET",)
    reqs = rows(c, f"SELECT * FROM requests WHERE slug=? AND method IN ({','.join(['?']*len(methods))}) ORDER BY id DESC LIMIT ?", (slug, *methods, limit))
    n = 0
    for rq in reqs:
        for ident, hdr in [("anonymous", {})] + [(i["name"], i["headers"]) for i in ids]:
            h = {"User-Agent": "bountyops"}; h.update(hdr)
            r = http(rq["method"], rq["url"], h)
            bh = hashlib.sha256((r["body"] or "").encode()).hexdigest()[:16]
            mt, same = classify_match(rq["status"], rq["resp_body"], r["status"], r["body"])
            c.execute("INSERT INTO authz_results (slug, endpoint, identity, status, same_as_owner, response_hash, created_at, match_type) VALUES (?,?,?,?,?,?,?,?)",
                      (slug, rq["url"], ident, r["status"], same, bh, now(), mt))
            n += 1
        if progress: progress()
    c.commit(); c.close()
    return n


def authz_matrix(slug):
    c = connect(); r = rows(c, "SELECT endpoint, identity, status, same_as_owner FROM authz_results WHERE slug=? ORDER BY endpoint, id", (slug,)); c.close(); return r


def authz_candidates(slug):
    own = owner_identity(slug)
    c = connect()
    r = rows(c, "SELECT endpoint, identity, status, created_at FROM authz_results WHERE slug=? AND same_as_owner=1 AND identity!='anonymous' AND identity IS NOT ? ORDER BY id DESC", (slug, own))
    c.close(); return r


# ------------------------------------------------------------------ hunt
RULES = [
  (r"\{id\}", "IDOR", "endpoint takes an object id - replay cross-identity", 30),
  (r"/(admin|internal|staff|manage)/", "BFLA", "admin-ish path - try as low-priv user", 35),
  (r"/(debug|test|staging|dev)", "INFO_LEAK", "debug/test path exposed", 20),
  (r"/(upload|file|attachment|document)s?(/|$)", "FILE", "file handling - type/path/authz", 25),
  (r"(redirect|return|next|url|dest|continue|callback)=", "OPEN_REDIRECT", "redirect-style param", 25),
  (r"graphql", "GRAPHQL", "GraphQL - introspection + node id IDOR", 35),
  (r"/(pay|payment|refund|wallet|balance|transfer|order|invoice|billing|credit)", "BUSINESS_LOGIC", "money flow - races, state machine", 40),
  (r"/(invite|share|member|role|permission|team)s?(/|$)", "PRIVESC", "sharing/membership - role changes", 35),
  (r"(token|key|secret|password|session|otp)", "SECRETS", "secret-like param - leakage/reuse", 30),
  (r"/(oauth|authorize|callback|sso|saml)", "AUTH", "auth flow - redirect_uri, state, code replay", 35),
  (r"\?[^=]+=", "REFLECTION", "query params - reflection/XSS/pollution", 15),
]


def hunt_generate(slug):
    c = connect(); added = 0
    for ep in rows(c, "SELECT host, method, template FROM endpoints WHERE slug=?", (slug,)):
        full = (ep["host"] or "") + (ep["template"] or "")
        for pat, kind, why, score in RULES:
            if re.search(pat, full, re.IGNORECASE):
                try:
                    c.execute("INSERT INTO hypotheses (slug, endpoint, kind, rationale, score, created_at) VALUES (?,?,?,?,?,?)", (slug, full, kind, why, score, now())); added += 1
                except Exception: pass
    c.commit(); c.close(); return added


def hunt_list(slug):
    c = connect(); r = rows(c, "SELECT score, kind, endpoint, rationale, state FROM hypotheses WHERE slug=? ORDER BY score DESC, id", (slug,)); c.close(); return r


JOB_FOR = {"IDOR": "authz", "BFLA": "authz", "PRIVESC": "authz", "REFLECTION": "reflection", "OPEN_REDIRECT": "open_redirect", "INFO_LEAK": "sensitive", "FILE": "sensitive"}


def hunt_enqueue(slug, max_jobs=20):
    c = connect(); n = 0
    for h in rows(c, "SELECT endpoint, kind FROM hypotheses WHERE slug=? AND state='open' ORDER BY score DESC", (slug,)):
        job = JOB_FOR.get(h["kind"])
        if not job: continue
        ep = h["endpoint"]
        if ep.startswith("http"):
            target = ep.split("{id}")[0]
        else:
            host = ep.split("/", 1)[0].split(":")[0]
            row = c.execute("SELECT url FROM requests WHERE slug=? AND url LIKE ? ORDER BY id DESC LIMIT 1", (slug, f"%{host}%")).fetchone()
            rest = ep.split("/", 1)[1] if "/" in ep else ""
            if row:
                u = urlparse(row["url"])
                target = (f"{u.scheme}://{u.netloc}/" + rest).split("{id}")[0]
            else:
                target = ("https://" + ep).split("{id}")[0]
        dupe = c.execute("SELECT 1 FROM jobs WHERE slug=? AND kind=? AND payload LIKE ? AND (state IN ('queued','running') OR updated_at >= datetime('now','-1 day')) LIMIT 1",
                         (slug, job, '%' + target.split("?")[0] + '%')).fetchone()
        if dupe:
            continue
        c.execute("INSERT INTO jobs (slug, kind, payload, created_at, updated_at) VALUES (?,?,?,?,?)", (slug, job, json.dumps({"url": target}), now(), now()))
        n += 1
        if n >= max_jobs: break
    c.commit(); c.close(); return n


# ------------------------------------------------------------------ evidence
def evidence_dir():
    d = home() / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    return d

def save_evidence(c, slug, kind, payload, result, finding_id=None):
    p = evidence_dir() / f"{slug}-{kind}-{int(time.time())}.json"
    p.write_text(json.dumps({"slug": slug, "kind": kind, "payload": payload, "result": result}, indent=1))
    summary = ""
    try:
        if isinstance(result, dict):
            summary = result.get("url") or result.get("host") or json.dumps(result)[:80]
    except Exception:
        pass
    c.execute("INSERT INTO evidence (slug, finding_id, kind, path, summary, created_at) VALUES (?,?,?,?,?,?)",
              (slug, finding_id, kind, str(p), summary, now()))
    c.commit()

def evidence_list(slug=None):
    c = connect()
    r = rows(c, "SELECT id, slug, kind, summary, path, created_at FROM evidence" + (" WHERE slug=?" if slug else "") + " ORDER BY id DESC LIMIT 100", (slug,) if slug else ())
    c.close(); return r


# ------------------------------------------------------------------ jobs
def job_add(slug, kind, url="", payload=None):
    c = connect()
    p = dict(payload or {})
    if url and "url" not in p:
        p["url"] = url
    c.execute("INSERT INTO jobs (slug, kind, payload, created_at, updated_at) VALUES (?,?,?,?,?)", (slug, kind, json.dumps(p), now(), now()))
    c.commit(); jid = c.execute("SELECT last_insert_rowid()").fetchone()[0]; c.close(); return jid


def jobs_list(slug=None, limit=50):
    c = connect()
    if slug: r = rows(c, "SELECT id, slug, kind, payload, state, attempts, last_error FROM jobs WHERE slug=? ORDER BY id DESC LIMIT ?", (slug, limit))
    else: r = rows(c, "SELECT id, slug, kind, payload, state, attempts, last_error FROM jobs ORDER BY id DESC LIMIT ?", (limit,))
    c.close(); return r


# built-in check modules
def mod_headers(job):
    url = job["payload"].get("url"); r = http("GET", url); h = r["headers"]
    must = ["content-security-policy", "x-frame-options", "strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy"]
    return {"url": url, "status": r["status"], "missing": [m for m in must if m not in h], "server": h.get("server"), "powered": h.get("x-powered-by")}


def mod_cors(job):
    url = job["payload"].get("url"); origin = job["payload"].get("origin", "https://evil.example")
    r = http("GET", url, {"Origin": origin}); h = r["headers"]
    acao, acac = h.get("access-control-allow-origin"), h.get("access-control-allow-credentials")
    return {"url": url, "status": r["status"], "acao": acao, "acac": acac, "reflected": bool(acao and acao == origin), "vulnerable": bool(acao and acao in (origin, "*") and (acac or "").lower() == "true")}


def mod_open_redirect(job):
    url = job["payload"].get("url"); evil = "https://evil.example"
    sep = "&" if "?" in url else "?"
    res = []
    for param in ["next", "redirect", "redirect_uri", "url", "return", "returnTo", "continue", "dest"]:
        test = url + sep + param + "=" + evil.replace(":", "%3A").replace("/", "%2F")
        r = http("GET", test); loc = r["headers"].get("location", "")
        res.append({"param": param, "status": r["status"], "location": loc[:120], "redirects": "evil.example" in loc})
    return {"url": url, "results": res, "vulnerable": any(x["redirects"] for x in res)}


def mod_sensitive(job):
    url = job["payload"].get("url", "").rstrip("/")
    paths = ["/.git/config", "/.env", "/robots.txt", "/.well-known/security.txt", "/server-status", "/actuator/env", "/api/swagger.json", "/graphql"]
    return {"host": url, "results": [{"path": p, "status": (r := http("GET", url + p))["status"], "len": len(r["body"] or ""), "head": (r["body"] or "")[:100].replace("\n", " ")} for p in paths]}


def mod_reflection(job):
    url = job["payload"].get("url"); marker = "h1xqz7mq"
    u = urlparse(url); qs = parse_qsl(u.query)
    if not qs: return {"url": url, "note": "no query params"}
    out = []
    for k, v in qs:
        nq = [(kk, marker + v if kk == k else vv) for kk, vv in qs]
        r = http("GET", urlunparse(u._replace(query=urlencode(nq))))
        out.append({"param": k, "status": r["status"], "reflected": marker in (r["body"] or "")})
    return {"url": url, "params": out, "candidate": any(x["reflected"] for x in out)}


def mod_authz(job):
    slug = job["slug"]
    n = authz_run(slug)
    cands = authz_candidates(slug)
    return {"replayed": n, "candidates": len(cands)}


BUILTIN_MODULES = {"headers": mod_headers, "cors": mod_cors, "open_redirect": mod_open_redirect,
                   "sensitive": mod_sensitive, "reflection": mod_reflection, "authz": mod_authz}


def load_modules():
    mods = dict(BUILTIN_MODULES)
    try:
        from .adapters import ADAPTERS, run_adapter
        for name in ADAPTERS:
            mods[name] = run_adapter
    except Exception:
        pass
    try:
        from importlib.metadata import entry_points
        for ep in entry_points(group="bountyops.modules"):
            try: mods[ep.name] = ep.load()
            except Exception: pass
    except Exception: pass
    for f in modules_dir().glob("*.py"):
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("bo_mod_" + f.stem, f)
            m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
            if hasattr(m, "run"): mods[f.stem] = m.run
        except Exception: pass
    return mods


def job_run_once(verbose=True):
    c = connect()
    c.execute("BEGIN IMMEDIATE")  # claim atomically so concurrent workers never take the same job
    row = c.execute("SELECT * FROM jobs WHERE state='queued' AND (next_run_at IS NULL OR next_run_at<=?) ORDER BY id LIMIT 1", (now(),)).fetchone()
    if not row:
        c.rollback(); c.close(); return None
    job = dict(row); job["payload"] = json.loads(job["payload"] or "{}")
    c.execute("UPDATE jobs SET state='running', attempts=attempts+1, updated_at=? WHERE id=?", (now(), job["id"])); c.commit()
    mods = load_modules()
    fn = mods.get(job["kind"])
    try:
        if not fn: raise ValueError("unknown module: " + job["kind"])
        with scope_guard(job["slug"], allow_out_of_scope=bool(job["payload"].get("allow_out_of_scope"))):
            result = fn(job)
        c.execute("UPDATE jobs SET state='done', result=?, updated_at=? WHERE id=?", (json.dumps(result)[:4000], now(), job["id"]))
        c.commit()
        save_evidence(c, job["slug"], job["kind"], job["payload"], result)
        if verbose: print(f"[done] #{job['id']} {job['kind']} {job['payload'].get('url','')}")
    except Exception as e:
        att = job["attempts"] + 1
        state = "failed" if att >= job["max_attempts"] else "queued"
        nxt = datetime.fromtimestamp(time.time() + min(300, 30 * att), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        c.execute("UPDATE jobs SET state=?, last_error=?, next_run_at=?, updated_at=? WHERE id=?", (state, str(e)[:300], nxt, now(), job["id"])); c.commit()
        if verbose: print(f"[fail] #{job['id']} {job['kind']}: {e}")
    c.close(); return job["id"]


def worker_loop(once=False, sleep=5, verbose=True, concurrency=1):
    if concurrency > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            while True:
                results = [f.result() for f in [ex.submit(job_run_once, verbose) for _ in range(concurrency)]]
                if once or all(r is None for r in results): return
        return
    while True:
        jid = job_run_once(verbose)
        if once: return
        if jid is None: time.sleep(sleep)


# ------------------------------------------------------------------ findings
def finding_add(slug, title, severity="medium", endpoint=None, notes=None):
    c = connect(); c.execute("INSERT INTO findings (slug, title, severity, endpoint, created_at, notes) VALUES (?,?,?,?,?,?)", (slug, title, severity, endpoint, now(), notes))
    c.commit(); fid = c.execute("SELECT last_insert_rowid()").fetchone()[0]; c.close(); return fid


def findings_list(slug):
    c = connect(); r = rows(c, "SELECT id, title, severity, state, verified, endpoint, created_at FROM findings WHERE slug=? ORDER BY id DESC", (slug,)); c.close(); return r


def finding_state(fid, state):
    c = connect(); c.execute("UPDATE findings SET state=? WHERE id=?", (state, fid)); c.commit(); c.close()


def latest_verification(fid):
    c = connect()
    r = c.execute("SELECT * FROM verifications WHERE finding_id=? ORDER BY id DESC LIMIT 1", (fid,)).fetchone()
    c.close()
    return dict(r) if r else None


def finding_gate(fid):
    c = connect()
    f = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not f:
        c.close(); return None
    f = dict(f)
    n_evidence = c.execute("SELECT COUNT(*) FROM evidence WHERE finding_id=?", (fid,)).fetchone()[0]
    dupe = c.execute("SELECT COUNT(*) FROM findings WHERE slug=? AND id!=? AND lower(COALESCE(endpoint,''))=lower(COALESCE(?,'')) AND lower(title)=lower(?)",
                     (f["slug"], fid, f["endpoint"] or "", f["title"] or "")).fetchone()[0]
    scope_ok = True
    if f["endpoint"]:
        entries = rows(c, "SELECT pattern, kind FROM scope WHERE slug=?", (f["slug"],))
        scope_ok = scope_engine.check(entries, f["endpoint"])["allowed"]
    c.close()
    v = latest_verification(fid)
    verified = bool(v and v["verdict"] == "confirmed")
    checks = [
        ("endpoint in scope", scope_ok),
        ("reproduction evidence attached", n_evidence > 0 or v is not None),
        ("verified cross-identity", verified),
        ("reproducible (stable runs)", bool(v and (v["runs"] or 0) >= 2 and v["stable"])),
        ("not a generic response", bool(v and not v["generic"])),
        ("CVSS scored", bool(f["cvss"])),
        ("no duplicate finding", dupe == 0),
        ("one bug per report", True),
    ]
    return {"finding": f, "checks": checks, "clear": all(ok for _, ok in checks), "verification": v}


# ------------------------------------------------------------------ report
H1_TMPL = """# {title}

**Severity:** {severity}  |  **Asset:** {endpoint}

## Summary
{summary}

## Steps to reproduce
1. {step1}

## Impact
{impact}

## Supporting material
- Endpoint: {endpoint}
"""


BC_TMPL = """## Title
{title}

## Severity / VRT
{severity}

## Affected asset
{endpoint}

## Description
{summary}

## Steps to reproduce
1. {step1}

## Business impact
{impact}
"""

INTIGRITI_TMPL = """## Summary
{title}

## Severity
{severity}

## Vulnerable endpoint
{endpoint}

## Description
{summary}

## Reproduction
1. {step1}

## Impact
{impact}
"""

TEMPLATES = {"h1": H1_TMPL, "bc": BC_TMPL, "intigriti": INTIGRITI_TMPL}

def report_draft(fid, fmt="h1"):
    c = connect(); f = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone(); c.close()
    if not f: return None
    f = dict(f)
    v = latest_verification(fid)
    if v:
        step1 = (f"Send {f['endpoint']} as owner identity '{v['owner_identity']}' and again as "
                 f"'{v['attacker_identity']}'. The second identity receives the owner's response "
                 f"(match: {v['match_type']}, {v['runs']} stable run(s)).")
        impact = (f"An authenticated user can read or act on another user's data at {f['endpoint']}. "
                  f"Owner: {v['owner_identity']}, attacker: {v['attacker_identity']}.")
    else:
        step1 = f"GET {f['endpoint'] or 'TODO'}"
        impact = "TODO: what the attacker gains (run: bountyops verify " + str(fid) + ")"
    md = TEMPLATES.get(fmt, H1_TMPL).format(title=f["title"], severity=f["severity"] + (f" (CVSS {f['cvss']})" if f["cvss"] else ""),
                        endpoint=f["endpoint"] or "-",
                        summary=f["notes"] or "TODO: describe", step1=step1,
                        impact=impact)
    d = home() / "reports"; d.mkdir(exist_ok=True)
    path = d / f"finding-{fid}.{fmt}.md"; path.write_text(md)
    c = connect(); c.execute("INSERT INTO reports (finding_id, format, path, created_at) VALUES (?,?,?,?)", (fid, fmt, str(path), now())); c.commit(); c.close()
    return path


# ------------------------------------------------------------------ ledger
def ledger_add(slug, amount, platform=None, severity=None, state="pending", finding_id=None, report_url=None):
    c = connect(); c.execute("INSERT INTO ledger (slug, finding_id, platform, severity, amount, state, report_url, created_at) VALUES (?,?,?,?,?,?,?,?)",
                            (slug, finding_id, platform, severity, amount, state, report_url, now()))
    c.commit(); c.close()


def ledger_list(slug=None):
    c = connect()
    r = rows(c, "SELECT id, slug, platform, severity, amount, state, created_at FROM ledger" + (" WHERE slug=?" if slug else "") + " ORDER BY id DESC", (slug,) if slug else ())
    c.close(); return r


def ledger_summary():
    c = connect(); r = rows(c, "SELECT state, COUNT(*) n, COALESCE(SUM(amount),0) total FROM ledger GROUP BY state"); c.close(); return r


# ------------------------------------------------------------------ more check modules




def _b64d(s):
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")




def mod_cookies(job):
    url = job["payload"].get("url", "")
    r = http("GET", url)
    raw = r["headers"].get("set-cookie")
    if not raw:
        return {"url": url, "status": r["status"], "cookies": [], "note": "no set-cookie"}
    flags = {"secure": "secure" in raw.lower(), "httponly": "httponly" in raw.lower(),
             "samesite": (re.search(r"samesite=([a-z]+)", raw, re.IGNORECASE) or [None, None])[1]}
    return {"url": url, "status": r["status"], "cookies": [raw[:200]], "flags": flags,
            "weak": not (flags["secure"] and flags["httponly"])}




# ------------------------------------------------------------------ chain builder
CHAIN_RULES = [
    ("OPEN_REDIRECT", "AUTH", 90, "open redirect in OAuth flow -> code/token theft -> ATO"),
    ("INFO_LEAK", "IDOR", 85, "leaked identifiers feed the IDOR -> data access"),
    ("SECRETS", "IDOR", 80, "secret material + object id reference -> account/data access"),
    ("REFLECTION", "PRIVESC", 75, "reflected input + privileged context -> stored XSS in admin"),
    ("IDOR", "BUSINESS_LOGIC", 80, "cross-object access + money flow -> financial impact"),
    ("GRAPHQL", "IDOR", 70, "GraphQL node ids + missing field authz -> mass data read"),
    ("JWT", "PRIVESC", 75, "weak JWT handling + role field -> privilege escalation"),
]


def hunt_chains(slug):
    c = connect()
    kinds = {r["kind"] for r in c.execute("SELECT DISTINCT kind FROM hypotheses WHERE slug=?", (slug,))}
    eps = rows(c, "SELECT kind, endpoint FROM hypotheses WHERE slug=?", (slug,))
    c.close()
    out = []
    for a, b, score, why in CHAIN_RULES:
        if a in kinds and b in kinds:
            ea = next(e["endpoint"] for e in eps if e["kind"] == a)
            eb = next(e["endpoint"] for e in eps if e["kind"] == b)
            out.append({"score": score, "chain": f"{a} -> {b}", "why": why, "from": ea, "to": eb})
    return sorted(out, key=lambda x: -x["score"])


# ------------------------------------------------------------------ scheduler
def schedule_add(slug, command, interval_minutes):
    c = connect()
    c.execute("CREATE TABLE IF NOT EXISTS schedules (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, command TEXT, interval_minutes INTEGER, last_run_at TEXT, enabled INTEGER DEFAULT 1)")
    c.execute("INSERT INTO schedules (slug, command, interval_minutes) VALUES (?,?,?)", (slug, command, interval_minutes))
    c.commit(); c.close()


def schedule_list():
    c = connect()
    c.execute("CREATE TABLE IF NOT EXISTS schedules (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, command TEXT, interval_minutes INTEGER, last_run_at TEXT, enabled INTEGER DEFAULT 1)")
    r = rows(c, "SELECT id, slug, command, interval_minutes, last_run_at, enabled FROM schedules ORDER BY id"); c.close(); return r


def schedule_remove(sid):
    c = connect(); c.execute("DELETE FROM schedules WHERE id=?", (sid,)); c.commit(); c.close()


def schedule_run_due():
    c = connect()
    c.execute("CREATE TABLE IF NOT EXISTS schedules (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, command TEXT, interval_minutes INTEGER, last_run_at TEXT, enabled INTEGER DEFAULT 1)")
    due = rows(c, "SELECT * FROM schedules WHERE enabled=1 AND (last_run_at IS NULL OR datetime(last_run_at) <= datetime('now', '-' || interval_minutes || ' minutes'))")
    ran = []
    for s in due:
        c.execute("UPDATE schedules SET last_run_at=? WHERE id=?", (now(), s["id"]))
        c.commit()
        ran.append(s["command"])
    c.close()
    return ran


# ------------------------------------------------------------------ deep modules (phase 3)
WEAK_JWT_SECRETS = ["secret", "password", "changeme", "jwt", "key", "test", "dev", "jwtsecret", "supersecret", "your-256-bit-secret"]

def _jwt_sign_hs256(header_b64, payload_b64, secret):
    import base64
    import hashlib
    import hmac
    signing_input = (header_b64 + "." + payload_b64).encode()
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode().rstrip("=")

def mod_jwt(job):
    url = job["payload"].get("url", "")
    c = connect()
    reqs = rows(c, "SELECT url, req_headers, status, resp_body FROM requests WHERE slug=?", (job["slug"],))
    c.close()
    toks = {}
    for r in reqs:
        for t in re.findall(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*", r["req_headers"] or ""):
            toks.setdefault(t, r["url"])
    results = []
    for tok, src in list(toks.items())[:6]:
        try:
            parts = tok.split(".")
            h = json.loads(_b64d(parts[0])); pl = json.loads(_b64d(parts[1]))
        except Exception:
            continue
        entry = {"source": src, "alg": h.get("alg"), "kid": h.get("kid"), "typ": h.get("typ"),
                 "claims": {k: pl.get(k) for k in ("sub", "exp", "iss", "aud", "role", "admin") if k in pl},
                 "flags": []}
        if h.get("alg") in ("none", "None", None): entry["flags"].append("alg none accepted by client?")
        if "kid" in h: entry["flags"].append("kid present - test path traversal / injection")
        if h.get("alg", "").startswith("HS"):
            for sec in WEAK_JWT_SECRETS:
                if _jwt_sign_hs256(parts[0], parts[1], sec) == parts[2]:
                    entry["flags"].append("WEAK SECRET: " + sec); break
        if not pl.get("exp"): entry["flags"].append("no exp claim")
        # signature-strip replay against the same captured GET (own traffic only)
        if job["payload"].get("test", True):
            forged = _b64e({"alg": "none", "typ": "JWT"}) + "." + parts[1] + "."
            req = next((x for x in reqs if x["url"] == src), None)
            if req:
                try: hdrs = json.loads(req["req_headers"] or "{}")
                except Exception: hdrs = {}
                replay_h = {k: (v.replace(tok, forged) if isinstance(v, str) else v) for k, v in hdrs.items()}
                rr = http("GET", src, replay_h)
                accepted = rr["status"] == req["status"] and (rr["body"] or "")[:300] == (req["resp_body"] or "")[:300]
                entry["alg_none_replay"] = {"status": rr["status"], "accepted": accepted}
                if accepted: entry["flags"].append("ALG NONE ACCEPTED - auth bypass")
        results.append(entry)
    return {"url": url, "tokens": results, "count": len(results)}

def _b64e(obj):
    import base64
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")


def mod_graphql(job):
    url = job["payload"].get("url")
    q = "query { __schema { queryType { name fields { name } } mutationType { name fields { name } } } }"
    r = http("POST", url, {"Content-Type": "application/json"}, json.dumps({"query": q}))
    out = {"url": url, "status": r["status"], "introspection": False, "queries": [], "mutations": [], "alias_batch": None}
    try:
        d = json.loads(r["body"])
        sch = d.get("data", {}).get("__schema")
        if sch:
            out["introspection"] = True
            out["queries"] = [f["name"] for f in (sch.get("queryType") or {}).get("fields", [])][:40]
            out["mutations"] = [f["name"] for f in (sch.get("mutationType") or {}).get("fields", [])][:40]
    except Exception:
        out["hint"] = "non-JSON response"
    # alias batching: 10 aliases in one request
    aliases = " ".join(f"a{i}: __typename" for i in range(10))
    rb = http("POST", url, {"Content-Type": "application/json"}, json.dumps({"query": "query { " + aliases + " }"}))
    try:
        db = json.loads(rb["body"])
        out["alias_batch"] = {"status": rb["status"], "aliases_processed": len(db.get("data") or {}), "errors": bool(db.get("errors"))}
    except Exception:
        out["alias_batch"] = {"status": rb["status"], "aliases_processed": 0}
    return out


def mod_oauth(job):
    url = job["payload"].get("url", "")
    u = urlparse(url); qs = dict(parse_qsl(u.query))
    out = {"url": url, "checks": {}}
    if "redirect_uri" not in qs and "client_id" not in qs:
        return {"url": url, "note": "no oauth params"}
    # state omission
    if "state" in qs:
        q2 = {k: v for k, v in qs.items() if k != "state"}
        r = http("GET", urlunparse(u._replace(query=urlencode(q2))))
        out["checks"]["state_omitted_proceeds"] = r["status"] not in (400, 401, 403) and "error" not in (r["headers"].get("location", "")).lower()
    # response_type token
    if qs.get("response_type") == "code":
        q3 = dict(qs); q3["response_type"] = "token"
        r = http("GET", urlunparse(u._replace(query=urlencode(q3))))
        loc = r["headers"].get("location", "")
        out["checks"]["implicit_response_type"] = {"status": r["status"], "location": loc[:100], "accepted": "access_token" in loc}
    # PKCE downgrade: drop code_challenge
    if "code_challenge" in qs:
        q4 = {k: v for k, v in qs.items() if k not in ("code_challenge", "code_challenge_method")}
        r = http("GET", urlunparse(u._replace(query=urlencode(q4))))
        out["checks"]["pkce_downgrade_proceeds"] = r["status"] not in (400, 401, 403)
    return out


def mod_method_tamper(job):
    url = job["payload"].get("url")
    out = []
    for method in ["OPTIONS", "HEAD"]:
        r = http(method, url)
        out.append({"method": method, "status": r["status"], "allow": r["headers"].get("allow"),
                    "cors": r["headers"].get("access-control-allow-origin"),
                    "methods": r["headers"].get("access-control-allow-methods")})
    return {"url": url, "results": out}


def mod_param_pollution(job):
    url = job["payload"].get("url")
    u = urlparse(url); qs = parse_qsl(u.query)
    if not qs:
        return {"url": url, "note": "no query params"}
    k, _v = qs[0]
    base = http("GET", url)
    dup = urlunparse(u._replace(query=urlencode(qs + [(k, "h1polluted")])))
    r = http("GET", dup)
    return {"url": url, "param": k, "baseline": {"status": base["status"], "len": len(base["body"])},
            "polluted": {"status": r["status"], "len": len(r["body"])},
            "differs": (base["status"], len(base["body"])) != (r["status"], len(r["body"])),
            "hint": "server-side param pollution possible if differs"}


def mod_cache_poison(job):
    url = job["payload"].get("url")
    marker = "h1cache" + str(int(time.time()))
    base = http("GET", url)
    r = http("GET", url, {"X-Forwarded-Host": marker + ".example", "X-Host": marker + ".example"})
    cached = http("GET", url)
    return {"url": url, "cache_headers": {k: base["headers"].get(k) for k in ("age", "x-cache", "cf-cache-status", "cache-control") if base["headers"].get(k)},
            "injected_reflected": marker in (r["body"] or ""), "persisted_in_cache": marker in (cached["body"] or ""),
            "hint": "poisoned if injected_reflected and persisted_in_cache"}


def _read_conn(s, limit=200000):
    chunks = []
    s.settimeout(5)
    try:
        while sum(len(x) for x in chunks) < limit:
            d = s.recv(65535)
            if not d:
                break
            chunks.append(d)
    except Exception:
        pass
    return b"".join(chunks).decode("utf-8", "replace")


def _raw_parallel(url, method, headers, body, count):
    """HTTP/1.1 last-byte sync: hold every request one byte short, then release
    the final byte back-to-back so they land together."""
    u = urlparse(url)
    https = u.scheme == "https"
    host = u.hostname or ""
    port = u.port or (443 if https else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    hdrs = {"Host": host, "User-Agent": "bountyops-race", "Connection": "close"}
    hdrs.update(headers or {})
    body_b = (body or "").encode()
    if body is not None:
        hdrs.setdefault("Content-Length", str(len(body_b)))
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    payload = head.encode() + body_b
    ctx = ssl.create_default_context() if https else None
    socks = []
    try:
        for _ in range(count):
            s = socket.create_connection((host, port), timeout=10)
            if https:
                s = ctx.wrap_socket(s, server_hostname=host)
            s.sendall(payload[:-1])
            socks.append(s)
        for s in socks:
            try:
                s.sendall(payload[-1:])
            except Exception:
                pass
        out = []
        for s in socks:
            raw = _read_conn(s)
            m = re.match(r"HTTP/\d\.\d (\d+)", raw)
            out.append({"status": int(m.group(1)) if m else 0, "length": len(raw),
                        "head": raw[:120].replace("\r\n", " ")})
        return out
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


def _h2_parallel(url, method, headers, body, count):
    """HTTP/2 single-packet: multiplex every request, then flush one write."""
    try:
        import h2.config
        import h2.connection
        import h2.events
    except ImportError:
        return {"skipped": "HTTP/2 single-packet needs the optional 'h2' package: pip install 'bountyops[race]'"}
    u = urlparse(url)
    if u.scheme != "https":
        return {"skipped": "HTTP/2 single-packet requires https (h2c is not assumed)"}
    host, port = u.hostname or "", u.port or 443
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    sock = socket.create_connection((host, port), timeout=10)
    sock = ctx.wrap_socket(sock, server_hostname=host)
    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        return {"skipped": "server did not negotiate h2"}
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    sock.settimeout(5)
    try:
        conn.receive_data(sock.recv(65535))
    except Exception:
        pass
    hdrs = {":method": method, ":authority": host if port == 443 else f"{host}:{port}",
            ":scheme": "https", ":path": path, "user-agent": "bountyops-race"}
    hdrs.update({k.lower(): v for k, v in (headers or {}).items()})
    body_b = (body or "").encode()
    if body is not None:
        hdrs["content-length"] = str(len(body_b))
    streams = []
    for _ in range(count):
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, list(hdrs.items()), end_stream=body is None)
        if body is not None:
            conn.send_data(sid, body_b, end_stream=True)
        streams.append(sid)
    sock.sendall(conn.data_to_send())  # every request goes out in one write
    res = {sid: {"status": None, "length": 0} for sid in streams}
    deadline = time.time() + 15
    sock.settimeout(2)
    while time.time() < deadline and any(v["status"] is None for v in res.values()):
        try:
            data = sock.recv(65535)
        except TimeoutError:
            break
        if not data:
            break
        for ev in conn.receive_data(data):
            if isinstance(ev, h2.events.ResponseReceived):
                res.setdefault(ev.stream_id, {})["status"] = dict(ev.headers).get(":status")
            elif isinstance(ev, h2.events.DataReceived):
                res.setdefault(ev.stream_id, {})["length"] = res.get(ev.stream_id, {}).get("length", 0) + len(ev.data)
                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
        pending = conn.data_to_send()
        if pending:
            sock.sendall(pending)
    sock.close()
    return {"streams": [{"stream": s, **v} for s, v in res.items()]}


def mod_race(job):
    """Timing probe by default; a real parallel race only with explicit opt-in."""
    p = job["payload"]
    url = p.get("url")
    if not url:
        return {"note": "race needs a url"}
    _enforce_scope(url)
    _throttle(url)
    if not p.get("unsafe"):
        import threading
        res = {}
        def one(tag):
            t0 = time.time()
            r = http("GET", url)
            res[tag] = (r["status"], round(time.time() - t0, 3))
        th = [threading.Thread(target=one, args=(f"r{i}",)) for i in range(2)]
        [t.start() for t in th]
        [t.join() for t in th]
        return {"url": url, "timings": res,
                "note": "informational timing only - pass unsafe:true for a real parallel race on accounts you own"}
    method = (p.get("method") or "POST").upper()
    count = max(2, min(int(p.get("count") or 10), 100))
    _log_request(method, url, 0, 0, f"race: {count} parallel requests")
    if p.get("http2"):
        return {"url": url, "mode": "h2-single-packet", "count": count,
                "result": _h2_parallel(url, method, p.get("headers") or {}, p.get("body"), count)}
    return {"url": url, "mode": "http1-last-byte-sync", "count": count,
            "responses": _raw_parallel(url, method, p.get("headers") or {}, p.get("body"), count)}


def mod_xss_context(job):
    url = job["payload"].get("url")
    marker = "h1xq9z"
    u = urlparse(url); qs = parse_qsl(u.query)
    if not qs:
        return {"url": url, "note": "no query params"}
    out = []
    for k, v in qs:
        nq = [(kk, marker + v if kk == k else vv) for kk, vv in qs]
        r = http("GET", urlunparse(u._replace(query=urlencode(nq))))
        body = r["body"] or ""
        i = body.find(marker)
        if i < 0:
            out.append({"param": k, "reflected": False}); continue
        ctx = body[max(0, i - 40):i + 60]
        if re.search(r"<script[^>]*>[^<]*" + marker, body): where = "script"
        elif re.search(marker + r"[^<]*</(title|textarea)>", body): where = "title/textarea"
        elif re.search(r"<[^>]+\\s" + marker, body): where = "attribute"
        elif re.search(r"<!--[^>]*" + marker, body): where = "comment"
        else: where = "html"
        out.append({"param": k, "reflected": True, "raw": marker in ctx, "context": where, "snippet": ctx.replace(chr(10), " ")[:120]})
    return {"url": url, "params": out, "candidate": any(x.get("reflected") and x.get("raw", True) for x in out)}


BUILTIN_MODULES.update({"jwt": mod_jwt, "graphql": mod_graphql, "oauth": mod_oauth, "cookies": mod_cookies, "method_tamper": mod_method_tamper,
                        "param_pollution": mod_param_pollution, "cache_poison": mod_cache_poison, "race": mod_race,
                        "xss_context": mod_xss_context})


# ------------------------------------------------------------------ agent-first utilities
def parse_cookie_jar(text):
    """Netscape cookies.txt / curl jar -> 'Cookie' header value."""
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            pairs.append(parts[5] + "=" + parts[6])
        elif "=" in line and ";" not in line.split("=")[0]:
            pairs.append(line)
    return "; ".join(pairs)


def import_burp_xml(slug, xml_file, owner=None):
    """Import a Burp Suite XML export into the request model."""
    import base64 as b64
    import xml.etree.ElementTree as ET
    root = ET.parse(xml_file).getroot()
    c = connect()
    if owner:
        c.execute("UPDATE workspaces SET notes=? WHERE slug=?", (json.dumps({"owner_identity": owner}), slug)); c.commit()
    n = skipped = 0
    for item in root.findall("item"):
        url = (item.findtext("url") or "").strip()
        ok, _ = scope_match(c, slug, url)
        if not ok:
            skipped += 1; continue
        req_el, resp_el = item.find("request"), item.find("response")
        req = _decode_http(req_el if req_el is not None else None, b64)
        resp = _decode_http(resp_el if resp_el is not None else None, b64)
        method, _path, req_headers, req_body = _split_request(req)
        status, resp_headers, resp_body = _split_response(resp)
        c.execute("INSERT INTO requests (slug, method, url, status, req_headers, req_body, resp_headers, resp_body, captured_at, source) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (slug, method, url, status, json.dumps(req_headers), req_body, json.dumps(resp_headers), resp_body, now(), "burp"))
        u = urlparse(url)
        c.execute("INSERT INTO endpoints (slug, host, method, template, params, hits) VALUES (?,?,?,?,?,1) ON CONFLICT(slug,host,method,template) DO UPDATE SET hits=hits+1",
                  (slug, u.hostname, method, norm_template(u.path), ",".join(k for k, _ in parse_qsl(u.query))))
        n += 1
    _snapshot(c, slug)
    c.commit(); c.close()
    return n, skipped


def _decode_http(el, b64):
    if el is None or el.text is None:
        return ""
    if el.get("base64") == "true":
        return b64.b64decode(el.text).decode("utf-8", "replace")
    return el.text


def _split_request(raw):
    if not raw:
        return "GET", "/", {}, ""
    head, _, body = raw.partition("\r\n\r\n")
    lines = head.splitlines()
    parts = lines[0].split(" ") if lines else ["GET", "/"]
    method, path = (parts + ["/", ""])[0], (parts + ["/", ""])[1]
    headers = {}
    for line in lines[1:]:
        if ": " in line:
            k, v = line.split(": ", 1); headers[k] = v
    return method, path, headers, body


def _split_response(raw):
    if not raw:
        return 0, {}, ""
    head, _, body = raw.partition("\r\n\r\n")
    lines = head.splitlines()
    status = 0
    if lines and lines[0].startswith("HTTP/"):
        try: status = int(lines[0].split(" ")[1])
        except Exception: pass
    headers = {}
    for line in lines[1:]:
        if ": " in line:
            k, v = line.split(": ", 1); headers[k] = v
    return status, headers, body


def inbox_dir():
    d = home() / "inbox"
    d.mkdir(parents=True, exist_ok=True)
    return d


def inbox_scan(slug):
    """Import every file in the inbox (har/json/xml), move to processed/."""
    import shutil
    d = inbox_dir()
    done = d / "processed"; done.mkdir(exist_ok=True)
    results = []
    for f in sorted(d.iterdir()):
        if not f.is_file():
            continue
        name = f.name.lower()
        try:
            if name.endswith((".har", ".json")):
                n, skipped = har_import(slug, str(f)) if _looks_like_har(f) else (0, 0)
                results.append({"file": f.name, "type": "har", "imported": n, "skipped": skipped})
            elif name.endswith(".xml"):
                n, skipped = import_burp_xml(slug, str(f))
                results.append({"file": f.name, "type": "burp-xml", "imported": n, "skipped": skipped})
            else:
                results.append({"file": f.name, "type": "ignored"})
                continue
            shutil.move(str(f), str(done / f.name))
        except Exception as e:
            results.append({"file": f.name, "error": str(e)[:150]})
    return results


def _looks_like_har(f):
    try:
        d = json.loads(Path(f).read_text()[:2000])
        return isinstance(d, dict) and "log" in d
    except Exception:
        return False


def next_action(slug):
    """Single best next action for an agent."""
    c = connect()
    n_req = c.execute("SELECT COUNT(*) FROM requests WHERE slug=?", (slug,)).fetchone()[0]
    c.execute("SELECT COUNT(*) FROM endpoints WHERE slug=?", (slug,)).fetchone()[0]
    c.execute("SELECT COUNT(*) FROM findings WHERE slug=?", (slug,)).fetchone()[0]
    own = owner_identity(slug)
    cand = c.execute("SELECT COUNT(*) FROM authz_results WHERE slug=? AND same_as_owner=1 AND identity!='anonymous' AND identity IS NOT ?", (slug, own)).fetchone()[0]
    n_ids = c.execute("SELECT COUNT(*) FROM identities WHERE slug=?", (slug,)).fetchone()[0]
    top = c.execute("SELECT kind, endpoint, score FROM hypotheses WHERE slug=? AND state='open' ORDER BY score DESC LIMIT 1", (slug,)).fetchone()
    n_scope = c.execute("SELECT COUNT(*) FROM scope WHERE slug=?", (slug,)).fetchone()[0]
    c.close()
    if n_scope == 0:
        return {"action": "scope import", "why": "no scope loaded", "command": "bountyops scope import <file>"}
    if n_req == 0:
        return {"action": "capture traffic", "why": "no requests captured", "command": "bountyops capture --url <page>  (or drop a HAR into ~/.bountyops/inbox)"}
    if n_ids < 2:
        return {"action": "add identities", "why": "access-control testing needs 2+ accounts", "command": "bountyops identity add B --cookie-jar <file>"}
    if cand > 0:
        return {"action": "investigate candidate", "why": f"{cand} authz candidate(s) - another identity saw owner data", "command": "bountyops authz candidates"}
    if top:
        return {"action": "test hypothesis", "why": f"top open: {top['kind']} on {top['endpoint']} (score {top['score']})", "command": "bountyops hunt enqueue && bountyops worker --once"}
    return {"action": "run authz", "why": "no hypotheses left - check access control", "command": "bountyops authz run && bountyops authz matrix"}


def autopilot(slug, max_jobs=10):
    """Full agent loop: inbox -> endpoints -> hypotheses -> jobs -> candidates."""
    steps = []
    steps.append({"step": "inbox", "result": inbox_scan(slug)})
    steps.append({"step": "hypotheses", "added": hunt_generate(slug)})
    steps.append({"step": "enqueue", "jobs": hunt_enqueue(slug, max_jobs)})
    ran = 0
    while ran < max_jobs and job_run_once(verbose=False) is not None:
        ran += 1
    steps.append({"step": "worker", "jobs_run": ran})
    steps.append({"step": "authz", "candidates": len(authz_candidates(slug))})
    steps.append({"step": "next", "action": next_action(slug)})
    return steps
