"""Finding verification: reproduce a candidate across identities.

A lead becomes a finding only when the owner's response is stable across runs,
another identity receives the same data, and the response is not a generic
login/error shell. Results are stored in the verifications table and attached
as evidence to the finding.
"""
import hashlib
import json

from . import core
from .db import connect, now

GENERIC_MARKERS = ("login", "sign in", "signin", "unauthorized", "forbidden", "not found", "invalid request")


def _identity_headers(slug, name):
    for i in core.identities(slug):
        if i["name"] == name:
            return i["headers"]
    return {}


def _fingerprint(r):
    return (r["status"], hashlib.sha256(core.normalize_body(r["body"]).encode()).hexdigest()[:16])


def _looks_generic(r):
    body = (r["body"] or "").strip()
    if r["status"] in (0, 401, 403, 404, 500):
        return True
    if len(body) < 10:
        return True
    low = body.lower()[:500]
    if "<html" in low and any(m in low for m in ("login", "sign in", "signin")):
        return True
    return len(body) < 200 and any(m in low for m in GENERIC_MARKERS)


def verify_finding(fid, owner=None, attacker=None, runs=2):
    c = connect()
    f = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    c.close()
    if not f:
        return None
    f = dict(f)
    slug, url = f["slug"], f["endpoint"]
    if not url:
        raise ValueError("finding has no endpoint to reproduce")
    ids = [i["name"] for i in core.identities(slug)]
    own = owner or core.owner_identity(slug) or (ids[0] if ids else None)
    att = attacker or next((i for i in ids if i != own), None)
    if not own or not att:
        raise ValueError("need two identities to verify cross-identity access")
    runs = max(2, int(runs))
    with core.scope_guard(slug):
        v = core.scope_verdict(slug, url)
        if not v["allowed"]:
            raise core.ScopeViolation(f"{v['verdict']}: {v['reason']} - {url}")
        owner_runs = [core.http("GET", url, _identity_headers(slug, own)) for _ in range(runs)]
        att_runs = [core.http("GET", url, _identity_headers(slug, att)) for _ in range(runs)]
        anon_runs = [core.http("GET", url, {}) for _ in range(runs)]
    prints = [_fingerprint(r) for r in owner_runs]
    stable = len(set(prints)) == 1
    match_type, same = core.classify_match(owner_runs[0]["status"], owner_runs[0]["body"],
                                           att_runs[0]["status"], att_runs[0]["body"])
    _, anon_same = core.classify_match(owner_runs[0]["status"], owner_runs[0]["body"],
                                       anon_runs[0]["status"], anon_runs[0]["body"])
    generic = _looks_generic(owner_runs[0])
    confirmed = bool(stable and same == 1 and not generic)
    detail = {
        "owner": {"identity": own, "status": owner_runs[0]["status"], "fingerprints": [list(p) for p in prints]},
        "attacker": {"identity": att, "status": att_runs[0]["status"], "match_type": match_type, "same_data": bool(same)},
        "anonymous": {"status": anon_runs[0]["status"], "same_data": bool(anon_same)},
        "generic": generic, "stable": stable, "runs": runs,
        "bodies": {"owner": (owner_runs[0]["body"] or "")[:2000],
                   "attacker": (att_runs[0]["body"] or "")[:2000],
                   "anonymous": (anon_runs[0]["body"] or "")[:1000]},
    }
    verdict = "confirmed" if confirmed else ("blocked" if not same else "unstable")
    c = connect()
    c.execute("INSERT INTO verifications (finding_id, slug, endpoint, owner_identity, attacker_identity, runs, stable, same_data, anonymous_same, generic, match_type, verdict, detail, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (fid, slug, url, own, att, runs, int(stable), int(same), int(anon_same), int(generic),
               match_type, verdict, json.dumps(detail), now()))
    if confirmed:
        c.execute("UPDATE findings SET verified=1 WHERE id=?", (fid,))
    c.commit()
    core.save_evidence(c, slug, "verify", {"finding_id": fid, "url": url, "owner": own, "attacker": att}, detail, finding_id=fid)
    c.close()
    return {"finding_id": fid, "verdict": verdict, "confirmed": confirmed, "stable": stable,
            "match_type": match_type, "same_data": bool(same), "anonymous_same": bool(anon_same),
            "generic": generic, "detail": detail}
