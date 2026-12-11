"""Scope engine: normalize program scope, decide IN/OUT/UNLISTED with reasons.

Semantics follow the scopegate model (MIT): an explicit out-of-scope rule always
wins over any in-scope match, wildcards cover subdomains but not the apex, CIDR
rules match addresses, and URL rules match host + path segment prefix.
Unlisted never means allowed.
"""
import ipaddress
from urllib.parse import urlparse


def classify(pattern):
    """Return (kind, value) for a scope pattern."""
    p = (pattern or "").strip()
    if not p:
        return ("other", "")
    low = p.lower()
    if low.startswith("*."):
        return ("wildcard-domain", low[2:].strip("/"))
    if "/" in low:
        try:
            return ("cidr", ipaddress.ip_network(low, strict=False))
        except ValueError:
            pass
    try:
        return ("ip", ipaddress.ip_address(low))
    except ValueError:
        pass
    if "://" in low:
        u = urlparse(low)
        return ("url", (u.hostname or "", u.path or "/"))
    host, sep, port = low.rpartition(":")
    if sep and port.isdigit() and host and ":" not in host:
        return ("domain", (host, int(port)))
    if "/" not in low:
        return ("domain", low)
    return ("other", low)


def analyze_target(target):
    """Split a URL / host[:port][/path] / IP into matchable parts."""
    t = (target or "").strip()
    if "://" in t:
        u = urlparse(t)
        host = (u.hostname or "").lower()
        path = u.path or "/"
        port = u.port
    else:
        hostport, _, rest = t.partition("/")
        path = ("/" + rest) if rest else "/"
        host, port = hostport.lower(), None
        h, sep, p = host.rpartition(":")
        if sep and p.isdigit() and ":" not in h:
            host, port = h, int(p)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    return {"raw": t, "host": host, "path": path, "port": port, "ip": ip}


def _match(pattern, target):
    kind, value = classify(pattern)
    host, path, ip = target["host"], target["path"], target["ip"]
    if kind == "domain":
        if isinstance(value, tuple):
            h, p = value
            return host == h and target["port"] in (p, None)
        return host == value
    if kind == "wildcard-domain":
        return host.endswith("." + value) and host != value
    if kind == "ip":
        return ip is not None and ip == value
    if kind == "cidr":
        return ip is not None and ip in value
    if kind == "url":
        h, p = value
        if host != h:
            return False
        p = p.rstrip("/") or "/"
        tpath = path.rstrip("/") or "/"
        return p == "/" or tpath == p or tpath.startswith(p + "/")
    return value != "" and value in target["raw"].lower()


def check(entries, target):
    """entries: [{'pattern': ..., 'kind': 'in'|'out'}]. Returns a verdict dict."""
    t = analyze_target(target)
    out_hit = in_hit = None
    for e in entries:
        direction = (e.get("kind") or "in").lower()
        pat = e.get("pattern") or ""
        if not _match(pat, t):
            continue
        if direction == "out":
            out_hit = pat
            break
        if in_hit is None:
            in_hit = pat
    if out_hit:
        return {"verdict": "out", "allowed": False, "target": t["raw"],
                "reason": 'explicit out-of-scope rule "' + out_hit + '"', "rule": out_hit}
    if in_hit:
        return {"verdict": "in", "allowed": True, "target": t["raw"],
                "reason": 'in-scope rule "' + in_hit + '"', "rule": in_hit}
    return {"verdict": "unlisted", "allowed": False, "target": t["raw"],
            "reason": "not in scope (default deny)", "rule": None}


def allowed(entries, target):
    r = check(entries, target)
    return r["allowed"], r["reason"]
