"""Live browser capture: Chrome DevTools Protocol -> HAR 1.2 (with response bodies)."""
import json
import time
import urllib.request
from datetime import datetime, timezone


def capture_har(cdp_url, routes, out_path, wait=7):
    import websocket as wsc
    tabs = json.load(urllib.request.urlopen(cdp_url + "/json", timeout=10))
    tab = next(t for t in tabs if t.get("type") == "page")
    ws = wsc.create_connection(tab["webSocketDebuggerUrl"], timeout=60)
    n = [0]
    events = []

    def _recv_until(mid, sink):
        while True:
            r = json.loads(ws.recv())
            if r.get("id") == mid:
                return r
            if "method" in r:
                sink.append(r)

    def call(method, params=None):
        n[0] += 1
        ws.send(json.dumps({"id": n[0], "method": method, "params": params or {}}))
        return _recv_until(n[0], events)

    call("Network.enable")
    bodies = {}
    for route in routes:
        call("Page.navigate", {"url": route})
        deadline = time.time() + wait
        pending = []
        while time.time() < deadline:
            ws.settimeout(0.5)
            try:
                m = json.loads(ws.recv())
            except Exception:
                continue
            if m.get("method") == "Network.loadingFinished":
                pending.append(m["params"]["requestId"])
            elif "method" in m:
                events.append(m)
        # fetch bodies while still cached
        for rid in pending:
            try:
                r = call("Network.getResponseBody", {"requestId": rid})
                bodies[rid] = r.get("result", {})
            except Exception:
                pass
    ws.close()

    entries = {}
    for m in events:
        meth, p = m.get("method"), m.get("params", {})
        rid = p.get("requestId")
        if meth == "Network.requestWillBeSent":
            entries.setdefault(rid, {"req": p["request"]})
        elif meth == "Network.responseReceived" and rid in entries:
            entries[rid]["resp"] = p["response"]

    def hdrlist(d):
        return [{"name": k, "value": v} for k, v in (d or {}).items()]

    har = []
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    for rid, e in entries.items():
        rq, rs = e["req"], e.get("resp", {})
        body = bodies.get(rid, {})
        text = body.get("body")
        if body.get("base64Encoded") and text:
            import base64
            text = base64.b64decode(text).decode("utf-8", "replace")
        content = {"size": (rs.get("content") or {}).get("size", 0), "mimeType": rs.get("mimeType", "")}
        if text is not None:
            content["text"] = text
        har.append({
            "startedDateTime": stamp, "time": 0,
            "request": {"method": rq["method"], "url": rq["url"], "httpVersion": "HTTP/2",
                        "headers": hdrlist(rq.get("headers")), "queryString": [], "cookies": [],
                        "headersSize": -1, "bodySize": -1,
                        "postData": ({"mimeType": next((v for k, v in rq.get("headers", {}).items() if k.lower() == "content-type"), "application/json"),
                                      "text": rq["postData"]} if rq.get("postData") else None)},
            "response": {"status": rs.get("status", 0), "statusText": rs.get("statusText", ""), "httpVersion": "HTTP/2",
                         "headers": hdrlist(rs.get("headers")), "cookies": [],
                         "content": content, "redirectURL": "", "headersSize": -1, "bodySize": -1},
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
        })
    with open(out_path, "w") as fh:
        json.dump({"log": {"version": "1.2", "creator": {"name": "bountyops", "version": "0.4.0"}, "entries": har}}, fh, indent=1)
    return len(har)
