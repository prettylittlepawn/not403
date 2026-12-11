"""BountyOps command line."""
import json
import os
import sys
from pathlib import Path

import click
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__, core
from .config import active_workspace, cdp_url, home, load_config, save_config, set_active_workspace
from .db import connect

console = Console()
JSON_OUT = {"flag": False}


def json_opt(f):
    return click.option("--json", "json_flag", is_flag=True, help="machine-readable output")(f)


def emit(data, table_fn):
    if JSON_OUT["flag"]:
        click.echo(json.dumps(data, default=str, indent=1))
    else:
        table_fn(data)


def slug_or_die(slug=None):
    s = slug or active_workspace()
    if not s:
        raise click.ClickException("no active workspace - run: bountyops init <program>")
    return s


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", prog_name="bountyops")
@click.option("--json", "json_flag", is_flag=True, help="machine-readable output")
def cli(json_flag):
    """BountyOps - scope-guarded, end-to-end bug bounty workbench.

    \b
    Workspace flow:
      init -> scope import -> identity add -> capture/har import ->
      hunt generate -> job/worker -> authz matrix -> finding gate -> report
    """
    JSON_OUT["flag"] = json_flag


@cli.command()
@click.argument("slug")
@click.option("--name", default=None)
@click.option("--platform", default=None, help="hackerone, bugcrowd, intigriti, yeswehack, bugbase, other")
def init(slug, name, platform):
    """Create/select a workspace."""
    core.init_workspace(slug, name, platform)
    set_active_workspace(slug)
    console.print(f"[green]OK[/] workspace [bold]{slug}[/] active  [dim]({home()})[/]")


@cli.command()
@json_opt
def workspaces(json_flag):
    """List workspaces."""
    data = core.list_workspaces()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["slug", "name", "platform", "scopes", "findings", "created"]]
        for r in d: t.add_row(r["slug"], r["name"] or "", r["platform"] or "", str(r["scopes"]), str(r["findings"]), r["created_at"] or "")
        console.print(t)
    emit(data, show)


@cli.command()
@click.argument("slug")
def use(slug):
    """Switch active workspace."""
    set_active_workspace(slug)
    console.print(f"[green]OK[/] active: [bold]{slug}[/]")


@cli.group()
def program():
    """Programs and the active target."""


@program.command("use")
@click.argument("slug")
def program_use(slug):
    """Switch the active program."""
    set_active_workspace(slug)
    console.print(f"[green]OK[/] active: [bold]{slug}[/]")


@program.command("list")
@json_opt
def program_list(json_flag):
    """List programs (workspaces)."""
    data = core.list_workspaces()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["slug", "platform", "scopes", "findings"]]
        for r in d: t.add_row(r["slug"], r["platform"] or "", str(r["scopes"]), str(r["findings"]))
        console.print(t)
    emit(data, show)


@program.command("config")
@click.argument("action", type=click.Choice(["get", "set", "list"]))
@click.argument("key", required=False)
@click.argument("value", required=False)
@json_opt
def program_config(action, key, value, json_flag):
    """Per-program setup: get/set/list (each bounty has its own needs)."""
    slug = slug_or_die()
    if action == "set":
        if not key or value is None:
            raise click.ClickException("usage: program config set <key> <value>")
        core.setting_set(slug, key, value)
        console.print(f"[green]OK[/] {slug}.{key} = {value}")
    elif action == "get":
        if not key:
            raise click.ClickException("usage: program config get <key>")
        console.print(str(core.setting_get(slug, key, "")))
    else:
        data = core.setting_list(slug)
        def show(d):
            t = Table(box=box.SIMPLE_HEAD); t.add_column("key"); t.add_column("value")
            for r in d: t.add_row(r["key"], r["value"])
            console.print(t)
        emit(data, show)


@cli.group()
def scope():
    """Target scope (guard every request)."""


@scope.command("import")
@click.argument("path", type=click.Path(exists=True))
@click.option("--kind", type=click.Choice(["in", "out"]), default="in")
def scope_import(path, kind):
    """Import scope: H1 CSV, advanced-scope JSON, or TXT list."""
    n = core.scope_import(slug_or_die(), path, kind)
    console.print(f"[green]OK[/] imported [bold]{n}[/] scope entries from {Path(path).name}")


@scope.command("add")
@click.argument("patterns", nargs=-1, required=True)
@click.option("--kind", type=click.Choice(["in", "out"]), default="in")
def scope_add(patterns, kind):
    """Add scope patterns (e.g. *.example.com)."""
    core.scope_add(slug_or_die(), patterns, kind)
    for p in patterns: console.print(f"[green]OK[/] {kind}-scope: {p}")


@scope.command("check")
@click.argument("url")
def scope_check(url):
    """Check if a URL is in scope."""
    c = connect(); ok, why = core.scope_match(c, slug_or_die(), url); c.close()
    console.print(f"[green]ALLOWED[/] {why} - {url}" if ok else f"[red]BLOCKED[/] {why} - {url}")


@scope.command("list")
@json_opt
def scope_list(json_flag):
    """List scope entries."""
    data = core.scope_list(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["kind", "pattern", "asset type"]]
        for r in d: t.add_row(Text(r["kind"], style="green" if r["kind"] == "in" else "red"), r["pattern"], r["asset_type"] or "")
        console.print(t)
    emit(data, show)


@cli.group()
def identity():
    """Test-account identities for access-control testing."""


@identity.command("add")
@click.argument("name")
@click.option("--header", "headers", multiple=True, help="'Key: Value' e.g. 'Cookie: session=...'")
@click.option("--cookie-file", type=click.Path(exists=True), default=None)
@click.option("--cookie-jar", type=click.Path(exists=True), default=None, help="Netscape cookies.txt / curl jar")
def identity_add(name, headers, cookie_file, cookie_jar):
    """Add or replace an identity."""
    h = {}
    if cookie_file: h["Cookie"] = Path(cookie_file).read_text().strip()
    if cookie_jar: h["Cookie"] = core.parse_cookie_jar(Path(cookie_jar).read_text())
    for item in headers:
        k, v = item.split(":", 1); h[k.strip()] = v.strip()
    if not h: raise click.ClickException("provide --header and/or --cookie-file")
    core.identity_add(slug_or_die(), name, h)
    console.print(f"[green]OK[/] identity [bold]{name}[/] saved ({', '.join(h)})")


@identity.command("list")
@json_opt
def identity_list(json_flag):
    """List identities."""
    data = core.identities(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["name", "headers", "created"]]
        for r in d: t.add_row(r["name"], ", ".join(r["headers"]), r["created_at"] or "")
        console.print(t)
    emit(data, show)


@cli.group()
def vault():
    """Encrypted credential store."""


@vault.command("set")
@click.argument("name")
@click.option("--email", default=None)
@click.option("--username", default=None)
@click.option("--password", default=None)
@click.option("--totp", default=None)
@click.option("--notes", default=None)
def vault_set(name, email, username, password, totp, notes):
    """Save a login."""
    data = {k: v for k, v in {"email": email, "username": username, "password": password, "totp": totp, "notes": notes}.items() if v}
    if not data: data = {"notes": click.prompt("value")}
    core.vault_set(name, data)
    console.print(f"[green]OK[/] vault: [bold]{name}[/] saved ({', '.join(data)})")


@vault.command("get")
@click.argument("name")
@click.option("--show", is_flag=True)
def vault_get(name, show):
    """Read a login (masked unless --show)."""
    d = core.vault_get(name)
    if not d: raise click.ClickException("not found: " + name)
    t = Table(box=box.SIMPLE_HEAD, show_header=False); t.add_column("field", style="dim"); t.add_column("value")
    for k, v in d.items():
        if k in ("password", "totp") and not show and v and len(v) > 4: v = v[:2] + "*" * (len(v) - 4) + v[-2:]
        t.add_row(k, v)
    console.print(t)


@vault.command("list")
@json_opt
def vault_list(json_flag):
    """List stored logins."""
    data = core.vault_list()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); t.add_column("name"); t.add_column("updated")
        for r in d: t.add_row(r["name"], r["updated_at"] or "")
        console.print(t)
    emit(data, show)


@vault.command("rm")
@click.argument("name")
def vault_rm(name):
    """Delete a login."""
    core.vault_rm(name); console.print(f"[green]OK[/] removed {name}")


@cli.command()
@click.option("--cdp", default=None, help="Chrome CDP endpoint (default from config)")
@click.option("--url", "urls", multiple=True, required=True, help="URL(s) to visit while capturing")
@click.option("--out", default="capture.har", show_default=True)
@click.option("--wait", default=7, show_default=True, help="seconds per page")
def capture(cdp, urls, out, wait):
    """Capture live browser traffic as HAR (real Chrome = anti-bot safe)."""
    from .capture import capture_har
    slug = active_workspace()
    urls = list(urls)
    if slug:
        c = connect()
        allowed, blocked = [], []
        for u in urls:
            ok, why = core.scope_match(c, slug, u)
            (allowed if ok else blocked).append((u, why))
        c.close()
        for u, why in blocked:
            console.print(f"[yellow]skip[/] {why}: {u}")
        urls = [u for u, _ in allowed]
        if not urls:
            raise click.ClickException("no in-scope URLs to capture")
    elif len(urls) > 1:
        console.print("[dim]hint: init a workspace to enforce scope[/]")
    n = capture_har(cdp or cdp_url(), urls, out, wait)
    console.print(f"[green]OK[/] captured [bold]{n}[/] entries -> {out}")


@cli.group()
def har():
    """HAR / traffic import."""


@har.command("import")
@click.argument("har_file", type=click.Path(exists=True))
@click.option("--as", "owner", default=None, help="identity that captured this traffic")
@json_opt
def har_import(har_file, owner, json_flag):
    """Import a HAR into the app model (scope-guarded)."""
    n, skipped = core.har_import(slug_or_die(), har_file, owner)
    if json_flag: click.echo(json.dumps({"imported": n, "skipped": skipped}))
    else: console.print(f"[green]OK[/] imported [bold]{n}[/] request(s)  [dim]({skipped} out of scope)[/]")


@har.command("import-burp")
@click.argument("xml_file", type=click.Path(exists=True))
@click.option("--as", "owner", default=None)
@json_opt
def har_import_burp(xml_file, owner, json_flag):
    """Import a Burp Suite XML export."""
    n, skipped = core.import_burp_xml(slug_or_die(), xml_file, owner)
    if json_flag: click.echo(json.dumps({"imported": n, "skipped": skipped}))
    else: console.print(f"[green]OK[/] imported [bold]{n}[/] item(s)  [dim]({skipped} out of scope)[/]")


@har.command("list")
@json_opt
def har_list(json_flag):
    """List captured requests."""
    data = core.requests_list(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["id", "method", "url", "status", "captured"]]
        for r in d: t.add_row(str(r["id"]), r["method"] or "", (r["url"] or "")[:80], str(r["status"]), r["captured_at"] or "")
        console.print(t)
    emit(data, show)


@cli.group()
def app():
    """Application model from captured traffic."""


@app.command("endpoints")
@json_opt
def app_endpoints(json_flag):
    """List mapped endpoints."""
    data = core.endpoints(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["host", "method", "template", "params", "hits"]]
        for r in d: t.add_row(r["host"] or "", r["method"] or "", r["template"] or "", r["params"] or "", str(r["hits"]))
        console.print(t)
    emit(data, show)


@app.command("diff")
@json_opt
def app_diff(json_flag):
    """Endpoints new / removed / param-changed since the previous capture."""
    data = core.endpoint_diff(slug_or_die())
    def show(d):
        if "error" in d: console.print("[dim]" + d["error"] + "[/]"); return
        for k in ("new", "removed", "param_changed"):
            console.print(f"[bold]{k}[/] ({len(d[k])})")
            for x in d[k][:30]: console.print("  " + x)
    emit(data, show)


@cli.group()
def hunt():
    """Hypothesis engine."""


@hunt.command("generate")
def hunt_generate():
    """Derive hypotheses from the endpoint map."""
    n = core.hunt_generate(slug_or_die()); console.print(f"[green]OK[/] hypotheses generated: [bold]{n}[/]")


@hunt.command("list")
@json_opt
def hunt_list(json_flag):
    """Ranked hypotheses."""
    data = core.hunt_list(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["score", "kind", "endpoint", "why", "state"]]
        for r in d: t.add_row(str(r["score"]), r["kind"], (r["endpoint"] or "")[:56], (r["rationale"] or "")[:44], r["state"])
        console.print(t)
    emit(data, show)


@hunt.command("next")
@json_opt
def hunt_next(json_flag):
    """The single best next action."""
    nx = core.next_action(slug_or_die())
    if json_flag:
        click.echo(json.dumps(nx, indent=1))
    else:
        console.print(Panel(f"[bold]{nx['action']}[/]\n[dim]{nx['why']}[/]\n\n[green]$[/] {nx['command']}", title="next", border_style="dim"))


@hunt.command("enqueue")
@click.option("--max", "max_jobs", default=20, show_default=True)
def hunt_enqueue(max_jobs):
    """Queue test jobs for top hypotheses."""
    n = core.hunt_enqueue(slug_or_die(), max_jobs); console.print(f"[green]OK[/] queued [bold]{n}[/] job(s) - run: bountyops worker --once")


@hunt.command("chains")
@json_opt
def hunt_chains_cmd(json_flag):
    """Ranked exploit-chain candidates from the hypotheses."""
    data = core.hunt_chains(slug_or_die())
    def show(d):
        if not d: console.print("[dim]no chains yet - generate more hypotheses (hunt generate)[/]"); return
        t = Table(box=box.SIMPLE_HEAD); t.add_column("score", justify="right"); t.add_column("chain", style="bold"); t.add_column("why", max_width=52); t.add_column("from", style="dim", max_width=28)
        for r in d: t.add_row(str(r["score"]), r["chain"], r["why"], r["from"][:28])
        console.print(t)
    emit(data, show)


@cli.group()
def schedule():
    """Recurring jobs (scope watch, recon, authz)."""


@schedule.command("add")
@click.argument("interval_minutes", type=int)
@click.argument("command", nargs=-1, required=True)
def schedule_add(interval_minutes, command):
    """Schedule a shell command every N minutes. e.g. schedule add 60 bountyops hunt enqueue"""
    core.schedule_add(slug_or_die(), " ".join(command), interval_minutes)
    console.print(f"[green]OK[/] scheduled every {interval_minutes}m: " + " ".join(command))


@schedule.command("list")
@json_opt
def schedule_list(json_flag):
    """List schedules."""
    data = core.schedule_list()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["id", "slug", "command", "every (min)", "last run", "on"]]
        for r in d: t.add_row(str(r["id"]), r["slug"], r["command"], str(r["interval_minutes"]), r["last_run_at"] or "-", str(r["enabled"]))
        console.print(t)
    emit(data, show)


@schedule.command("rm")
@click.argument("sid", type=int)
def schedule_rm(sid):
    """Remove a schedule."""
    core.schedule_remove(sid); console.print(f"[green]OK[/] removed schedule #{sid}")


@schedule.command("run-due")
def schedule_run_due():
    """Run every due schedule now (the worker calls this in daemon mode)."""
    ran = core.schedule_run_due()
    if not ran: console.print("[dim]nothing due[/]")
    for cmd in ran:
        console.print(f"[bold]run[/] {cmd}")


@cli.group()
def inbox():
    """Hot-folder import (~/.bountyops/inbox)."""


@inbox.command("scan")
@json_opt
def inbox_scan(json_flag):
    """Import every HAR/JSON/XML file in the inbox and move it to processed/."""
    res = core.inbox_scan(slug_or_die())
    if json_flag:
        click.echo(json.dumps(res, indent=1))
    else:
        if not res: console.print("[dim]inbox empty[/]")
        for r in res: console.print(f"[bold]{r['file']}[/] {r.get('type','')} imported={r.get('imported','-')} skipped={r.get('skipped','-')} {r.get('error','')}")


@cli.command()
@json_opt
def doctor(json_flag):
    """Check the environment (exit 1 if something is wrong)."""
    import importlib
    import urllib.request
    checks = []
    for mod in ["click", "rich", "cryptography", "websocket"]:
        try:
            importlib.import_module(mod)
            checks.append({"check": "dep:" + mod, "ok": True, "detail": "installed", "fix": None})
        except Exception as e:
            checks.append({"check": "dep:" + mod, "ok": False, "detail": str(e)[:80], "fix": "pip install " + mod})
    try:
        urllib.request.urlopen(cdp_url() + "/json/version", timeout=3).read()
        checks.append({"check": "cdp", "ok": True, "detail": cdp_url(), "fix": None})
    except Exception as e:
        checks.append({"check": "cdp", "ok": False, "detail": str(e)[:80], "fix": "start Chrome with --remote-debugging-port=9222, or: bountyops config set cdp http://127.0.0.1:9222"})
    from .config import vault_key_path
    ws = active_workspace()
    checks.append({"check": "workspace", "ok": bool(ws), "detail": ws or "none", "fix": "bountyops init <program>"})
    checks.append({"check": "vault", "ok": vault_key_path().exists() or bool(os.environ.get("BOUNTOPS_VAULT_PASSPHRASE")),
                   "detail": str(vault_key_path()), "fix": "bountyops vault set <name> --password x"})
    ok = all(x["ok"] for x in checks)
    if json_flag:
        click.echo(json.dumps({"ok": ok, "checks": checks}, indent=1))
    else:
        t = Table(box=box.SIMPLE_HEAD); t.add_column("check"); t.add_column("result"); t.add_column("detail", style="dim"); t.add_column("fix", style="dim")
        for x in checks:
            t.add_row(x["check"], Text("OK", style="green") if x["ok"] else Text("FAIL", style="red"), x["detail"] or "", "" if x["ok"] else (x["fix"] or ""))
        console.print(t)
    sys.exit(0 if ok else 1)


@cli.command()
@json_opt
def resume(json_flag):
    """Where you left off + the single next best action."""
    slug = slug_or_die()
    nx = core.next_action(slug)
    if json_flag:
        click.echo(json.dumps({"workspace": slug, "next": nx}, indent=1))
    else:
        console.print(Panel(f"[bold]{nx['action']}[/]\n[dim]{nx['why']}[/]\n\n[green]$[/] {nx['command']}", title=f"resume {slug}", border_style="dim"))


@cli.command()
@click.option("--max", "max_jobs", default=10, show_default=True)
@json_opt
def autopilot(max_jobs, json_flag):
    """Full agent loop: inbox -> hypotheses -> jobs -> worker -> candidates -> next."""
    steps = core.autopilot(slug_or_die(), max_jobs)
    if json_flag:
        click.echo(json.dumps(steps, indent=1))
    else:
        for s in steps:
            console.print(f"[bold]{s['step']}[/] " + json.dumps({k: v for k, v in s.items() if k != 'step'}, default=str)[:160])


@cli.command("quickstart")
@click.argument("slug")
@click.option("--scope", "scope_file", type=click.Path(exists=True), required=True)
@click.option("--cookie-a", type=click.Path(exists=True), default=None)
@click.option("--cookie-b", type=click.Path(exists=True), default=None)
@click.option("--platform", default=None)
@json_opt
def quickstart(slug, scope_file, cookie_a, cookie_b, platform, json_flag):
    """Zero-to-testing in one command (non-interactive)."""
    steps = []
    core.init_workspace(slug, slug, platform); set_active_workspace(slug)
    steps.append({"step": "workspace", "slug": slug})
    steps.append({"step": "scope", "imported": core.scope_import(slug, scope_file)})
    if cookie_a:
        core.identity_add(slug, "A", {"Cookie": Path(cookie_a).read_text().strip()}); steps.append({"step": "identity", "name": "A"})
    if cookie_b:
        core.identity_add(slug, "B", {"Cookie": Path(cookie_b).read_text().strip()}); steps.append({"step": "identity", "name": "B"})
    steps.append({"step": "next", "action": core.next_action(slug)})
    if json_flag:
        click.echo(json.dumps(steps, indent=1))
    else:
        for s in steps: console.print(f"[bold]{s['step']}[/] " + json.dumps({k: v for k, v in s.items() if k != 'step'}, default=str)[:160])


@cli.group()
def job():
    """Durable background job queue."""


@job.command("add")
@click.argument("module")
@click.argument("url", default="")
def job_add(module, url):
    """Queue a module run. Built-ins: headers cors open_redirect sensitive reflection authz; adapters: nuclei possession"""
    jid = core.job_add(slug_or_die(), module, url); console.print(f"[green]OK[/] queued job [bold]#{jid}[/] {module} {url}")


@job.command("list")
@json_opt
def job_list(json_flag):
    """List jobs."""
    data = core.jobs_list(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["id", "kind", "target", "state", "att", "error"]]
        for r in d:
            try: target = json.loads(r["payload"] or "{}").get("url", "")
            except Exception: target = ""
            st = Text(r["state"], style={"done": "green", "failed": "red", "running": "yellow", "queued": "dim"}.get(r["state"], ""))
            t.add_row(str(r["id"]), r["kind"], (target or "")[:50], st, str(r["attempts"]), (r["last_error"] or "")[:28])
        console.print(t)
    emit(data, show)


@job.command("run")
@click.option("--drain", is_flag=True)
def job_run(drain):
    """Execute queued jobs now."""
    n = 0
    while True:
        jid = core.job_run_once(); n += 1
        if jid is None or not drain: break
    if n == 0: console.print("[dim]queue empty[/]")


@cli.command()
@click.option("--once", is_flag=True)
@click.option("--concurrency", default=1, show_default=True, type=click.IntRange(1, 16))
def worker(once, concurrency):
    """Run the background worker (daemon loop; also runs due schedules)."""
    if once:
        core.worker_loop(once=True, concurrency=concurrency)
        return
    import time
    while True:
        core.worker_loop(once=True, concurrency=concurrency)
        for cmd in core.schedule_run_due():
            console.print(f"[bold]schedule[/] {cmd}")
        time.sleep(5)


@cli.command("modules")
def modules_cmd():
    """List available check modules (built-in + plugins)."""
    from .adapters import ADAPTERS
    mods = core.load_modules()
    t = Table(box=box.SIMPLE_HEAD); t.add_column("module"); t.add_column("source")
    for name in sorted(mods):
        src = "built-in" if name in core.BUILTIN_MODULES else ("adapter" if name in ADAPTERS else "plugin")
        t.add_row(name, src)
    console.print(t)


@cli.group()
def authz():
    """Access-control replay (IDOR / BOLA)."""


@authz.command("run")
@click.option("--limit", default=100, show_default=True)
@click.option("--unsafe-methods", is_flag=True, help="also replay state-changing requests (own accounts only)")
@click.option("--browser/--curl", "via_browser", default=None, help="browser-context replay (WAF-safe) or curl")
def authz_run(limit, unsafe_methods, via_browser):
    """Replay captured requests as every identity + anonymous."""
    from rich.progress import Progress, SpinnerColumn, TextColumn
    slug = slug_or_die()
    if via_browser is None:
        via_browser = (core.setting_get(slug, "replay_mode", "curl") == "browser")
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as prog:
        task = prog.add_task(f"replaying via {'browser' if via_browser else 'curl'}...", total=None)
        if via_browser:
            n = core.authz_run_browser(slug, limit, progress=lambda: prog.advance(task))
        else:
            n = core.authz_run(slug, limit, unsafe_methods, progress=lambda: prog.advance(task))
    cands = core.authz_candidates(slug)
    console.print(f"[green]OK[/] {n} replay(s)  [bold]{len(cands)}[/] candidate(s)")


@authz.command("matrix")
@json_opt
def authz_matrix(json_flag):
    """Endpoint x identity table."""
    data = core.authz_matrix(slug_or_die())
    def show(d):
        idents = sorted({r["identity"] for r in d}); eps = []
        for r in d:
            if r["endpoint"] not in eps: eps.append(r["endpoint"])
        t = Table(box=box.SIMPLE_HEAD); t.add_column("endpoint", overflow="fold", max_width=54)
        for i in idents: t.add_column(i)
        for ep in eps:
            cells = []
            for i in idents:
                v = next((x for x in d if x["endpoint"] == ep and x["identity"] == i), None)
                if not v: cells.append(Text("-", style="dim"))
                elif v["same_as_owner"]: cells.append(Text(f"{v['status']} SAME", style="bold red"))
                else: cells.append(Text(str(v["status"]), style="dim"))
            t.add_row(ep[:58], *cells)
        console.print(t)
    emit(data, show)


@authz.command("candidates")
@json_opt
def authz_candidates_cmd(json_flag):
    """Only the suspicious replays (another identity saw owner data)."""
    data = core.authz_candidates(slug_or_die())
    def show(d):
        if not d: console.print("[dim]none[/]"); return
        for r in d: console.print(f"[bold red]CANDIDATE[/] {r['endpoint']} as {r['identity']} -> {r['status']} [dim]{r['created_at']}[/]")
    emit(data, show)


@cli.group(invoke_without_command=True)
@click.pass_context
def finding(ctx):
    """Findings lifecycle."""
    if ctx.invoked_subcommand is None: ctx.invoke(finding_list)


@finding.command("list")
@json_opt
def finding_list(json_flag):
    """List findings."""
    data = core.findings_list(slug_or_die())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["id", "title", "sev", "state", "endpoint"]]
        for r in d: t.add_row(str(r["id"]), (r["title"] or "")[:50], r["severity"] or "", r["state"], (r["endpoint"] or "")[:40])
        console.print(t)
    emit(data, show)


@finding.command("add")
@click.argument("title")
@click.option("--severity", default="medium")
@click.option("--endpoint", default=None)
@click.option("--notes", default=None)
def finding_add(title, severity, endpoint, notes):
    """Create a finding."""
    fid = core.finding_add(slug_or_die(), title, severity, endpoint, notes)
    console.print(f"[green]OK[/] finding [bold]#{fid}[/] created")


@finding.command("state")
@click.argument("finding_id", type=int)
@click.argument("state", type=click.Choice(["candidate", "verified", "reported", "triaged", "duplicate", "rejected", "paid"]))
def finding_state(finding_id, state):
    """Update state."""
    core.finding_state(finding_id, state); console.print(f"[green]OK[/] finding #{finding_id} -> {state}")


@finding.command("gate")
@click.argument("finding_id", type=int)
def finding_gate(finding_id):
    """Pre-submission gate (5 checks)."""
    g = core.finding_gate(finding_id)
    if not g: raise click.ClickException("not found")
    t = Table(box=box.SIMPLE_HEAD, title=f"gate: finding #{finding_id}", title_justify="left"); t.add_column("check"); t.add_column("result")
    for name, ok in g["checks"]: t.add_row(name, Text("PASS", style="green") if ok else Text("OPEN", style="red"))
    console.print(t)
    v = g.get("verification")
    if v: console.print(f"[dim]last verification: {v['verdict']} ({v['match_type']}, {v['runs']} run(s))[/]")
    console.print("[green]gate clear[/]" if g["clear"] else "[yellow]not clear - fix OPEN items[/]")


@finding.command("cvss")
@click.argument("finding_id", type=int)
@click.option("--av", default="N", type=click.Choice(["N", "A", "L", "P"]))
@click.option("--ac", default="L", type=click.Choice(["L", "H"]))
@click.option("--pr", default="N", type=click.Choice(["N", "L", "H"]))
@click.option("--ui", default="N", type=click.Choice(["N", "R"]))
@click.option("--scope", "s", default="U", type=click.Choice(["U", "C"]))
@click.option("--conf", "cf", default="H", type=click.Choice(["H", "L", "N"]))
@click.option("--integ", "it", default="H", type=click.Choice(["H", "L", "N"]))
@click.option("--avail", "av2", default="H", type=click.Choice(["H", "L", "N"]))
def finding_cvss(finding_id, av, ac, pr, ui, s, cf, it, av2):
    """Compute CVSS 3.1 and store it on a finding."""
    from .cvss import band, base_score
    score = base_score(av, ac, pr, ui, s, cf, it, av2)
    c = connect(); c.execute("UPDATE findings SET cvss=? WHERE id=?", (str(score), finding_id)); c.commit(); c.close()
    console.print(f"CVSS 3.1 base: [bold]{score}[/] ({band(score)})")


@finding.command("draft")
@click.argument("finding_id", type=int)
@click.option("--format", "fmt", type=click.Choice(["h1", "bc", "intigriti"]), default="h1")
def finding_draft(finding_id, fmt):
    """Generate a report draft."""
    path = core.report_draft(finding_id, fmt)
    if not path: raise click.ClickException("not found")
    console.print(f"[green]OK[/] draft: [bold]{path}[/]")


@cli.command("verify")
@click.argument("finding_id", type=int)
@click.option("--owner", default=None, help="owner identity (default: workspace owner)")
@click.option("--attacker", default=None, help="identity that should NOT see the data")
@click.option("--runs", default=2, show_default=True, help="repetitions per identity")
@json_opt
def verify_cmd(finding_id, owner, attacker, runs, json_flag):
    """Reproduce a finding across identities and store the verdict."""
    from .verify import verify_finding
    try:
        res = verify_finding(finding_id, owner, attacker, runs)
    except (ValueError, core.ScopeViolation) as e:
        raise click.ClickException(str(e))
    if not res:
        raise click.ClickException("not found")
    if json_flag:
        click.echo(json.dumps(res, indent=1, default=str))
    else:
        style = "green" if res["confirmed"] else "yellow"
        console.print(f"[{style}]{res['verdict']}[/] finding #{finding_id}  stable={res['stable']} "
                      f"match={res['match_type']} anonymous_same={res['anonymous_same']} generic={res['generic']}")


@cli.command("import")
@click.argument("format", type=click.Choice(["sarif", "nuclei"]))
@click.argument("file", type=click.Path(exists=True))
@json_opt
def import_cmd(format, file, json_flag):
    """Import tool output (sarif / nuclei JSONL) as findings."""
    from .adapters import import_results, parse_nuclei_jsonl, parse_sarif
    text = Path(file).read_text(errors="replace")
    results = parse_sarif(text) if format == "sarif" else parse_nuclei_jsonl(text)
    res = import_results(slug_or_die(), results, source=format)
    if json_flag:
        click.echo(json.dumps(res))
    else:
        console.print(f"[green]OK[/] imported [bold]{res['imported']}[/] finding(s)  [dim]({res['skipped']} out of scope)[/]")


@cli.group()
def adapter():
    """External tools (nuclei, possession, ...)."""


@adapter.command("list")
@json_opt
def adapter_list_cmd(json_flag):
    """Installed external adapters."""
    from .adapters import adapter_list
    data = adapter_list()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); t.add_column("adapter"); t.add_column("binary"); t.add_column("installed"); t.add_column("what", max_width=56)
        for r in d: t.add_row(r["name"], r["binary"], Text("yes", style="green") if r["installed"] else Text("no", style="dim"), r["description"])
        console.print(t)
    emit(data, show)


@cli.command()
@json_opt
def evidence(json_flag):
    """List saved evidence (module results)."""
    data = core.evidence_list(active_workspace())
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["id", "kind", "summary", "path", "created"]]
        for r in d: t.add_row(str(r["id"]), r["kind"], (r["summary"] or "")[:50], r["path"], r["created_at"] or "")
        console.print(t)
    emit(data, show)


@cli.group()
def ledger():
    """Earnings ledger."""


@ledger.command("add")
@click.argument("amount", type=float)
@click.option("--platform", default=None)
@click.option("--severity", default=None)
@click.option("--state", default="pending")
def ledger_add(amount, platform, severity, state):
    """Record a bounty (pending/paid)."""
    core.ledger_add(slug_or_die(), amount, platform, severity, state)
    console.print("[green]OK[/] ledger: " + "$" + f"{amount:.2f} ({state})")


@ledger.command("list")
@json_opt
def ledger_list(json_flag):
    """List ledger entries."""
    data = core.ledger_list()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); [t.add_column(c) for c in ["id", "platform", "severity", "amount", "state", "created"]]
        for r in d: t.add_row(str(r["id"]), r["platform"] or "", r["severity"] or "", "$" + f"{r['amount']:.2f}", r["state"], r["created_at"])
        console.print(t)
    emit(data, show)


@ledger.command("summary")
@json_opt
def ledger_summary(json_flag):
    """Totals by state."""
    data = core.ledger_summary()
    def show(d):
        t = Table(box=box.SIMPLE_HEAD); t.add_column("state"); t.add_column("count"); t.add_column("total")
        for r in d: t.add_row(r["state"], str(r["n"]), "$" + f"{r['total']:.2f}")
        console.print(t)
    emit(data, show)


@cli.command("schema")
@click.option("--json", "as_json", is_flag=True, help="JSON output")
def schema_cmd(as_json):
    """Describe every command, argument and option (for agents)."""
    def walk(cmd, path, out):
        info = {"command": " ".join(path), "help": (cmd.help or "").strip()}
        params = []
        for p in cmd.params:
            entry = {"name": p.name}
            if isinstance(p, click.Option):
                dv = p.default
                if callable(dv): dv = None
                elif dv is not None: dv = str(dv)
                entry.update(kind="option", opts=list(p.opts) + list(p.secondary_opts), required=p.required,
                             default=dv, type=type(p.type).__name__)
            elif isinstance(p, click.Argument):
                entry.update(kind="argument", required=p.required, nargs=p.nargs)
            else:
                continue
            params.append(entry)
        info["params"] = params
        out.append(info)
        if isinstance(cmd, click.Group):
            for name, sub in cmd.commands.items():
                walk(sub, path + [name], out)
    out = []
    walk(cli, ["bountyops"], out)
    if as_json:
        click.echo(json.dumps(out, indent=1))
    else:
        for c in out: console.print(c["command"])


@cli.command("skill")
def skill_cmd():
    """Print the agent skill (SKILL.md)."""
    from .skills import SKILL_MD
    click.echo(SKILL_MD)


@cli.command("mcp")
def mcp_cmd():
    """Run the MCP server on stdio (for agent frameworks)."""
    from .mcp import serve
    serve()


@cli.group()
def config():
    """Global configuration."""


@config.command("path")
def config_path():
    """Show config/data locations."""
    console.print(f"home   {home()}")
    console.print(f"config {home() / 'config.json'}")
    console.print(f"db     {home() / 'bountyops.db'}")
    console.print(f"vault  {home() / 'vault.key'}")


@config.command("get")
def config_get():
    """Show config."""
    console.print_json(json.dumps(load_config()))


@config.command("set")
@click.argument("key")
@click.argument("value")
def config_set(key, value):
    """Set a config value (e.g. cdp http://127.0.0.1:9222)."""
    cfg = load_config(); cfg[key] = value; save_config(cfg)
    console.print(f"[green]OK[/] {key} = {value}")
