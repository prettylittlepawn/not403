# Not403

**Scope-guarded, end-to-end bug bounty workbench for the terminal.**

One CLI from scope to submission gate: import a program's scope, keep your test
identities and credentials, capture real browser traffic, model the app's endpoints,
derive ranked hypotheses, replay requests as every identity to catch IDOR / broken
access control, queue safe checks on a durable worker, and gate a finding before you
burn a trial report.

Local-first: no cloud, no telemetry. Everything lives in `~/.not403/`.

## Install

```bash
pipx install not403      # or: pip install not403
```

## Quickstart

```bash
not403 init acme
not403 scope import scope.csv          # HackerOne CSV / JSON / TXT
not403 scope check https://api.acme.com
not403 identity add A --cookie-file a.txt
not403 identity add B --cookie-file b.txt
not403 vault set acme-A --email me@example.com --password '...'
not403 capture --cdp http://127.0.0.1:9222 --url https://app.acme.com --out acme.har
not403 har import acme.har --as A
not403 app endpoints
not403 hunt generate && not403 hunt list
not403 job add authz https://app.acme.com
not403 worker --once
not403 authz matrix
not403 finding add "IDOR on /api/invoices" --severity high --endpoint https://app.acme.com/api/invoices/42
not403 finding gate 1
```

## Why

Most tools do one slice. Not403 keeps one state for the whole engagement and
enforces the rules that actually matter: scope on every request, identities for
access-control testing, durable jobs, and a pre-submission gate.

## Design

- Scope guard: default deny, explicit exclusions always win
- Safe by default: GET-only replay unless you opt into state-changing tests
- Encrypted vault: Fernet, key at `~/.not403/vault.key` (0600)
- Extensible: check modules via the `not403.modules` entry point group
- Machine readable: every listing accepts `--json`

## License

MIT
