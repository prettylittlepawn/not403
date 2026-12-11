# BountyOps

**Scope-guarded, end-to-end bug bounty workbench for the terminal.**

One CLI from scope to submission gate: import a program's scope, keep your test
identities and credentials, capture real browser traffic, model the app's endpoints,
derive ranked hypotheses, replay requests as every identity to catch IDOR / broken
access control, queue safe checks on a durable worker, and gate a finding before you
burn a trial report.

Local-first: no cloud, no telemetry. Everything lives in `~/.bountyops/`.

## Install

```bash
pipx install bountyops      # or: pip install bountyops
```

## Quickstart

```bash
bountyops init acme
bountyops scope import scope.csv          # HackerOne CSV / JSON / TXT
bountyops scope check https://api.acme.com
bountyops identity add A --cookie-file a.txt
bountyops identity add B --cookie-file b.txt
bountyops vault set acme-A --email me@example.com --password '...'
bountyops capture --cdp http://127.0.0.1:9222 --url https://app.acme.com --out acme.har
bountyops har import acme.har --as A
bountyops app endpoints
bountyops hunt generate && bountyops hunt list
bountyops job add authz https://app.acme.com
bountyops worker --once
bountyops authz matrix
bountyops finding add "IDOR on /api/invoices" --severity high --endpoint https://app.acme.com/api/invoices/42
bountyops finding gate 1
```

## Why

Most tools do one slice. BountyOps keeps one state for the whole engagement and
enforces the rules that actually matter: scope on every request, identities for
access-control testing, durable jobs, and a pre-submission gate.

## Design

- Scope guard: default deny, explicit exclusions always win
- Safe by default: GET-only replay unless you opt into state-changing tests
- Encrypted vault: Fernet, key at `~/.bountyops/vault.key` (0600)
- Extensible: check modules via the `bountyops.modules` entry point group
- Machine readable: every listing accepts `--json`

## License

MIT
