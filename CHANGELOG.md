# Changelog

## 0.7.0
- renamed the project from BountyOps to Not403: package `not403`, CLI `not403`,
  home `~/.not403`, MCP server `not403`, env vars `NOT403_HOME` / `NOT403_CDP` /
  `NOT403_VAULT_PASSPHRASE`

## 0.6.0
- scope engine: wildcard/apex, CIDR, IP, host:port and URL path-prefix rules with
  deny precedence and reasoned IN/OUT/UNLISTED verdicts (scopegate semantics)
- scope is enforced on every request through one chokepoint (http + CDP replay),
  not just at import; `allow_out_of_scope` is an explicit opt-in
- request layer: per-request temp files (fixes the concurrent-worker corruption),
  per-host rate limiting (`program config set rate_limit N`) and a request ledger
- worker: atomic job claiming, so `--concurrency` actually runs jobs in parallel
- conductor adapters: run external tools as jobs (`nuclei`, `possession`) and
  import their JSONL/SARIF output as scope-checked findings; `not403 import`
  and `not403 adapter list`
- verification engine: `not403 verify <finding>` reproduces a lead across
  identities, checks stability/generic responses and stores evidence + verdict
- finding gate is now verification-backed: scope, evidence, cross-identity proof,
  stable runs, non-generic response, CVSS and duplicate clustering
- report drafts auto-fill reproduction and impact from the verification
- MCP: findings_list, finding_add, verify_finding, evidence_list, adapter_list
- adapters for gatecrash (access-control leads) and kai (ranked queue -> hypotheses)
- race module: HTTP/1.1 last-byte synchronization and HTTP/2 single-packet
  (optional `h2` via `pip install 'not403[race]'`); still opt-in with `unsafe: true`
- removed duplicated module definitions; tests for scope, chokepoint, verification,
  importers, adapters and concurrent workers

## 0.5.0
- browser-context replay: authz through the real Chrome (WAF-safe), cookie jar
  snapshot/restore, scheme+port aware
- per-program configuration: program config get/set/list (replay_mode, rate_limit, ...)
- program group restored in the product CLI (use/list/config)
- jwt module: real alg:none replay test

## 0.4.0 (agent-first usability)
- doctor: environment checks with JSON + exit codes
- quickstart: non-interactive workspace bootstrap
- resume / hunt next: single next-best-action for agents
- autopilot: inbox -> hypotheses -> jobs -> worker -> candidates -> next
- inbox scan: hot-folder import (HAR / Burp XML) from ~/.not403/inbox
- identity add --cookie-jar (Netscape cookies.txt / curl jar)
- har import-burp: Burp Suite XML importer

## 0.3.0
- capture: response bodies via CDP, scope-checked URLs
- authz: fuzzy response matching (volatile fields stripped), match_type recorded
- evidence: module results auto-saved and listed
- hunt: job dedupe, exploit-chain ranking
- modules: graphql, jwt, oauth, cookies, method_tamper, param_pollution,
  cache_poison, race, xss_context (15 total)
- agent contract: schema --json, skill, mcp (stdio JSON-RPC)
- reports: H1 / Bugcrowd / Intigriti templates, CVSS 3.1 calculator
- worker: --concurrency
- vault: passphrase mode (NOT403_VAULT_PASSPHRASE)
- app diff: new / removed / changed params between captures
- CI, docs, examples

## 0.2.0
- graphql/jwt/oauth/cookies modules, chain builder, scheduler, docs

## 0.1.0
- first release: workspace, scope guard, identities, vault, HAR import,
  endpoints, hypotheses, jobs/worker, authz matrix, findings gate, reports, ledger
