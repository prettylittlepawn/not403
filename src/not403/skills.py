"""Shipped agent guidance."""
SKILL_MD = """# Not403 skill

Use Not403 when you are hunting a bug bounty program in a terminal.

## Golden path
1. not403 init <program> - one workspace per program.
2. not403 scope import <file> - load the official scope (H1 CSV, advanced JSON, TXT).
3. not403 scope check <url> - ALWAYS check before touching a URL.
4. not403 identity add A --cookie-file a.txt - each test account.
5. not403 capture --url <page> or not403 har import <har> --as A - real traffic.
6. not403 app endpoints - see what the app actually calls.
7. not403 hunt generate && not403 hunt list - ranked things to test.
8. not403 job add <module> <url> / not403 worker --once - run checks.
9. not403 authz run && not403 authz matrix - IDOR / broken access control.
10. not403 finding add ... && not403 finding gate <id> - before reporting.

## Per-program setup (each bounty differs)
  not403 program config set replay_mode browser   # WAF-safe replay via real Chrome
  not403 program config set rate_limit 2
  not403 program config list

## Browser-context replay
When the target is behind Cloudflare/Akamai, use browser replay so requests come
from the real Chrome with the right cookies:
  not403 authz run --browser
It snapshots and restores the browser cookie jar automatically.

## Rules
- Never test out of scope; the guard is the source of truth.
- GET-only replays unless --unsafe-methods on accounts you own.
- Prefer --json when parsing output.
- A 200 is not a finding: verify from the owning account first.
"""
