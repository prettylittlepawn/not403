"""Shipped agent guidance."""
SKILL_MD = """# BountyOps skill

Use BountyOps when you are hunting a bug bounty program in a terminal.

## Golden path
1. bountyops init <program> - one workspace per program.
2. bountyops scope import <file> - load the official scope (H1 CSV, advanced JSON, TXT).
3. bountyops scope check <url> - ALWAYS check before touching a URL.
4. bountyops identity add A --cookie-file a.txt - each test account.
5. bountyops capture --url <page> or bountyops har import <har> --as A - real traffic.
6. bountyops app endpoints - see what the app actually calls.
7. bountyops hunt generate && bountyops hunt list - ranked things to test.
8. bountyops job add <module> <url> / bountyops worker --once - run checks.
9. bountyops authz run && bountyops authz matrix - IDOR / broken access control.
10. bountyops finding add ... && bountyops finding gate <id> - before reporting.

## Per-program setup (each bounty differs)
  bountyops program config set replay_mode browser   # WAF-safe replay via real Chrome
  bountyops program config set rate_limit 2
  bountyops program config list

## Browser-context replay
When the target is behind Cloudflare/Akamai, use browser replay so requests come
from the real Chrome with the right cookies:
  bountyops authz run --browser
It snapshots and restores the browser cookie jar automatically.

## Rules
- Never test out of scope; the guard is the source of truth.
- GET-only replays unless --unsafe-methods on accounts you own.
- Prefer --json when parsing output.
- A 200 is not a finding: verify from the owning account first.
"""
