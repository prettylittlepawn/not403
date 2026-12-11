# Not403 command reference (v0.2.0)

All listings accept `--json` (global flag or per-command). Data lives in `~/.not403/`
(override with `NOT403_HOME`).

## Workspace
| command | description |
|---|---|
| `not403 init <slug> [--name N] [--platform P]` | create/select a workspace |
| `not403 workspaces` | list workspaces |
| `not403 use <slug>` | switch active workspace |

## Scope (guards every request)
| command | description |
|---|---|
| `not403 scope import <file> [--kind in\|out]` | H1 CSV / advanced JSON / TXT |
| `not403 scope add <pattern...> [--kind in\|out]` | add patterns |
| `not403 scope check <url>` | ALLOWED / BLOCKED |
| `not403 scope list` | list entries |

## Identities & vault
| command | description |
|---|---|
| `not403 identity add <name> --header 'K: V' \| --cookie-file F` | test account |
| `not403 identity list` | list |
| `not403 vault set <name> [--email E --password P --totp T --notes N]` | encrypted login |
| `not403 vault get <name> [--show]` | read (masked) |
| `not403 vault list` / `vault rm <name>` | manage |

## Traffic
| command | description |
|---|---|
| `not403 capture --url <u> [--url <u2>] [--cdp URL] [--out F] [--wait S]` | live Chrome -> HAR |
| `not403 har import <file> [--as <identity>]` | scope-guarded import |
| `not403 har list` | captured requests |
| `not403 app endpoints` | endpoint inventory |

## Hunt
| command | description |
|---|---|
| `not403 hunt generate` | hypotheses from endpoint shapes (11 rules) |
| `not403 hunt list` | ranked hypotheses |
| `not403 hunt enqueue [--max N]` | queue tests |
| `not403 hunt chains` | ranked exploit-chain candidates |

## Jobs & modules
| command | description |
|---|---|
| `not403 job add <module> <url>` | queue a module |
| `not403 job list` / `job run [--drain]` | manage/execute |
| `not403 worker [--once]` | daemon (also runs due schedules) |
| `not403 modules` | built-in + plugin modules |

Modules: `headers cors open_redirect sensitive reflection authz graphql jwt oauth cookies`
plus plugins from the `not403.modules` entry point group or `~/.not403/modules/*.py`.

## Authorization replay
| command | description |
|---|---|
| `not403 authz run [--limit N] [--unsafe-methods]` | replay as every identity + anonymous |
| `not403 authz matrix` | endpoint x identity table |
| `not403 authz candidates` | suspicious replays only |

## Findings & reports
| command | description |
|---|---|
| `not403 finding add <title> [--severity S --endpoint E --notes N]` | create |
| `not403 finding list` / `finding state <id> <state>` | manage |
| `not403 finding gate <id>` | 5-check pre-submission gate |
| `not403 finding draft <id> [--format h1\|bc\|intigriti]` | report draft |

## Ledger
| command | description |
|---|---|
| `not403 ledger add <amount> [--platform P --severity S --state pending\|paid]` | record |
| `not403 ledger list` / `ledger summary` | totals |

## Scheduler
| command | description |
|---|---|
| `not403 schedule add <minutes> <command...>` | recurring command |
| `not403 schedule list` / `schedule rm <id>` | manage |
| `not403 schedule run-due` | run due schedules now |

## Config
| command | description |
|---|---|
| `not403 config path` | locations (home, db, vault key) |
| `not403 config get` / `config set <key> <value>` | settings (e.g. cdp) |

## Agent-first commands (v0.4.0)
| command | description |
|---|---|
| `not403 doctor [--json]` | environment checks; exit 1 if something is missing (with fix hints) |
| `not403 quickstart <slug> --scope <file> [--cookie-a F --cookie-b F --platform P]` | zero-to-testing, non-interactive |
| `not403 resume [--json]` | where you left off + single next action |
| `not403 hunt next [--json]` | the one best next action with reason |
| `not403 autopilot [--max N] [--json]` | inbox -> hypotheses -> jobs -> worker -> candidates -> next |
| `not403 inbox scan [--json]` | import HAR/XML dropped in ~/.not403/inbox |
| `not403 har import-burp <xml> [--as NAME]` | Burp Suite XML export |
| `not403 identity add <name> --cookie-jar <file>` | Netscape cookies.txt / curl jar |

## Per-program setup & browser replay (v0.5.0)
| command | description |
|---|---|
| `not403 program use <slug>` / `program list` | switch / list programs |
| `not403 program config set <key> <value>` | per-program settings (replay_mode, rate_limit, ...) |
| `not403 program config get <key>` / `config list` | read settings |
| `not403 authz run --browser` | replay through the real Chrome (WAF-safe; cookie jar snapshotted/restored) |
| `not403 authz run --curl` | replay with curl (default) |
