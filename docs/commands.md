# BountyOps command reference (v0.2.0)

All listings accept `--json` (global flag or per-command). Data lives in `~/.bountyops/`
(override with `BOUNTOPS_HOME`).

## Workspace
| command | description |
|---|---|
| `bountyops init <slug> [--name N] [--platform P]` | create/select a workspace |
| `bountyops workspaces` | list workspaces |
| `bountyops use <slug>` | switch active workspace |

## Scope (guards every request)
| command | description |
|---|---|
| `bountyops scope import <file> [--kind in\|out]` | H1 CSV / advanced JSON / TXT |
| `bountyops scope add <pattern...> [--kind in\|out]` | add patterns |
| `bountyops scope check <url>` | ALLOWED / BLOCKED |
| `bountyops scope list` | list entries |

## Identities & vault
| command | description |
|---|---|
| `bountyops identity add <name> --header 'K: V' \| --cookie-file F` | test account |
| `bountyops identity list` | list |
| `bountyops vault set <name> [--email E --password P --totp T --notes N]` | encrypted login |
| `bountyops vault get <name> [--show]` | read (masked) |
| `bountyops vault list` / `vault rm <name>` | manage |

## Traffic
| command | description |
|---|---|
| `bountyops capture --url <u> [--url <u2>] [--cdp URL] [--out F] [--wait S]` | live Chrome -> HAR |
| `bountyops har import <file> [--as <identity>]` | scope-guarded import |
| `bountyops har list` | captured requests |
| `bountyops app endpoints` | endpoint inventory |

## Hunt
| command | description |
|---|---|
| `bountyops hunt generate` | hypotheses from endpoint shapes (11 rules) |
| `bountyops hunt list` | ranked hypotheses |
| `bountyops hunt enqueue [--max N]` | queue tests |
| `bountyops hunt chains` | ranked exploit-chain candidates |

## Jobs & modules
| command | description |
|---|---|
| `bountyops job add <module> <url>` | queue a module |
| `bountyops job list` / `job run [--drain]` | manage/execute |
| `bountyops worker [--once]` | daemon (also runs due schedules) |
| `bountyops modules` | built-in + plugin modules |

Modules: `headers cors open_redirect sensitive reflection authz graphql jwt oauth cookies`
plus plugins from the `bountyops.modules` entry point group or `~/.bountyops/modules/*.py`.

## Authorization replay
| command | description |
|---|---|
| `bountyops authz run [--limit N] [--unsafe-methods]` | replay as every identity + anonymous |
| `bountyops authz matrix` | endpoint x identity table |
| `bountyops authz candidates` | suspicious replays only |

## Findings & reports
| command | description |
|---|---|
| `bountyops finding add <title> [--severity S --endpoint E --notes N]` | create |
| `bountyops finding list` / `finding state <id> <state>` | manage |
| `bountyops finding gate <id>` | 5-check pre-submission gate |
| `bountyops finding draft <id> [--format h1\|bc\|intigriti]` | report draft |

## Ledger
| command | description |
|---|---|
| `bountyops ledger add <amount> [--platform P --severity S --state pending\|paid]` | record |
| `bountyops ledger list` / `ledger summary` | totals |

## Scheduler
| command | description |
|---|---|
| `bountyops schedule add <minutes> <command...>` | recurring command |
| `bountyops schedule list` / `schedule rm <id>` | manage |
| `bountyops schedule run-due` | run due schedules now |

## Config
| command | description |
|---|---|
| `bountyops config path` | locations (home, db, vault key) |
| `bountyops config get` / `config set <key> <value>` | settings (e.g. cdp) |

## Agent-first commands (v0.4.0)
| command | description |
|---|---|
| `bountyops doctor [--json]` | environment checks; exit 1 if something is missing (with fix hints) |
| `bountyops quickstart <slug> --scope <file> [--cookie-a F --cookie-b F --platform P]` | zero-to-testing, non-interactive |
| `bountyops resume [--json]` | where you left off + single next action |
| `bountyops hunt next [--json]` | the one best next action with reason |
| `bountyops autopilot [--max N] [--json]` | inbox -> hypotheses -> jobs -> worker -> candidates -> next |
| `bountyops inbox scan [--json]` | import HAR/XML dropped in ~/.bountyops/inbox |
| `bountyops har import-burp <xml> [--as NAME]` | Burp Suite XML export |
| `bountyops identity add <name> --cookie-jar <file>` | Netscape cookies.txt / curl jar |

## Per-program setup & browser replay (v0.5.0)
| command | description |
|---|---|
| `bountyops program use <slug>` / `program list` | switch / list programs |
| `bountyops program config set <key> <value>` | per-program settings (replay_mode, rate_limit, ...) |
| `bountyops program config get <key>` / `config list` | read settings |
| `bountyops authz run --browser` | replay through the real Chrome (WAF-safe; cookie jar snapshotted/restored) |
| `bountyops authz run --curl` | replay with curl (default) |
