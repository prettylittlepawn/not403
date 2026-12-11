"""SQLite state: workspaces, scope, identities, vault, captures, endpoints, jobs, authz, findings, ledger."""
import sqlite3
from datetime import datetime, timezone

from .config import db_path

SCHEMA = """
CREATE TABLE IF NOT EXISTS workspaces (
  slug TEXT PRIMARY KEY, name TEXT, platform TEXT, created_at TEXT, notes TEXT
);
CREATE TABLE IF NOT EXISTS scope (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, pattern TEXT, kind TEXT DEFAULT 'in',
  asset_type TEXT, notes TEXT, UNIQUE(slug, pattern, kind)
);
CREATE TABLE IF NOT EXISTS identities (
  name TEXT, slug TEXT, headers TEXT, notes TEXT, created_at TEXT,
  PRIMARY KEY (slug, name)
);
CREATE TABLE IF NOT EXISTS vault (
  name TEXT PRIMARY KEY, blob BLOB, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, method TEXT, url TEXT, status INTEGER,
  req_headers TEXT, req_body TEXT, resp_headers TEXT, resp_body TEXT,
  captured_at TEXT, source TEXT
);
CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, host TEXT, method TEXT, template TEXT,
  params TEXT, hits INTEGER DEFAULT 0, UNIQUE(slug, host, method, template)
);
CREATE TABLE IF NOT EXISTS hypotheses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, endpoint TEXT, kind TEXT,
  rationale TEXT, score INTEGER DEFAULT 0, state TEXT DEFAULT 'open', created_at TEXT,
  UNIQUE(slug, endpoint, kind)
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, kind TEXT, payload TEXT,
  state TEXT DEFAULT 'queued', attempts INTEGER DEFAULT 0, max_attempts INTEGER DEFAULT 3,
  next_run_at TEXT, last_error TEXT, result TEXT, created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS authz_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, endpoint TEXT, identity TEXT,
  status INTEGER, same_as_owner INTEGER, response_hash TEXT, created_at TEXT, match_type TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, finding_id INTEGER,
  kind TEXT, path TEXT, summary TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, title TEXT, severity TEXT,
  endpoint TEXT, state TEXT DEFAULT 'candidate', verified INTEGER DEFAULT 0,
  created_at TEXT, notes TEXT,
  cvss TEXT, asset TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, format TEXT,
  path TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS profiles (
  platform TEXT, username TEXT, email TEXT, vault_key TEXT,
  has_totp INTEGER DEFAULT 0, notes TEXT, created_at TEXT,
  PRIMARY KEY (platform, username)
);
CREATE TABLE IF NOT EXISTS bo_config (
  slug TEXT, key TEXT, value TEXT, PRIMARY KEY (slug, key)
);
CREATE TABLE IF NOT EXISTS captures (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, imported_at TEXT
);
CREATE TABLE IF NOT EXISTS endpoint_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT, capture_id INTEGER, slug TEXT,
  host TEXT, method TEXT, template TEXT, params TEXT
);
CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, finding_id INTEGER, platform TEXT,
  severity TEXT, amount REAL, state TEXT, report_url TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS request_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT, method TEXT, url TEXT,
  status INTEGER, length INTEGER, error TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER, slug TEXT, endpoint TEXT,
  owner_identity TEXT, attacker_identity TEXT, runs INTEGER, stable INTEGER,
  same_data INTEGER, anonymous_same INTEGER, generic INTEGER, match_type TEXT,
  verdict TEXT, detail TEXT, created_at TEXT
);
"""

def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def connect() -> sqlite3.Connection:
    c = sqlite3.connect(db_path())
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    # lightweight migrations for existing installs
    for table, col, decl in [("authz_results", "match_type", "TEXT")]:
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})")]
        if col not in cols:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    return c

def rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql, args)]
