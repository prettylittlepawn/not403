"""Configuration and paths. Override the home with BOUNTOPS_HOME."""
import json
import os
from pathlib import Path


def home() -> Path:
    p = Path(os.environ.get("BOUNTOPS_HOME") or Path.home() / ".bountyops")
    p.mkdir(parents=True, exist_ok=True)
    return p

def db_path() -> Path:
    return home() / "bountyops.db"

def vault_key_path() -> Path:
    return home() / "vault.key"

def config_path() -> Path:
    return home() / "config.json"

def modules_dir() -> Path:
    d = home() / "modules"
    d.mkdir(exist_ok=True)
    return d

def load_config() -> dict:
    try:
        return json.loads(config_path().read_text())
    except Exception:
        return {}

def save_config(cfg: dict) -> None:
    config_path().write_text(json.dumps(cfg, indent=2))

def active_workspace() -> str | None:
    return load_config().get("active")

def set_active_workspace(slug: str) -> None:
    cfg = load_config(); cfg["active"] = slug; save_config(cfg)

def cdp_url() -> str:
    return os.environ.get("BOUNTOPS_CDP") or load_config().get("cdp") or "http://127.0.0.1:9222"
