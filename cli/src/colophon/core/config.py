"""Optional TOML configuration at ~/.config/colophon/config.toml (env vars override)."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any

KNOWN_KEYS: dict[str, str] = {
    "public_meta": "bool",
    "seal": "bool",
    "auto_sync": "bool",
    "inject_comment": "bool",
    "remote": "str",
    "signing_key": "str",
}


def default_config_path() -> Path:
    explicit = os.environ.get("COLOPHON_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg_cfg).expanduser() if xdg_cfg else Path.home() / ".config"
    return base / "colophon" / "config.toml"


def load_config(path: Path | None = None) -> dict[str, Any]:
    cfg_path = path or default_config_path()
    if not cfg_path.is_file():
        return {}
    try:
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except OSError, tomllib.TOMLDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _format_toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def save_config(data: dict[str, Any], path: Path | None = None) -> Path:
    cfg_path = path or default_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{k} = {_format_toml_value(v)}" for k, v in sorted(data.items())]
    cfg_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return cfg_path


def parse_config_value(key: str, raw: str) -> bool | str:
    kind = KNOWN_KEYS.get(key)
    if kind is None:
        valid = ", ".join(sorted(KNOWN_KEYS))
        raise ValueError(f"Unknown config key {key!r} (valid: {valid})")
    if kind == "bool":
        lowered = raw.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"Expected boolean for {key} (true/false/on/off), got {raw!r}")
    return raw.strip()


def get_bool_setting(key: str, env_var: str, *, default: bool) -> bool:
    if env_var in os.environ:
        raw = os.environ[env_var].strip().lower()
        return raw not in ("0", "false", "no", "off", "")
    val = load_config().get(key)
    if isinstance(val, bool):
        return val
    return default


def get_str_setting(key: str, env_var: str, *, default: str | None = None) -> str | None:
    if env_var in os.environ:
        return os.environ[env_var].strip()
    val = load_config().get(key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return default
