"""
NetRecon configuration loader and validator.
"""

from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path
from typing import Any


DEFAULT_CONFIG: dict[str, Any] = {
    "version": "2.0",
    "interface": "wlan0",
    "monitor_interface": "wlan0mon",
    "output_dir": "output",
    "log_level": "INFO",
    "auto_cleanup": True,
    "wordlist_dir": "wordlists",
    "default_wordlist": "wordlists/rockyou.txt",
    "hardware": {
        "primary_band": "2.4ghz",
        "adapter_label": "",
        "driver_hint": "",
        "supports_monitor_mode": True,
        "supports_packet_injection": False,
        "preferred_channels_24ghz": [1, 6, 11],
        "scan_dwell_seconds": 6,
    },
    "modules": {
        "adapter_audit": {"enabled": True},
        "passive_scan": {"enabled": True, "duration": 15},
        "session_logging": {"enabled": True},
    },
    "cracking": {
        "wordlist_dir": "wordlists",
        "hashcat_rules": [],
        "gpu_enabled": False,
    },
    "reporting": {
        "format": ["html", "json"],
        "auto_open": False,
    },
    "tool_paths": {
        "aircrack-ng": "",
        "airmon-ng": "",
        "airodump-ng": "",
        "aireplay-ng": "",
        "hashcat": "",
        "iwconfig": "",
        "iw": "",
    },
}

_ENV_PREFIX = "NETRECON_"
_VALID_LOG_LEVELS = {"DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL"}


class ConfigError(ValueError):
    """Raised when the NetRecon config is invalid."""


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _set_nested(config: dict[str, Any], dotted_key: str, raw_value: str) -> None:
    keys = dotted_key.split(".")
    node = config
    for key in keys[:-1]:
        child = node.get(key)
        if child is None:
            child = {}
            node[key] = child
        if not isinstance(child, dict):
            raise ConfigError(f"Cannot assign nested override to non-object key '{dotted_key}'")
        node = child
    node[keys[-1]] = _coerce_scalar(raw_value)


def _coerce_scalar(value: str) -> Any:
    normalized = value.strip()
    lowered = normalized.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered == "null":
        return None
    try:
        if "." in normalized:
            return float(normalized)
        return int(normalized)
    except ValueError:
        return normalized


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if str(config.get("version")) != "2.0":
        errors.append("version must be '2.0'")
    if not isinstance(config.get("output_dir"), str) or not config["output_dir"].strip():
        errors.append("output_dir must be a non-empty string")
    if config.get("log_level") not in _VALID_LOG_LEVELS:
        errors.append(f"log_level must be one of {sorted(_VALID_LOG_LEVELS)}")

    hardware = config.get("hardware", {})
    if not isinstance(hardware, dict):
        errors.append("hardware must be an object")
    else:
        band = str(hardware.get("primary_band", "")).lower()
        if band not in {"2.4ghz", "5ghz", "dual-band"}:
            errors.append("hardware.primary_band must be 2.4ghz, 5ghz, or dual-band")
        dwell = hardware.get("scan_dwell_seconds", 0)
        if not isinstance(dwell, int) or dwell < 1 or dwell > 120:
            errors.append("hardware.scan_dwell_seconds must be an integer between 1 and 120")
        preferred = hardware.get("preferred_channels_24ghz", [])
        if not isinstance(preferred, list) or not all(isinstance(ch, int) for ch in preferred):
            errors.append("hardware.preferred_channels_24ghz must be a list of integers")

    if errors:
        raise ConfigError("Invalid config.json:\n- " + "\n- ".join(errors))
    return config


class ConfigManager:
    """Load, merge, validate, and expose NetRecon configuration."""

    def __init__(self, config_path: str | Path = "config.json", env_path: str | Path = ".env"):
        self.config_path = Path(config_path)
        self.env_path = Path(env_path)
        self._config: dict[str, Any] | None = None

    def load(self, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        _load_env_file(self.env_path)

        config = deepcopy(DEFAULT_CONFIG)
        if self.config_path.exists():
            user_config = json.loads(self.config_path.read_text())
            if not isinstance(user_config, dict):
                raise ConfigError("config.json must contain a top-level JSON object")
            config = _deep_merge(config, user_config)

        env_output = os.getenv(f"{_ENV_PREFIX}OUTPUT_DIR")
        env_log_level = os.getenv(f"{_ENV_PREFIX}LOG_LEVEL")
        env_interface = os.getenv(f"{_ENV_PREFIX}INTERFACE")
        if env_output:
            config["output_dir"] = env_output
        if env_log_level:
            config["log_level"] = env_log_level.upper()
        if env_interface:
            config["interface"] = env_interface

        if overrides:
            config = _deep_merge(config, overrides)

        self._config = validate_config(config)
        self.ensure_runtime_dirs()
        return self._config

    def ensure_runtime_dirs(self) -> None:
        config = self._config or DEFAULT_CONFIG
        root_dir = self.config_path.resolve().parent
        base_dir = Path(config["output_dir"])
        if not base_dir.is_absolute():
            base_dir = root_dir / base_dir
        for relative in ("captures", "sessions", "logs", "reports"):
            (base_dir / relative).mkdir(parents=True, exist_ok=True)
        wordlist_dir = Path(config["wordlist_dir"])
        if not wordlist_dir.is_absolute():
            wordlist_dir = root_dir / wordlist_dir
        wordlist_dir.mkdir(parents=True, exist_ok=True)
        Path("netrecon/profiles").mkdir(parents=True, exist_ok=True)

    def get(self) -> dict[str, Any]:
        if self._config is None:
            return self.load()
        return self._config

    def apply_override_strings(self, assignments: list[str]) -> dict[str, Any]:
        config = self.get()
        updated = deepcopy(config)
        for assignment in assignments:
            if "=" not in assignment:
                raise ConfigError(f"Override must use key=value format: {assignment}")
            key, raw_value = assignment.split("=", 1)
            _set_nested(updated, key.strip(), raw_value)
        self._config = validate_config(updated)
        self.ensure_runtime_dirs()
        return self._config


config_manager = ConfigManager()
