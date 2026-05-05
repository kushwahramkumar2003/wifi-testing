from __future__ import annotations

from pathlib import Path

import pytest

from netrecon.config_manager import ConfigError, ConfigManager


def test_load_config_creates_runtime_directories(temp_config: Path, tmp_path: Path):
    manager = ConfigManager(config_path=temp_config, env_path=tmp_path / ".env")
    config = manager.load()
    assert config["version"] == "2.0"
    assert (tmp_path / "output" / "sessions").exists()


def test_override_string_updates_nested_values(temp_config: Path, tmp_path: Path):
    manager = ConfigManager(config_path=temp_config, env_path=tmp_path / ".env")
    manager.load()
    updated = manager.apply_override_strings(["hardware.scan_dwell_seconds=9", "log_level=DEBUG"])
    assert updated["hardware"]["scan_dwell_seconds"] == 9
    assert updated["log_level"] == "DEBUG"


def test_invalid_band_is_rejected(temp_config: Path, tmp_path: Path):
    manager = ConfigManager(config_path=temp_config, env_path=tmp_path / ".env")
    manager.load()
    with pytest.raises(ConfigError):
        manager.apply_override_strings(["hardware.primary_band=6ghz"])
