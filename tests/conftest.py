from __future__ import annotations

from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture()
def temp_config(tmp_path: Path) -> Path:
    path = tmp_path / "config.json"
    path.write_text(
        """
        {
          "version": "2.0",
          "interface": "wlan0",
          "output_dir": "output",
          "log_level": "INFO",
          "hardware": {
            "primary_band": "2.4ghz",
            "preferred_channels_24ghz": [1, 6, 11],
            "scan_dwell_seconds": 5
          }
        }
        """
    )
    return path
