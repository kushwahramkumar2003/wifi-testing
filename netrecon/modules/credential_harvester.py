"""
NetRecon — Credential Harvester
Post-processor that attaches to PacketSniffer and logs/deduplicates
credentials extracted from FTP, SMTP, HTTP Basic Auth, and Telnet.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from netrecon.utils.console import console


class CredentialHarvester:
    """Attach to a PacketSniffer to automatically log extracted credentials.

    Features
    --------
    * Deduplicates repeated captures of the same user/pass/protocol pair.
    * Writes a running JSON log to ``output/sessions/<id>/credentials.json``.
    * Fires a Rich console alert in real-time for each new unique credential.

    Usage::

        harvester = CredentialHarvester(session_dir="output/sessions/abc123")
        sniffer = PacketSniffer("eth0", on_credential=harvester.handle)
        sniffer.start()
    """

    def __init__(self, session_dir: str = "output/sessions/harvest"):
        self.session_dir = Path(session_dir)
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self._cred_file = self.session_dir / "credentials.json"
        self._seen:  set[str]  = set()    # dedup keys
        self._creds: list[dict] = []

        # Load any existing creds from a resumed session
        if self._cred_file.exists():
            try:
                self._creds = json.loads(self._cred_file.read_text())
                for c in self._creds:
                    self._seen.add(self._key(c))
            except Exception:
                pass

    # ── Public API ────────────────────────────────────────────────────────────

    def handle(self, pp) -> None:
        """Callback — pass this to PacketSniffer(on_credential=...).

        Args:
            pp: A ``ParsedPacket`` whose ``cred`` field is not None.
        """
        if not pp.cred:
            return

        user = pp.cred.get("user", "").strip()
        pwd  = pp.cred.get("pass", "").strip()
        if not user and not pwd:
            return

        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "protocol":  pp.protocol,
            "src_ip":    pp.src_ip,
            "dst_ip":    pp.dst_ip,
            "user":      user,
            "pass":      pwd,
        }
        key = self._key(entry)
        if key in self._seen:
            return   # duplicate — skip

        self._seen.add(key)
        self._creds.append(entry)
        self._persist()
        self._alert(entry)

    def get_all(self) -> list[dict]:
        """Return all harvested credentials."""
        return list(self._creds)

    def count(self) -> int:
        return len(self._creds)

    # ── Internal ─────────────────────────────────────────────────────────────

    @staticmethod
    def _key(entry: dict) -> str:
        return f"{entry['protocol']}|{entry['src_ip']}|{entry['user']}|{entry['pass']}"

    def _persist(self) -> None:
        try:
            self._cred_file.write_text(json.dumps(self._creds, indent=2))
        except Exception:
            pass

    def _alert(self, entry: dict) -> None:
        console.print(
            f"[bold red]  🔑 CREDENTIAL FOUND[/bold red]  "
            f"[cyan]{entry['protocol']}[/cyan]  "
            f"[dim]{entry['src_ip']} → {entry['dst_ip']}[/dim]  "
            f"[bold white]{entry['user']}[/bold white]:[bold yellow]{entry['pass']}[/bold yellow]"
        )
