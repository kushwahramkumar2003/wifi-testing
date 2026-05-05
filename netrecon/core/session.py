"""
NetRecon session manager and persistent attack session tracking.
"""

import atexit
import json
import signal
import subprocess
import time
from dataclasses import dataclass, field, asdict
from datetime import UTC, datetime
from pathlib import Path
from netrecon.utils.console import console, print_info, print_success, print_warning, print_error
from netrecon.db.session_store import SessionStore


@dataclass
class AttackSession:
    session_id: str
    attack_type: str
    interface: str | None = None
    target_ip: str | None = None
    target_mac: str | None = None
    status: str = "initialized"
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    finished_at: str | None = None
    results: dict = field(default_factory=dict)
    output_files: list[str] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)

    def finish(self, status: str = "completed") -> None:
        self.status = status
        self.finished_at = datetime.now(UTC).isoformat()
        self.events.append({
            "timestamp": self.finished_at,
            "module": self.attack_type,
            "action": "session_finished",
            "result": status,
        })

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


class Session:
    """Global session state — tracks interface, mode, and cleanup."""

    def __init__(self):
        self.original_interface: str | None = None
        self.monitor_interface: str | None = None
        self.is_monitor_active: bool = False
        self.current_channel: int | None = None
        self.start_time: float = time.time()
        self._cleanup_registered = False
        self.output_dir = Path("output")
        self.session_dir = self.output_dir / "sessions"
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.store = SessionStore()
        self.active_attack: AttackSession | None = None

    def register_cleanup(self):
        """Register cleanup handlers for graceful exit."""
        if self._cleanup_registered:
            return
        self._cleanup_registered = True
        atexit.register(self.cleanup)
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum, frame):
        """Handle termination signals."""
        console.print("\n[warning]  Signal received, cleaning up...[/warning]")
        self.cleanup()
        raise SystemExit(0)

    def enable_monitor(self, interface: str) -> str | None:
        """Enable monitor mode and track state."""
        from netrecon.core.wifi_manager import enable_monitor
        self.original_interface = interface
        result = enable_monitor(interface)
        if result:
            self.monitor_interface = result
            self.is_monitor_active = True
        return result

    def disable_monitor(self) -> bool:
        """Disable monitor mode and restore managed."""
        if not self.is_monitor_active or not self.monitor_interface:
            return True
        from netrecon.core.wifi_manager import disable_monitor
        success = disable_monitor(self.monitor_interface)
        if success:
            self.is_monitor_active = False
            self.monitor_interface = None
        return success

    def set_channel(self, channel: int) -> bool:
        """Set channel on active monitor interface."""
        if not self.monitor_interface:
            print_error("No monitor interface active.")
            return False
        from netrecon.core.wifi_manager import set_channel
        if set_channel(self.monitor_interface, channel):
            self.current_channel = channel
            return True
        return False

    def get_monitor_iface(self) -> str:
        """Get current monitor interface or prompt to enable."""
        if self.is_monitor_active and self.monitor_interface:
            return self.monitor_interface
        return "wlan0mon"

    def get_uptime(self) -> str:
        """Get formatted session uptime."""
        elapsed = int(time.time() - self.start_time)
        mins, secs = divmod(elapsed, 60)
        hrs, mins = divmod(mins, 60)
        if hrs > 0:
            return f"{hrs}h {mins}m {secs}s"
        elif mins > 0:
            return f"{mins}m {secs}s"
        return f"{secs}s"

    def get_status_line(self) -> str:
        """Get a formatted status line for display."""
        parts = []
        if self.is_monitor_active:
            parts.append(f"[success]●[/success] Monitor: [key]{self.monitor_interface}[/key]")
        else:
            parts.append("[error]●[/error] Monitor: [muted]OFF[/muted]")
        if self.current_channel:
            parts.append(f"CH: [accent]{self.current_channel}[/accent]")
        if self.original_interface:
            parts.append(f"Dongle: [key]{self.original_interface}[/key]")
        parts.append(f"Uptime: [muted]{self.get_uptime()}[/muted]")
        if self.active_attack:
            parts.append(f"Session: [accent]{self.active_attack.attack_type}[/accent]")
        return "  │  ".join(parts)

    def start_attack_session(self, attack_type: str, interface: str | None = None,
                             target_ip: str | None = None, target_mac: str | None = None) -> AttackSession:
        session_id = f"{attack_type}-{int(time.time())}"
        self.active_attack = AttackSession(
            session_id=session_id,
            attack_type=attack_type,
            interface=interface,
            target_ip=target_ip,
            target_mac=target_mac,
            status="running",
        )
        self.active_attack.events.append({
            "timestamp": self.active_attack.started_at,
            "module": attack_type,
            "action": "session_started",
            "result": "running",
        })
        self._persist_attack_session(self.active_attack)
        return self.active_attack

    def complete_attack_session(self, results: dict | None = None,
                                output_files: list[str] | None = None,
                                status: str = "completed") -> AttackSession | None:
        if not self.active_attack:
            return None
        if results:
            self.active_attack.results.update(results)
        if output_files:
            self.active_attack.output_files.extend(output_files)
        self.active_attack.finish(status=status)
        self._persist_attack_session(self.active_attack)
        completed = self.active_attack
        self.active_attack = None
        return completed

    def record_attack_event(self, action: str, result: str,
                            module: str | None = None,
                            details: dict | None = None) -> AttackSession | None:
        if not self.active_attack:
            return None
        self.active_attack.events.append({
            "timestamp": datetime.now(UTC).isoformat(),
            "module": module or self.active_attack.attack_type,
            "action": action,
            "result": result,
            "details": details or {},
        })
        self._persist_attack_session(self.active_attack)
        return self.active_attack

    def resume_attack_session(self, session_id: str) -> AttackSession | None:
        path = self.session_dir / f"{session_id}.json"
        if not path.exists():
            return None
        data = json.loads(path.read_text())
        self.active_attack = AttackSession(**data)
        return self.active_attack

    def _persist_attack_session(self, attack: AttackSession) -> None:
        self.session_dir.mkdir(parents=True, exist_ok=True)
        path = self.session_dir / f"{attack.session_id}.json"
        path.write_text(attack.to_json())
        self.store.upsert(
            session_id=attack.session_id,
            attack_type=attack.attack_type,
            target_ip=attack.target_ip,
            target_mac=attack.target_mac,
            interface=attack.interface,
            status=attack.status,
            started_at=attack.started_at,
            finished_at=attack.finished_at,
            results_json=json.dumps(attack.results),
            output_files_json=json.dumps(attack.output_files),
        )

    def cleanup(self):
        """Restore everything to normal state on exit."""
        if self.is_monitor_active:
            console.print("\n[warning]  ⚠ Restoring managed mode before exit...[/warning]")
            try:
                self.disable_monitor()
                print_success("Monitor mode disabled. Network restored.")
            except Exception as e:
                print_error(f"Cleanup failed: {e}")
                # Last resort: try direct command
                if self.monitor_interface:
                    subprocess.run(
                        ["airmon-ng", "stop", self.monitor_interface],
                        capture_output=True, timeout=10,
                    )
                subprocess.run(
                    ["systemctl", "start", "NetworkManager"],
                    capture_output=True, timeout=10,
                )
        if self.active_attack and self.active_attack.status == "running":
            self.complete_attack_session(status="interrupted")

    def detect_wifi_dongles(self) -> list[dict]:
        """Detect all wireless interfaces / USB WiFi dongles.

        Returns list of dicts: name, driver, chipset, phy, mode, monitor_capable
        """
        dongles = []

        # Method 1: airmon-ng (best for monitor mode detection)
        try:
            result = subprocess.run(
                ["airmon-ng"],
                capture_output=True, text=True, timeout=10,
            )
            lines = result.stdout.strip().split("\n")
            for line in lines:
                line = line.strip()
                if not line or line.startswith("PHY") or line.startswith("---"):
                    continue
                parts = line.split("\t")
                parts = [p.strip() for p in parts if p.strip()]
                if len(parts) >= 3:
                    dongle = {
                        "phy": parts[0] if len(parts) > 0 else "?",
                        "name": parts[1] if len(parts) > 1 else "?",
                        "driver": parts[2] if len(parts) > 2 else "?",
                        "chipset": parts[3] if len(parts) > 3 else "Unknown",
                        "monitor_capable": True,
                        "mode": "managed",
                    }
                    # Check if already in monitor
                    try:
                        iwc = subprocess.run(
                            ["iwconfig", dongle["name"]],
                            capture_output=True, text=True, timeout=5,
                        )
                        if "Mode:Monitor" in iwc.stdout:
                            dongle["mode"] = "monitor"
                    except Exception:
                        pass
                    dongles.append(dongle)
        except Exception:
            pass

        # Method 2: iw dev fallback
        if not dongles:
            try:
                result = subprocess.run(
                    ["iw", "dev"],
                    capture_output=True, text=True, timeout=5,
                )
                current = {}
                for line in result.stdout.split("\n"):
                    line = line.strip()
                    if line.startswith("Interface"):
                        if current.get("name"):
                            dongles.append(current)
                        current = {
                            "name": line.split()[-1],
                            "phy": "?",
                            "driver": "?",
                            "chipset": "?",
                            "monitor_capable": False,
                            "mode": "managed",
                        }
                    elif "type" in line:
                        if "monitor" in line:
                            current["mode"] = "monitor"
                if current.get("name"):
                    dongles.append(current)
            except Exception:
                pass

        return dongles


# Global session instance
session = Session()
