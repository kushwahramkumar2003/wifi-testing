"""
NetRecon — Session Manager
Tracks active interface, monitor mode state, and handles cleanup on exit.
"""

import atexit
import signal
import subprocess
import time
from netrecon.utils.console import console, print_info, print_success, print_warning, print_error


class Session:
    """Global session state — tracks interface, mode, and cleanup."""

    def __init__(self):
        self.original_interface: str | None = None
        self.monitor_interface: str | None = None
        self.is_monitor_active: bool = False
        self.current_channel: int | None = None
        self.start_time: float = time.time()
        self._cleanup_registered = False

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
        return "  │  ".join(parts)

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
