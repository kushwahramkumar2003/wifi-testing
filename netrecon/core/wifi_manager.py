"""
NetRecon — WiFi Manager
Monitor mode control, channel management, and network scanning via aircrack-ng suite.
"""

import subprocess
import csv
import os
import time
import signal
import tempfile
from netrecon.utils.console import (
    console, print_success, print_error, print_info, print_warning, make_table
)


def enable_monitor(interface: str) -> str | None:
    """Enable monitor mode using iw directly (more reliable than airmon-ng on rtw88).

    Method: bring interface DOWN → set type monitor → bring UP.
    This works correctly with rtw88/rtl8821ce drivers where airmon-ng
    sets monitor mode but frames aren't captured.
    """
    # Kill interfering processes first
    print_info("Killing interfering processes...")
    subprocess.run(["airmon-ng", "check", "kill"], capture_output=True, timeout=10)
    subprocess.run(["systemctl", "stop", "NetworkManager"], capture_output=True, timeout=10)
    subprocess.run(["pkill", "-f", "wpa_supplicant"], capture_output=True, timeout=5)

    # Bring interface DOWN
    print_info(f"Bringing {interface} down...")
    subprocess.run(["ip", "link", "set", interface, "down"], capture_output=True, timeout=5)
    time.sleep(0.5)

    # Set monitor mode via iw (more reliable for rtw88)
    print_info(f"Setting {interface} to monitor mode (via iw)...")
    r = subprocess.run(
        ["iw", "dev", interface, "set", "type", "monitor"],
        capture_output=True, text=True, timeout=10,
    )

    if r.returncode != 0:
        print_warning(f"iw method failed ({r.stderr.strip()}), trying airmon-ng...")
        # Fallback to airmon-ng
        r2 = subprocess.run(
            ["airmon-ng", "start", interface],
            capture_output=True, text=True, timeout=15,
        )
        if r2.returncode != 0:
            print_error("Both iw and airmon-ng failed.")
            subprocess.run(["systemctl", "start", "NetworkManager"], capture_output=True, timeout=10)
            return None

    # Bring interface UP
    print_info(f"Bringing {interface} up in monitor mode...")
    subprocess.run(["ip", "link", "set", interface, "up"], capture_output=True, timeout=5)
    time.sleep(1)

    # Verify monitor mode is active
    check = subprocess.run(["iwconfig", interface], capture_output=True, text=True, timeout=5)
    if "Mode:Monitor" in check.stdout:
        print_success(f"Monitor mode confirmed: {interface}")
        return interface

    # Fallback: check all interfaces
    iw_result = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5)
    current_iface = None
    for line in iw_result.stdout.split("\n"):
        line = line.strip()
        if line.startswith("Interface"):
            current_iface = line.split()[-1]
        elif "type monitor" in line and current_iface:
            subprocess.run(["ip", "link", "set", current_iface, "up"], capture_output=True, timeout=5)
            print_success(f"Monitor mode active: {current_iface}")
            return current_iface

    print_warning("Monitor mode set but could not confirm. Interface may still work.")
    return interface



def disable_monitor(interface: str) -> bool:
    """Disable monitor mode and restore managed mode.

    Args:
        interface: Monitor interface name (e.g., wlan0mon)

    Returns:
        True if successful
    """
    print_info(f"Disabling monitor mode on {interface}...")
    result = subprocess.run(
        ["airmon-ng", "stop", interface],
        capture_output=True, text=True, timeout=15
    )

    if result.returncode != 0:
        print_error(f"Failed to disable monitor mode: {result.stderr}")
        return False

    # Restart NetworkManager
    print_info("Restarting NetworkManager...")
    subprocess.run(
        ["systemctl", "start", "NetworkManager"],
        capture_output=True, text=True, timeout=10
    )

    print_success("Monitor mode disabled. Managed mode restored.")
    return True


def set_channel(interface: str, channel: int) -> bool:
    """Set the wireless interface to a specific channel.

    Args:
        interface: Monitor mode interface
        channel: WiFi channel number

    Returns:
        True if successful
    """
    result = subprocess.run(
        ["iw", "dev", interface, "set", "channel", str(channel)],
        capture_output=True, text=True, timeout=5
    )
    if result.returncode == 0:
        print_success(f"Channel set to {channel} on {interface}")
        return True
    else:
        print_error(f"Failed to set channel: {result.stderr}")
        return False


def is_monitor_mode(interface: str) -> bool:
    """Check if an interface is in monitor mode."""
    try:
        r = subprocess.run(["iwconfig", interface], capture_output=True, text=True, timeout=5)
        return "Mode:Monitor" in r.stdout
    except Exception:
        pass
    try:
        r = subprocess.run(["iw", "dev", interface, "info"], capture_output=True, text=True, timeout=5)
        return "type monitor" in r.stdout
    except Exception:
        return False


def scan_networks(interface: str, duration: int = 15) -> list[dict]:
    """Scan for nearby WiFi networks. Auto-detects mode.

    - Monitor mode → uses airodump-ng (more detailed, shows hidden)
    - Managed mode → uses 'iw dev scan' (no monitor needed)

    Args:
        interface: Wireless interface name
        duration: Scan duration in seconds

    Returns:
        List of network dicts
    """
    if is_monitor_mode(interface):
        print_info(f"[monitor mode] Scanning with airodump-ng for {duration}s...")
        return _scan_airodump(interface, duration)
    else:
        print_info(f"[managed mode] Scanning with iw on {interface}...")
        print_info("Tip: Enable monitor mode for more detailed results.")
        return _scan_iw(interface)


def _kill_interference() -> list[str]:
    """Kill processes that interfere with airodump-ng.

    Returns list of services stopped (so we can restart them after scan).
    """
    stopped = []

    # First try airmon-ng check kill
    subprocess.run(["airmon-ng", "check", "kill"], capture_output=True, timeout=10)

    # Check if NetworkManager is still running and stop it properly
    nm_check = subprocess.run(
        ["systemctl", "is-active", "NetworkManager"],
        capture_output=True, text=True, timeout=5,
    )
    if nm_check.stdout.strip() == "active":
        print_info("Stopping NetworkManager...")
        subprocess.run(["systemctl", "stop", "NetworkManager"], capture_output=True, timeout=10)
        stopped.append("NetworkManager")

    # Also kill wpa_supplicant directly
    subprocess.run(["pkill", "-f", "wpa_supplicant"], capture_output=True, timeout=5)
    subprocess.run(["pkill", "-f", "dhclient"], capture_output=True, timeout=5)

    return stopped


def _restore_interference(stopped: list[str]):
    """Restart services stopped before scan."""
    for svc in stopped:
        print_info(f"Restarting {svc}...")
        subprocess.run(["systemctl", "start", svc], capture_output=True, timeout=10)


def _scan_airodump(interface: str, duration: int = 15) -> list[dict]:
    """Scan using airodump-ng (requires monitor mode). Streams stderr to TUI log."""
    output_prefix = os.path.join(tempfile.mkdtemp(), "scan")

    # TUI integration
    try:
        from netrecon.utils.tui import tui as _tui
        _tui_on = _tui.is_active
    except Exception:
        _tui_on = False
        _tui = None

    if not _tui_on:
        console.print("[muted]  Press Ctrl+C to stop early[/muted]")

    print_info("Stopping interfering processes (NetworkManager, wpa_supplicant)...")
    stopped_services = _kill_interference()

    subprocess.run(["ip", "link", "set", interface, "up"], capture_output=True, timeout=5)
    time.sleep(1)

    check = subprocess.run(["ip", "link", "show", interface], capture_output=True, text=True, timeout=5)
    state = "UP" if "state UP" in check.stdout else "DOWN/UNKNOWN"
    print_info(f"{interface} state: {state}")

    if "DOWN" in state or "UNKNOWN" in state:
        subprocess.run(["rfkill", "unblock", "wifi"], capture_output=True, timeout=5)
        subprocess.run(["ip", "link", "set", interface, "up"], capture_output=True, timeout=5)

    cmd = [
        "airodump-ng",
        "--write", output_prefix,
        "--output-format", "csv",
        "--write-interval", "1",
        interface,
    ]

    if _tui_on and _tui:
        _tui.log_cmd(cmd)
        _tui.set_status(f"Scanning on {interface} for {duration}s...", pct=0)
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        _tui.pipe_process(proc, out_style="dim white", err_style="yellow")
        err_file = None
    else:
        print_info(f"Running: {' '.join(cmd)}")
        err_file = output_prefix + "_stderr.log"
        with open(err_file, "w") as ef:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=ef)

    # Check if process died immediately
    time.sleep(2)
    if proc.poll() is not None:
        err_msg = "unknown error"
        if err_file and os.path.exists(err_file):
            with open(err_file) as ef:
                err_msg = ef.read().strip() or err_msg
        print_error(f"airodump-ng failed: {err_msg}")
        if err_file and os.path.exists(err_file):
            os.remove(err_file)
        _restore_interference(stopped_services)
        return []

    try:
        if _tui_on and _tui:
            # Update progress bar while waiting
            for i in range(max(1, duration - 2)):
                time.sleep(1)
                pct = ((i + 1) / max(1, duration - 2)) * 100
                _tui.set_status(f"Scanning on {interface}... {i+2}/{duration}s", pct=pct)
        else:
            time.sleep(max(0, duration - 2))
    except KeyboardInterrupt:
        print_warning("Scan interrupted by user")
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    if _tui_on and _tui:
        _tui.set_status("Parsing scan results...", pct=99)
    elif err_file and os.path.exists(err_file):
        with open(err_file) as ef:
            errors = ef.read().strip()
        if errors:
            for line in errors.split("\n"):
                line = line.strip()
                if line and not line.startswith("CH") and not line.startswith("Elapsed"):
                    console.print(f"[warning]  airodump: {line[:120]}[/warning]")
        os.remove(err_file)

    csv_file = f"{output_prefix}-01.csv"

    if not os.path.exists(csv_file):
        print_error("No CSV output created.")
        print_info(f"Try manually: sudo airodump-ng {interface}")
        return []

    csv_size = os.path.getsize(csv_file)
    print_info(f"CSV size: {csv_size} bytes")
    networks = _parse_airodump_csv(csv_file)

    if not networks and csv_size > 0:
        print_warning("CSV has data but no networks parsed.")

    for ext in ["-01.csv", "-01.cap", "-01.kismet.csv", "-01.kismet.netxml", "-01.log.csv"]:
        path = f"{output_prefix}{ext}"
        if os.path.exists(path):
            os.remove(path)

    _restore_interference(stopped_services)
    print_success(f"Found {len(networks)} network(s)")
    return networks


def _scan_iw(interface: str) -> list[dict]:
    """Scan using 'iw dev <iface> scan' (works in managed mode).

    This is the fallback when monitor mode is not active.
    """
    console.print("[muted]  Running iw scan (may take a few seconds)...[/muted]")

    try:
        result = subprocess.run(
            ["iw", "dev", interface, "scan"],
            capture_output=True, text=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        print_error("Scan timed out.")
        return []

    if result.returncode != 0:
        stderr = result.stderr.strip()
        if "busy" in stderr.lower() or "resource busy" in stderr.lower():
            print_warning("Interface busy. Trying with trigger scan...")
            # Try trigger scan first
            subprocess.run(["iw", "dev", interface, "scan", "trigger"],
                           capture_output=True, timeout=5)
            time.sleep(3)
            try:
                result = subprocess.run(
                    ["iw", "dev", interface, "scan", "dump"],
                    capture_output=True, text=True, timeout=15,
                )
            except subprocess.TimeoutExpired:
                print_error("Scan dump timed out.")
                return []
        elif "network is down" in stderr.lower():
            print_error(f"Interface {interface} is DOWN. Bring it up first:")
            print_info(f"  sudo ip link set {interface} up")
            return []
        else:
            print_error(f"Scan failed: {stderr}")
            return []

    networks = _parse_iw_scan(result.stdout)
    print_success(f"Found {len(networks)} network(s)")
    return networks


def _parse_iw_scan(output: str) -> list[dict]:
    """Parse 'iw dev scan' output into network dicts."""
    import re
    networks = []
    current = None

    for line in output.split("\n"):
        line_stripped = line.strip()

        # New BSS entry
        if line.startswith("BSS "):
            if current and current.get("bssid"):
                networks.append(current)
            bssid_match = re.match(r"BSS ([0-9a-f:]{17})", line)
            current = {
                "bssid": bssid_match.group(1) if bssid_match else "??",
                "essid": "", "channel": "?", "power": "?",
                "encryption": "OPN", "cipher": "", "auth": "",
                "frequency": "", "data": "0",
            }
            continue

        if current is None:
            continue

        if line_stripped.startswith("SSID:"):
            current["essid"] = line_stripped[5:].strip()
        elif line_stripped.startswith("signal:"):
            # e.g. "signal: -45.00 dBm"
            sig_match = re.search(r"(-?\d+)", line_stripped)
            if sig_match:
                current["power"] = sig_match.group(1)
        elif line_stripped.startswith("freq:"):
            current["frequency"] = line_stripped.split(":")[1].strip()
            # Derive channel from frequency
            freq = int(current["frequency"]) if current["frequency"].isdigit() else 0
            current["channel"] = str(_freq_to_channel(freq))
        elif line_stripped.startswith("DS Parameter set: channel"):
            ch_match = re.search(r"channel (\d+)", line_stripped)
            if ch_match:
                current["channel"] = ch_match.group(1)
        elif "WPA:" in line_stripped or "RSN:" in line_stripped:
            if "RSN:" in line_stripped:
                current["encryption"] = "WPA2"
            elif current["encryption"] != "WPA2":
                current["encryption"] = "WPA"
        elif "WEP" in line_stripped:
            current["encryption"] = "WEP"
        elif "Group cipher:" in line_stripped:
            current["cipher"] = line_stripped.split(":")[-1].strip()
        elif "Authentication suites:" in line_stripped:
            current["auth"] = line_stripped.split(":")[-1].strip()

    if current and current.get("bssid"):
        networks.append(current)

    # Sort by signal strength
    def sort_key(n):
        try:
            return int(n.get("power", -100))
        except (ValueError, TypeError):
            return -100
    networks.sort(key=sort_key, reverse=True)
    return networks


def _freq_to_channel(freq: int) -> int:
    """Convert WiFi frequency (MHz) to channel number."""
    if 2412 <= freq <= 2484:
        if freq == 2484:
            return 14
        return (freq - 2407) // 5
    elif 5170 <= freq <= 5825:
        return (freq - 5000) // 5
    return 0


def _parse_airodump_csv(csv_path: str) -> list[dict]:
    """Parse airodump-ng CSV output file.

    The CSV has two sections separated by a blank line:
    1. Access Points (BSSIDs)  — header starts with 'BSSID'
    2. Clients (stations)      — header starts with 'Station MAC'

    Note: airodump-ng CSV often starts with blank lines / \\r\\n before
    the AP header, so we can NOT rely on "first blank line = section
    boundary".  Instead we track which section we're in by looking for
    the known header markers.
    """
    networks = []

    if not os.path.exists(csv_path):
        print_error(f"Scan output not found: {csv_path}")
        return networks

    # Possible states: 'preamble', 'ap', 'clients'
    section = "preamble"

    try:
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()

                # Skip empty / whitespace-only lines (they appear
                # before headers AND between sections)
                if not line:
                    continue

                # Detect section headers
                if line.startswith("BSSID"):
                    section = "ap"
                    continue  # skip the header row itself

                if line.startswith("Station MAC"):
                    section = "clients"
                    continue

                # We only care about the AP section
                if section != "ap":
                    continue

                parts = [p.strip() for p in line.split(",")]
                if len(parts) < 14:
                    continue

                try:
                    network = {
                        "bssid": parts[0],
                        "first_seen": parts[1],
                        "last_seen": parts[2],
                        "channel": parts[3],
                        "speed": parts[4],
                        "encryption": parts[5],
                        "cipher": parts[6],
                        "auth": parts[7],
                        "power": parts[8],
                        "beacons": parts[9],
                        "data": parts[10],
                        "iv": parts[11],
                        "lan_ip": parts[12],
                        "essid": parts[13] if len(parts) > 13 else "Hidden",
                    }
                    # Skip invalid entries (BSSID must be 17-char MAC)
                    if network["bssid"] and len(network["bssid"]) == 17:
                        networks.append(network)
                except (IndexError, ValueError):
                    continue

    except Exception as e:
        print_error(f"Failed to parse scan output: {e}")

    # Sort by signal strength (power) — closer to 0 = stronger
    def _power_key(n):
        try:
            return int(n.get("power", -100) or -100)
        except (ValueError, TypeError):
            return -100
    networks.sort(key=_power_key, reverse=True)
    return networks


def display_networks(networks: list[dict]):
    """Display scanned WiFi networks in a Rich table."""
    table = make_table("WiFi Networks", [
        ("#", "muted"),
        ("ESSID", "key"),
        ("BSSID", "value"),
        ("CH", "accent"),
        ("Power", "value"),
        ("Encryption", "warning"),
        ("Cipher", "muted"),
        ("Data", "muted"),
    ])

    for i, net in enumerate(networks, 1):
        power = net.get("power", "N/A")
        enc = net.get("encryption", "N/A")

        # Color code encryption
        if "WPA2" in enc:
            enc_display = f"[yellow]{enc}[/yellow]"
        elif "WPA" in enc:
            enc_display = f"[bright_yellow]{enc}[/bright_yellow]"
        elif "WEP" in enc:
            enc_display = f"[red]{enc}[/red]"
        elif "OPN" in enc:
            enc_display = f"[green]{enc}[/green]"
        else:
            enc_display = enc

        essid = net.get("essid", "").strip()
        if not essid:
            essid = "[muted]<Hidden>[/muted]"

        table.add_row(
            str(i),
            essid,
            net.get("bssid", "N/A"),
            str(net.get("channel", "N/A")),
            str(power),
            enc_display,
            net.get("cipher", "N/A"),
            str(net.get("data", "0")),
        )

    console.print(table)


def analyze_channel_usage(networks: list[dict]) -> dict:
    """Summarize WiFi channel usage with emphasis on 2.4 GHz overlap."""
    summary = {
        "channel_counts": {},
        "channels_24ghz": {1: 0, 6: 0, 11: 0},
        "overlap_channels": {},
        "hidden_networks": 0,
        "weak_security": [],
    }
    for net in networks:
        raw_channel = str(net.get("channel", "")).strip()
        try:
            channel = int(raw_channel)
        except ValueError:
            continue
        summary["channel_counts"][channel] = summary["channel_counts"].get(channel, 0) + 1
        if 1 <= channel <= 14:
            if channel in summary["channels_24ghz"]:
                summary["channels_24ghz"][channel] += 1
            elif channel not in (1, 6, 11):
                summary["overlap_channels"][channel] = summary["overlap_channels"].get(channel, 0) + 1
        essid = (net.get("essid") or "").strip()
        if not essid:
            summary["hidden_networks"] += 1
        enc = str(net.get("encryption", "")).upper()
        if "WEP" in enc or "OPN" in enc or "OPEN" in enc:
            summary["weak_security"].append({
                "essid": essid or "<hidden>",
                "channel": channel,
                "encryption": enc or "OPN",
            })
    return summary


def display_channel_analysis(summary: dict):
    """Display WiFi channel usage analysis."""
    table = make_table("WiFi Channel Analysis", [
        ("Metric", "key"),
        ("Value", "value"),
    ])
    preferred = ", ".join(f"{ch}:{count}" for ch, count in summary["channels_24ghz"].items())
    overlaps = ", ".join(f"{ch}:{count}" for ch, count in sorted(summary["overlap_channels"].items())) or "none"
    weak = ", ".join(f"{item['essid']}@ch{item['channel']}({item['encryption']})" for item in summary["weak_security"][:8]) or "none"
    table.add_row("Preferred 2.4 GHz Channels", preferred)
    table.add_row("Overlapping 2.4 GHz Channels", overlaps)
    table.add_row("Hidden Networks", str(summary["hidden_networks"]))
    table.add_row("Weak Security", weak)
    console.print(table)
    display_rf_heatmap(summary)


def build_rssi_histogram(networks: list[dict]) -> list[dict]:
    """Bucket APs by RSSI for a simple RF signal histogram."""
    buckets = [
        ("excellent", -50, 0),
        ("good", -67, -51),
        ("fair", -80, -68),
        ("weak", -200, -81),
    ]
    counts = {name: 0 for name, _lo, _hi in buckets}
    for net in networks:
        try:
            rssi = int(str(net.get("power", "-100")).strip())
        except Exception:
            rssi = -100
        for name, lo, hi in buckets:
            if lo <= rssi <= hi:
                counts[name] += 1
                break
    return [{"bucket": name, "count": count} for name, count in counts.items()]


def display_rf_heatmap(summary: dict):
    """Render channel utilization as a compact Rich bar chart."""
    counts = summary.get("channel_counts", {})
    if not counts:
        return
    table = make_table("WiFi RF Channel Heat Map", [
        ("Channel", "key"), ("APs", "accent"), ("Utilization", "value"),
    ])
    max_count = max(counts.values()) if counts else 1
    for ch in sorted(counts):
        count = counts[ch]
        bar_len = max(1, int((count / max_count) * 24))
        color = "red" if count >= max_count and count > 2 else "yellow" if count > 1 else "green"
        table.add_row(str(ch), str(count), f"[{color}]{'█' * bar_len}[/{color}]")
    console.print(table)


def display_rssi_histogram(networks: list[dict]):
    table = make_table("WiFi RSSI Histogram", [("Signal", "key"), ("APs", "accent"), ("Bar", "value")])
    hist = build_rssi_histogram(networks)
    max_count = max((row["count"] for row in hist), default=1)
    for row in hist:
        bar_len = int((row["count"] / max_count) * 24) if max_count else 0
        table.add_row(row["bucket"], str(row["count"]), "█" * bar_len)
    console.print(table)


def scan_clients(interface: str, ap_bssid: str, channel: int, duration: int = 15) -> list[dict]:
    """Scan for clients connected to a specific access point.

    Args:
        interface: Monitor mode interface
        ap_bssid: Target AP BSSID
        channel: AP channel
        duration: Scan duration

    Returns:
        List of dicts with keys: station_mac, power, packets, ap_bssid
    """
    output_prefix = os.path.join(tempfile.mkdtemp(), "clients")

    try:
        from netrecon.utils.tui import tui as _tui
        _tui_on = _tui.is_active
    except Exception:
        _tui_on = False
        _tui = None

    set_channel(interface, channel)
    print_info(f"Scanning clients on AP {ap_bssid} (CH {channel}) for {duration}s...")

    cmd = [
        "airodump-ng",
        "--bssid", ap_bssid,
        "--channel", str(channel),
        "--write", output_prefix,
        "--output-format", "csv",
        interface,
    ]

    if _tui_on and _tui:
        _tui.log_cmd(cmd)
        _tui.set_status(f"Scanning clients on {ap_bssid} CH:{channel}...", pct=0)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        _tui.pipe_process(proc, out_style="dim white", err_style="yellow")
    else:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        if _tui_on and _tui:
            for i in range(duration):
                time.sleep(1)
                pct = ((i + 1) / duration) * 100
                _tui.set_status(f"Client scan: {i+1}/{duration}s", pct=pct)
        else:
            time.sleep(duration)
    except KeyboardInterrupt:
        print_warning("Scan interrupted")
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    csv_file = f"{output_prefix}-01.csv"
    clients = _parse_clients_csv(csv_file)

    for ext in ["-01.csv", "-01.cap", "-01.kismet.csv", "-01.kismet.netxml", "-01.log.csv"]:
        path = f"{output_prefix}{ext}"
        if os.path.exists(path):
            os.remove(path)

    print_success(f"Found {len(clients)} client(s)")
    return clients


def _parse_clients_csv(csv_path: str) -> list[dict]:
    """Parse the clients section of airodump-ng CSV output.

    Uses the same state-machine approach as _parse_airodump_csv:
    look for the 'Station MAC' header keyword to enter the clients
    section rather than relying on blank lines (which are unreliable).
    """
    clients = []
    section = "preamble"  # preamble → ap → clients

    if not os.path.exists(csv_path):
        return clients

    try:
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()

                if not line:
                    continue  # skip blank lines everywhere

                if line.startswith("BSSID"):
                    section = "ap"
                    continue

                if line.startswith("Station MAC"):
                    section = "clients"
                    continue

                if section != "clients":
                    continue

                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 6:
                    client = {
                        "station_mac": parts[0],
                        "first_seen": parts[1],
                        "last_seen": parts[2],
                        "power": parts[3],
                        "packets": parts[4],
                        "ap_bssid": parts[5],
                        # probes field (col 6+) if present
                        "probes": ",".join(parts[6:]).strip() if len(parts) > 6 else "",
                    }
                    if client["station_mac"] and len(client["station_mac"]) == 17:
                        clients.append(client)
    except Exception:
        pass

    return clients


def display_clients(clients: list[dict]):
    """Display clients in a Rich table."""
    table = make_table("Connected Clients", [
        ("#", "muted"),
        ("Client MAC", "key"),
        ("AP BSSID", "value"),
        ("Power", "value"),
        ("Packets", "muted"),
    ])

    for i, client in enumerate(clients, 1):
        table.add_row(
            str(i),
            client.get("station_mac", "N/A"),
            client.get("ap_bssid", "N/A"),
            str(client.get("power", "N/A")),
            str(client.get("packets", "0")),
        )

    console.print(table)
