"""WiFi Password Strength Test Workflow — TUI-powered pipeline."""
import os
import time
from InquirerPy import inquirer
from netrecon.utils.console import console, print_error, print_warning, print_info, print_success, make_table
from netrecon.menus.helpers import (
    ask_confirm, pause,
    tui_ask_confirm, tui_ask_number, tui_ask_text,
    tui_select, tui_pause,
)
from netrecon.core.session import session

_STEPS = [
    "Monitor Mode",
    "Scan Networks",
    "Select Target AP",
    "Capture Handshake",
    "Crack Password",
    "Report",
]


def run_wifi_password_workflow():
    """End-to-end: monitor→scan→handshake→crack→report with TUI."""
    from netrecon.utils.tui import tui

    tui.start("🔐 WiFi Password Test", subtitle="Monitor→Scan→Crack Pipeline", steps=_STEPS)
    try:
        # Step 1
        tui.set_step_running(0, "Checking interfaces...")
        mon_iface = _ensure_monitor(tui)
        if not mon_iface:
            tui_pause(); return

        # Step 2
        networks = _scan(tui, mon_iface)
        if not networks:
            tui_pause(); return

        # Step 3
        target = _pick_ap(tui, networks)
        if not target:
            tui_pause(); return

        ap_mac  = target["bssid"]
        ap_ch   = int(target.get("channel", 6))
        ap_name = target.get("essid", "").strip() or ap_mac
        ap_enc  = target.get("encryption", "?")

        if "OPN" in ap_enc:
            tui.log_warn("Network is OPEN — no password needed!")
            tui.set_content(_simple_text("⚠  Open network — no password protection!", "bold yellow"))
            tui_pause(); return

        # Step 4
        cap_file = _capture(tui, mon_iface, ap_mac, ap_ch)
        if not cap_file:
            tui_pause(); return

        # Step 5
        cracked = _crack(tui, cap_file, ap_mac)

        # Step 6
        _report(tui, ap_name, ap_mac, ap_ch, ap_enc, cap_file, cracked)

    except KeyboardInterrupt:
        tui.log_warn("Workflow cancelled")
    finally:
        tui.stop()


# ── Helpers ───────────────────────────────────────────────────────────────

def _simple_text(msg, style="white"):
    from rich.align import Align
    from rich.text import Text
    return Align(Text(msg, style=style), align="center", vertical="middle")


def _ensure_monitor(tui):
    from netrecon.core.wifi_manager import is_monitor_mode
    from netrecon.utils.interface import get_wireless_interfaces

    wireless = get_wireless_interfaces()
    if not wireless:
        tui.set_step_failed(0, "No wireless interfaces")
        return None

    for iface in wireless:
        if is_monitor_mode(iface):
            session.monitor_interface = iface
            session.is_monitor_active = True
            tui.set_step_done(0, iface)
            tui.log_ok(f"Monitor active: {iface}")
            return iface

    iface = tui_select("Select interface:", [{"name": f, "value": f} for f in wireless])
    result = session.enable_monitor(iface)
    if result:
        tui.set_step_done(0, result)
        tui.log_ok(f"Monitor enabled: {result}")
        return result

    tui.set_step_failed(0, "Failed to enable monitor")
    return None


def _scan(tui, mon_iface):
    from netrecon.core.wifi_manager import scan_networks
    tui.set_step_running(1, "Waiting for duration input...")
    dur = int(tui_ask_number("Scan duration (s):", 15, 5, 60))
    tui.set_step_running(1, f"Scanning {dur}s...")
    tui.set_status(f"Scanning {mon_iface} for {dur}s...", 0)

    networks = scan_networks(mon_iface, dur)
    if not networks:
        tui.set_step_failed(1, "No networks found")
        return None

    table = make_table("WiFi Networks", [
        ("#", "muted"), ("SSID", "key"), ("BSSID", "value"),
        ("CH", "accent"), ("PWR", "value"), ("ENC", "warning"),
    ])
    for i, n in enumerate(networks, 1):
        table.add_row(str(i), n.get("essid", "<Hidden>").strip() or "<Hidden>",
                      n["bssid"], str(n.get("channel", "?")),
                      str(n.get("power", "?")), n.get("encryption", "?"))
    tui.set_content(table)
    tui.set_step_done(1, f"{len(networks)} networks")
    tui.log_ok(f"{len(networks)} networks found")
    return networks


def _pick_ap(tui, networks):
    tui.set_step_running(2, "Awaiting selection...")
    choices = [
        {"name": f"{n.get('essid','<Hidden>').strip() or '<Hidden>'}  │  {n['bssid']}  │  CH:{n.get('channel','?')}",
         "value": n}
        for n in networks
    ]
    choices.append({"name": "⬅  Cancel", "value": None})
    ap = tui_select("Select target AP:", choices)
    if not ap:
        tui.set_step_failed(2, "Cancelled"); return None
    tui.set_step_done(2, ap.get("essid", ap["bssid"]))
    tui.log_ok(f"Target: {ap['bssid']} CH:{ap.get('channel','?')}")
    return ap


def _capture(tui, mon_iface, ap_mac, ap_ch):
    tui.set_step_running(3, "Configuring capture...")

    # Check for existing
    existing = _find_cap(ap_mac)
    if existing:
        tui.log_info(f"Existing capture: {existing}")
        use_existing = tui_ask_confirm(f"Use existing capture {os.path.basename(existing)}?", True)
        if use_existing:
            tui.set_step_done(3, os.path.basename(existing))
            return existing

    timeout = int(tui_ask_number("Capture timeout (s):", 60, 10, 300))
    auto_deauth = tui_ask_confirm("Send deauth to force handshake?", True)
    deauth_n = int(tui_ask_number("Deauth frames:", 5, 1, 50)) if auto_deauth else 0

    cap_path = f"output/handshake_{ap_mac.replace(':','')}_{int(time.time())}"
    os.makedirs("output", exist_ok=True)

    tui.set_step_running(3, f"Capturing ({timeout}s)...")
    tui.set_status(f"Capturing handshake on {ap_mac}...", 0)
    tui.log_cmd(["airodump-ng", "--bssid", ap_mac, "--channel", str(ap_ch)])

    from netrecon.core.handshake import capture_handshake
    cap_file = capture_handshake(
        mon_iface, ap_mac, ap_ch,
        output_file=cap_path, timeout=timeout,
        deauth=auto_deauth, deauth_count=deauth_n,
    )

    if cap_file:
        tui.set_step_done(3, os.path.basename(cap_file))
        tui.log_ok(f"Capture: {cap_file}")
        return cap_file

    tui.set_step_failed(3, "Capture failed")
    tui.log_err("Handshake capture failed")
    return None


def _crack(tui, cap_file, ap_mac):
    tui.set_step_running(4, "Selecting method...")

    method = tui_select("Cracking method:", [
        {"name": "📝  Wordlist (aircrack-ng)",  "value": "aircrack"},
        {"name": "⏭   Skip cracking",           "value": "skip"},
    ])

    if method == "skip":
        tui.set_step_done(4, "Skipped")
        tui.log_info(f"Crack later: aircrack-ng -w <wordlist> {cap_file}")
        return None

    wl = _pick_wordlist(tui)
    if not wl:
        tui.set_step_done(4, "No wordlist")
        return None

    tui.set_step_running(4, "Cracking...")
    tui.set_status("Running aircrack-ng...", 50)
    tui.log_cmd(["aircrack-ng", "-w", wl, cap_file])
    from netrecon.core.cracker import crack_wpa
    crack_wpa(cap_file, wl, ap_mac)
    tui.set_step_done(4, "Done")
    return None


def _pick_wordlist(tui):
    options = []
    wl_dir = "./wordlists"
    if os.path.exists(wl_dir):
        for f in sorted(os.listdir(wl_dir)):
            if f.endswith(".txt"):
                options.append({"name": f, "value": os.path.join(wl_dir, f)})
    for p, n in [("/usr/share/wordlists/rockyou.txt", "rockyou.txt (system)")]:
        if os.path.exists(p):
            options.append({"name": n, "value": p})
    options.append({"name": "✏️  Enter path manually", "value": "__custom__"})
    options.append({"name": "⬅  Cancel", "value": None})

    choice = tui_select("Select wordlist:", options)
    if choice == "__custom__":
        return tui_ask_text("Wordlist path:")
    return choice


def _find_cap(ap_mac):
    mac_clean = ap_mac.replace(":", "")
    if os.path.exists("output"):
        for f in os.listdir("output"):
            if mac_clean in f and f.endswith(".cap"):
                return os.path.join("output", f)
    return None


def _report(tui, ap_name, ap_mac, ap_ch, ap_enc, cap_file, cracked):
    tui.set_step_running(5, "Building report...")
    table = make_table(f"WiFi Audit — {ap_name}", [("Property", "key"), ("Value", "value")])
    table.add_row("SSID",       ap_name)
    table.add_row("BSSID",      ap_mac)
    table.add_row("Channel",    str(ap_ch))
    table.add_row("Encryption", ap_enc)
    table.add_row("Capture",    cap_file)
    table.add_row("Password",   cracked or "Not cracked")

    if cracked:
        assessment = "WEAK — Password cracked!"
    elif "WPA2" in ap_enc:
        assessment = "Strong (WPA2, not cracked)"
    else:
        assessment = "Inconclusive"
    table.add_row("Assessment", assessment)
    tui.set_content(table)
    tui.set_step_done(5, assessment)
    tui.set_status("Report ready", 100)
    tui.log_ok("Workflow complete")

    if tui_ask_confirm("Save report?", False):
        from netrecon.utils.reporter import save_json_report
        save_json_report({
            "ssid": ap_name, "bssid": ap_mac, "channel": ap_ch,
            "encryption": ap_enc, "capture": cap_file,
            "password": cracked, "assessment": assessment,
        }, f"wifi_audit_{ap_name}")
        tui.log_ok("Report saved")
    tui_pause()
