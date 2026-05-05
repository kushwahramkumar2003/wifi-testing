"""
NetRecon — Password Cracker (Enhanced)
Wrappers for aircrack-ng, hashcat (local + distributed), and John the Ripper.
"""

import json
import re
import shutil
import subprocess
import os
import time
import urllib.request
from pathlib import Path
from typing import Callable, Optional
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from netrecon.utils.console import (
    console, print_success, print_error, print_info, print_warning, make_table
)


SUPPORTED_HASH_TYPES = {
    2500: "WPA/WPA2 legacy .hccapx",
    22000: "WPA/WPA2 PMKID+EAPOL modern",
    16800: "WPA-PMKID only",
    5500: "NetNTLMv1 / MSCHAPv2",
    5600: "NetNTLMv2",
    0: "MD5",
    1000: "NTLM",
    1800: "SHA-512crypt",
}

MASK_PRESETS = {
    "8-digit": "?d?d?d?d?d?d?d?d",
    "8-alpha-num": "?a?a?a?a?a?a?a?a",
    "telecom-uk": "07?d?d?d?d?d?d?d?d?d",
    "date-ddmmyyyy": "?d?d?d?d20?d?d",
    "password-year": "password?d?d?d?d",
}

WORDLIST_SOURCES = {
    "rockyou": "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt",
    "seclists-wifi": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/WiFi-WPA/probable-v2-wpa-top4800.txt",
    "crackstation": "https://crackstation.net/files/crackstation-human-only.txt.gz",
    "hibp": "https://haveibeenpwned.com/Passwords",
}

CRACK_HISTORY = Path("output/crack_history.json")
RULE_DIR = Path("wordlists/rules")
SESSION_DIR = Path("output/sessions/crack_sessions")


# ══════════════════════════════════════════════════════════════════════
#  WPA CRACKING — aircrack-ng
# ══════════════════════════════════════════════════════════════════════
def crack_wpa(capture_file: str, wordlist: str, bssid: str | None = None) -> bool:
    """Crack WPA handshake using aircrack-ng."""
    if not os.path.isfile(capture_file):
        print_error(f"Capture file not found: {capture_file}")
        return False
    if not os.path.isfile(wordlist):
        print_error(f"Wordlist not found: {wordlist}")
        return False

    print_info(f"Capture: {capture_file}")
    print_info(f"Wordlist: {wordlist}")
    wl_size = os.path.getsize(wordlist)
    print_info(f"Wordlist size: {_format_size(wl_size)}")
    if bssid:
        print_info(f"BSSID: {bssid}")

    cmd = ["aircrack-ng", "-w", wordlist]
    if bssid:
        cmd.extend(["-b", bssid])
    cmd.append(capture_file)

    start = time.time()
    console.print("[muted]  Cracking in progress...[/muted]")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        elapsed = time.time() - start

        if "KEY FOUND!" in result.stdout:
            for line in result.stdout.split("\n"):
                if "KEY FOUND!" in line:
                    key = line.split("[")[1].split("]")[0] if "[" in line else "?"
                    console.print(f"\n[success]  ╔═══════════════════════════════════╗[/success]")
                    console.print(f"[success]  ║  🔑 PASSWORD FOUND!               ║[/success]")
                    console.print(f"[success]  ║  Key: {key:<28}║[/success]")
                    console.print(f"[success]  ║  Time: {elapsed:.1f}s{' ' * (25 - len(f'{elapsed:.1f}s'))}║[/success]")
                    console.print(f"[success]  ╚═══════════════════════════════════╝[/success]")
                    record_crack_history("wpa-aircrack", capture_file, key, {"wordlist": wordlist, "bssid": bssid})
                    return True
        else:
            print_warning(f"Password not found in wordlist. ({elapsed:.1f}s)")
            return False
    except subprocess.TimeoutExpired:
        print_warning("Timed out (1 hour limit).")
        return False


# ══════════════════════════════════════════════════════════════════════
#  HASHCAT — Local
# ══════════════════════════════════════════════════════════════════════
def crack_hash_local(
    hash_value: str,
    hash_type: int,
    wordlist: str,
    rules: bool = False,
    attack_mode: int = 0,
    custom_charset: str | None = None,
    increment: bool = False,
    increment_min: int = 1,
    increment_max: int = 8,
) -> bool:
    """Crack hash using local hashcat.

    Args:
        hash_value: Hash string or path to hash file
        hash_type: Hashcat mode (-m)
        wordlist: Wordlist path (or mask for brute-force)
        rules: Enable best64 rules
        attack_mode: 0=Dictionary, 1=Combination, 3=Brute-force, 6=Hybrid
        custom_charset: Custom charset for brute-force
        increment: Enable incremental mode
        increment_min/max: Increment range
    """
    if attack_mode == 0 and not os.path.isfile(wordlist):
        print_error(f"Wordlist not found: {wordlist}")
        return False

    # Write inline hash to temp file
    if os.path.isfile(hash_value):
        hash_input = hash_value
    else:
        hash_input = "/tmp/netrecon_hash.txt"
        with open(hash_input, "w") as f:
            f.write(hash_value + "\n")

    print_info(f"Hash type: {hash_type} ({_hash_type_name(hash_type)})")
    print_info(f"Attack mode: {attack_mode} ({_attack_mode_name(attack_mode)})")
    print_info(f"{'Mask' if attack_mode == 3 else 'Wordlist'}: {wordlist}")

    cmd = [
        "hashcat",
        "-m", str(hash_type),
        "-a", str(attack_mode),
        hash_input,
        wordlist,
        "--force",
        "--potfile-disable",
        "--status",
        "--status-timer", "5",
    ]

    if rules and attack_mode == 0:
        rules_path = "/usr/share/hashcat/rules/best64.rule"
        if os.path.exists(rules_path):
            cmd.extend(["-r", rules_path])

    if custom_charset:
        cmd.extend(["-1", custom_charset])

    if increment:
        cmd.extend(["--increment", "--increment-min", str(increment_min), "--increment-max", str(increment_max)])

    print_info(f"Command: {' '.join(cmd)}")
    start = time.time()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
        elapsed = time.time() - start

        # Check result
        show_cmd = ["hashcat", "-m", str(hash_type), hash_input, "--show", "--force"]
        show_result = subprocess.run(show_cmd, capture_output=True, text=True, timeout=10)

        if show_result.stdout.strip():
            for line in show_result.stdout.strip().split("\n"):
                if ":" in line:
                    parts = line.rsplit(":", 1)
                    console.print(f"\n[success]  ╔═══════════════════════════════════╗[/success]")
                    console.print(f"[success]  ║  🔑 HASH CRACKED!                 ║[/success]")
                    console.print(f"[success]  ║  Password: {parts[1]:<24}║[/success]")
                    console.print(f"[success]  ║  Time: {elapsed:.1f}s{' ' * (25 - len(f'{elapsed:.1f}s'))}║[/success]")
                    console.print(f"[success]  ╚═══════════════════════════════════╝[/success]")
                    return True

        print_warning(f"Not cracked. ({elapsed:.1f}s)")
        if "Hardware" in result.stderr:
            print_info("Try GPU mode or a larger wordlist.")
        return False

    except subprocess.TimeoutExpired:
        print_warning("Timed out (2 hour limit).")
        return False
    except FileNotFoundError:
        print_error("hashcat not found. Install: sudo pacman -S hashcat")
        return False


def build_hashcat_command(
    hash_input: str,
    hash_type: int,
    attack_mode: int = 0,
    wordlist: str | None = None,
    wordlist2: str | None = None,
    mask: str | None = None,
    rules: list[str] | None = None,
    session_name: str | None = None,
    optimized_kernel: bool = False,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build a hashcat command for modes 0, 1, 3, 6, and 7."""
    cmd = ["hashcat", "-m", str(hash_type), "-a", str(attack_mode), hash_input]
    if attack_mode == 0:
        if not wordlist:
            raise ValueError("wordlist is required for dictionary mode")
        cmd.append(wordlist)
    elif attack_mode == 1:
        if not wordlist or not wordlist2:
            raise ValueError("two wordlists are required for combination mode")
        cmd.extend([wordlist, wordlist2])
    elif attack_mode == 3:
        if not mask:
            raise ValueError("mask is required for brute-force mode")
        cmd.append(mask)
    elif attack_mode == 6:
        if not wordlist or not mask:
            raise ValueError("wordlist and mask are required for hybrid mode 6")
        cmd.extend([wordlist, mask])
    elif attack_mode == 7:
        if not mask or not wordlist:
            raise ValueError("mask and wordlist are required for hybrid mode 7")
        cmd.extend([mask, wordlist])
    else:
        raise ValueError(f"Unsupported attack mode: {attack_mode}")

    for rule in rules or []:
        cmd.extend(["-r", resolve_rule_path(rule)])
    if session_name:
        cmd.extend(["--session", session_name])
    if optimized_kernel:
        cmd.append("-O")
    cmd.extend(["--force", "--status", "--status-timer", "5"])
    if extra_args:
        cmd.extend(extra_args)
    return cmd


HASHCAT_PROGRESS_PATTERNS = {
    "speed": re.compile(r"Speed\.#\d+\s*:\s*([^\r\n]+)", re.I),
    "progress": re.compile(r"Progress\s*:\s*([^\r\n]+)", re.I),
    "eta": re.compile(r"Time\.Estimated\s*:\s*([^\r\n]+)", re.I),
    "found": re.compile(r"Recovered\s*:\s*(\d+)\/", re.I),
}


def parse_hashcat_progress_line(line: str, stats: dict | None = None) -> dict:
    stats = stats or {"speed": "0 H/s", "progress": "0/0 (0.00%)", "eta": "N/A", "found": 0}
    for key, pattern in HASHCAT_PROGRESS_PATTERNS.items():
        match = pattern.search(line)
        if match:
            stats[key] = int(match.group(1)) if key == "found" else match.group(1).strip()
    return stats


def _progress_panel(stats: dict, command: list[str]) -> Panel:
    table = Table(show_header=False, box=None)
    table.add_column("Metric", style="bright_cyan")
    table.add_column("Value", style="bold white")
    table.add_row("Speed", str(stats.get("speed", "0 H/s")))
    table.add_row("Progress", str(stats.get("progress", "0%")))
    table.add_row("ETA", str(stats.get("eta", "N/A")))
    table.add_row("Recovered", str(stats.get("found", 0)))
    table.add_row("Command", " ".join(command[:8]) + (" ..." if len(command) > 8 else ""))
    return Panel(table, title="[bold bright_cyan]Hashcat Progress[/bold bright_cyan]", border_style="bright_cyan")


def run_hashcat_live(command: list[str], hash_file: str, hash_type: int, wordlist: str | None = None) -> dict:
    if not shutil.which("hashcat"):
        raise RuntimeError("hashcat not found.")
    stats = {"speed": "0 H/s", "progress": "0/0 (0.00%)", "eta": "N/A", "found": 0}
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    with Live(_progress_panel(stats, command), refresh_per_second=2, console=console) as live:
        for line in proc.stdout or []:
            stats = parse_hashcat_progress_line(line, stats)
            live.update(_progress_panel(stats, command))
    proc.wait()
    cracked = hashcat_show(hash_file, hash_type, wordlist)
    stats["cracked"] = cracked
    if cracked:
        for item in cracked:
            record_crack_history("hashcat", hash_file, item.get("password", ""), {"hash_type": hash_type})
    return stats


def hashcat_show(hash_file: str, hash_type: int, wordlist: str | None = None) -> list[dict]:
    cmd = ["hashcat", "-m", str(hash_type), hash_file, "--show", "--force"]
    if wordlist:
        cmd.insert(-2, wordlist)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception:
        return []
    cracked = []
    for line in result.stdout.splitlines():
        if ":" in line:
            left, password = line.rsplit(":", 1)
            cracked.append({"hash": left, "password": password})
    return cracked


def crack_hashcat(
    hash_input: str,
    hash_type: int,
    attack_mode: int = 0,
    wordlist: str | None = None,
    wordlist2: str | None = None,
    mask: str | None = None,
    rules: list[str] | None = None,
    session_name: str | None = None,
    optimized_kernel: bool = False,
) -> dict:
    hash_file = prepare_hash_input(hash_input)
    session_name = session_name or f"netrecon_{int(time.time())}"
    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    cmd = build_hashcat_command(
        hash_file, hash_type, attack_mode, wordlist, wordlist2, mask,
        rules, session_name, optimized_kernel,
    )
    save_crack_session(session_name, cmd, hash_file, hash_type)
    return run_hashcat_live(cmd, hash_file, hash_type, wordlist)


def prepare_hash_input(hash_input: str) -> str:
    if os.path.isfile(hash_input):
        return hash_input
    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    path = SESSION_DIR / f"inline_hash_{int(time.time())}.txt"
    path.write_text(hash_input.strip() + "\n")
    return str(path)


def resolve_rule_path(rule: str) -> str:
    candidates = [Path(rule), RULE_DIR / rule, Path("/usr/share/hashcat/rules") / rule]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return rule


def ensure_rule_files() -> list[str]:
    RULE_DIR.mkdir(parents=True, exist_ok=True)
    rules = {
        "best64.rule": [":", "l", "u", "c", "$1", "$!", "$?", "$.", "$0", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9"],
        "dive.rule": [":", "l", "u", "c", "r", "d", "$1", "$12", "$123", "$2024", "$2025", "^1", "^!", "sa@", "so0", "se3", "si1"],
        "leetspeak.rule": ["sa@", "so0", "se3", "si1", "ss5", "st7", "sa@ so0", "se3 si1"],
        "togglecase.rule": ["T0", "T1", "T2", "T3", "T0 T2", "T1 T3", "u", "l", "c"],
        "netrecon_wifi.rule": [":", "$wifi", "$home", "$2024", "$2025", "$123", "$1234", "$!", "$@123", "$_wifi", "c $2024", "l $12345678"],
    }
    written = []
    for name, lines in rules.items():
        path = RULE_DIR / name
        if not path.exists():
            path.write_text("\n".join(lines) + "\n")
        written.append(str(path))
    return written


def get_mask_preset(name: str) -> str:
    return MASK_PRESETS.get(name, name)


# ══════════════════════════════════════════════════════════════════════
#  HASHCAT — Distributed / Remote
# ══════════════════════════════════════════════════════════════════════
def generate_distributed_commands(
    hash_value: str,
    hash_type: int,
    wordlist: str,
    num_machines: int = 2,
    rules: bool = False,
) -> list[dict]:
    """Generate hashcat commands split across multiple machines.

    Uses --skip and --limit to divide the wordlist across machines.

    Args:
        hash_value: Hash to crack
        hash_type: Hashcat mode
        wordlist: Wordlist path
        num_machines: Number of machines to split across
        rules: Enable rules

    Returns:
        List of dicts with machine_id, command, skip, limit
    """
    # Count wordlist lines
    try:
        if os.path.isfile(wordlist):
            with open(wordlist, "r", errors="ignore") as f:
                total_words = sum(1 for _ in f)
        else:
            total_words = 1000000  # assume 1M for remote
    except Exception:
        total_words = 1000000

    chunk_size = total_words // num_machines
    commands = []

    for i in range(num_machines):
        skip = i * chunk_size
        limit = chunk_size if i < num_machines - 1 else total_words - skip

        cmd_parts = [
            "hashcat",
            "-m", str(hash_type),
            "-a", "0",
            f'"{hash_value}"' if not os.path.isfile(hash_value) else hash_value,
            wordlist,
            "--force",
            "--skip", str(skip),
            "--limit", str(limit),
            "--potfile-disable",
        ]
        if rules:
            cmd_parts.extend(["-r", "/usr/share/hashcat/rules/best64.rule"])

        commands.append({
            "machine_id": i + 1,
            "skip": skip,
            "limit": limit,
            "command": " ".join(cmd_parts),
        })

    return commands


def display_distributed_commands(commands: list[dict]):
    """Display distributed hashcat commands in a table."""
    table = make_table("Distributed Hashcat Commands", [
        ("Machine", "key"),
        ("Skip", "value"),
        ("Limit", "value"),
        ("Command", "muted"),
    ])

    for cmd in commands:
        table.add_row(
            f"Machine {cmd['machine_id']}",
            str(cmd["skip"]),
            str(cmd["limit"]),
            cmd["command"][:80] + "..." if len(cmd["command"]) > 80 else cmd["command"],
        )

    console.print(table)

    console.print("\n[info]  📋 Full commands to copy:[/info]")
    for cmd in commands:
        console.print(f"\n[key]  Machine {cmd['machine_id']}:[/key]")
        console.print(f"[muted]  {cmd['command']}[/muted]")


# ══════════════════════════════════════════════════════════════════════
#  JOHN THE RIPPER
# ══════════════════════════════════════════════════════════════════════
def crack_john(
    hash_file: str,
    wordlist: str | None = None,
    format_type: str | None = None,
    rules: str | None = None,
    incremental: bool = False,
) -> bool:
    """Crack hashes using John the Ripper.

    Args:
        hash_file: Path to file containing hashes
        wordlist: Wordlist path (None = John's default)
        format_type: Hash format (e.g., raw-md5, raw-sha1, bcrypt, nt)
        rules: Rule set name (e.g., Jumbo, best64, All)
        incremental: Use incremental (brute-force) mode
    """
    import shutil
    john_path = shutil.which("john")
    if not john_path:
        print_error("John the Ripper not found.")
        print_info("Install: sudo pacman -S john")
        return False

    if not os.path.isfile(hash_file):
        print_error(f"Hash file not found: {hash_file}")
        return False

    cmd = ["john"]

    if wordlist and os.path.isfile(wordlist):
        cmd.extend(["--wordlist=" + wordlist])
        print_info(f"Wordlist: {wordlist}")
    elif incremental:
        cmd.append("--incremental")
        print_info("Mode: Incremental (brute-force)")
    else:
        print_info("Mode: John's default wordlist")

    if format_type:
        cmd.extend(["--format=" + format_type])
        print_info(f"Format: {format_type}")

    if rules:
        cmd.extend(["--rules=" + rules])
        print_info(f"Rules: {rules}")

    cmd.append(hash_file)
    print_info(f"Command: {' '.join(cmd)}")

    start = time.time()
    console.print("[muted]  Cracking...[/muted]")

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        elapsed = time.time() - start

        # Show cracked passwords
        show_cmd = ["john", "--show"]
        if format_type:
            show_cmd.extend(["--format=" + format_type])
        show_cmd.append(hash_file)
        show_result = subprocess.run(show_cmd, capture_output=True, text=True, timeout=10)

        if show_result.stdout.strip() and "0 password hashes cracked" not in show_result.stdout:
            console.print(f"\n[success]  ╔═══════════════════════════════════╗[/success]")
            console.print(f"[success]  ║  🔑 PASSWORDS CRACKED!            ║[/success]")
            console.print(f"[success]  ╚═══════════════════════════════════╝[/success]")
            for line in show_result.stdout.strip().split("\n"):
                if ":" in line and "password hash" not in line.lower():
                    console.print(f"  [key]{line}[/key]")
            console.print(f"\n[muted]  Time: {elapsed:.1f}s[/muted]")
            return True
        else:
            print_warning(f"No passwords cracked. ({elapsed:.1f}s)")
            if result.stdout:
                console.print(f"[muted]{result.stdout[-300:]}[/muted]")
            return False

    except subprocess.TimeoutExpired:
        print_warning("Timed out (1 hour).")
        return False


def john_show(hash_file: str, format_type: str | None = None):
    """Show previously cracked passwords from John's potfile."""
    cmd = ["john", "--show"]
    if format_type:
        cmd.extend(["--format=" + format_type])
    cmd.append(hash_file)

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if result.stdout.strip():
            console.print("[info]  Previously cracked:[/info]")
            console.print(f"[muted]{result.stdout}[/muted]")
        else:
            print_info("No previously cracked passwords found.")
    except FileNotFoundError:
        print_error("John the Ripper not found.")


# ══════════════════════════════════════════════════════════════════════
#  HASH TYPE REFERENCE
# ══════════════════════════════════════════════════════════════════════
def list_hash_types():
    """Display common hash type codes for both hashcat and john."""
    table = make_table("Hash Type Reference", [
        ("Hashcat -m", "key"),
        ("John --format", "accent"),
        ("Type", "value"),
        ("Example", "muted"),
    ])

    types = [
        ("0", "raw-md5", "MD5", "8743b52063cd8409..."),
        ("100", "raw-sha1", "SHA1", "b89eaac7e6141734..."),
        ("1400", "raw-sha256", "SHA-256", "127e6fbfe24a750e..."),
        ("1700", "raw-sha512", "SHA-512", "82a9dda829eb7f89..."),
        ("1000", "nt", "NTLM", "b4b9b02e6f09a9bd..."),
        ("2500", "wpapsk", "WPA-EAPOL", "(from .hccapx)"),
        ("22000", "wpapsk-pmk", "WPA-PMKID+EAPOL", "(from .22000)"),
        ("3200", "bcrypt", "bcrypt", "$2a$05$LhayLx..."),
        ("500", "md5crypt", "md5crypt", "$1$28772684$iEw..."),
        ("1800", "sha512crypt", "sha512crypt", "$6$52450745$k5ka..."),
        ("3000", "lm", "LM", "aad3b435b51404ee..."),
        ("5600", "netntlmv2", "NetNTLMv2", "(from responder)"),
        ("13100", "krb5tgs", "Kerberos TGS", "$krb5tgs$23$*..."),
        ("7500", "krb5pa-md5", "Kerberos AS-REP", "$krb5asrep$23$..."),
        ("18200", "krb5asrep", "Kerberos AS-REP", "$krb5asrep$23$..."),
    ]

    for hc, john, name, example in types:
        table.add_row(hc, john, name, example[:25])

    console.print(table)


def list_john_formats():
    """Show available John the Ripper formats."""
    import shutil
    if not shutil.which("john"):
        print_error("John the Ripper not installed.")
        return

    result = subprocess.run(
        ["john", "--list=formats"],
        capture_output=True, text=True, timeout=10,
    )
    if result.stdout:
        formats = result.stdout.strip().split(", ")
        console.print(f"[info]  {len(formats)} formats available.[/info]")
        # Show common ones
        common = ["raw-md5", "raw-sha1", "raw-sha256", "raw-sha512", "nt", "lm",
                   "bcrypt", "md5crypt", "sha512crypt", "wpapsk", "zip", "rar",
                   "ssh", "pdf", "office", "keepass"]
        table = make_table("Common John Formats", [("Format", "key"), ("Use For", "muted")])
        descs = {
            "raw-md5": "Plain MD5 hashes", "raw-sha1": "Plain SHA1 hashes",
            "raw-sha256": "SHA-256 hashes", "raw-sha512": "SHA-512 hashes",
            "nt": "Windows NTLM", "lm": "Windows LM",
            "bcrypt": "bcrypt passwords", "md5crypt": "Linux MD5 passwords",
            "sha512crypt": "Linux SHA-512 passwords", "wpapsk": "WiFi WPA",
            "zip": "ZIP archives", "rar": "RAR archives",
            "ssh": "SSH private keys", "pdf": "PDF files",
            "office": "MS Office files", "keepass": "KeePass databases",
        }
        for fmt in common:
            if any(fmt in f for f in formats):
                table.add_row(fmt, descs.get(fmt, ""))
        console.print(table)


# ══════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════
def _hash_type_name(code: int) -> str:
    names = {
        0: "MD5", 100: "SHA1", 1400: "SHA-256", 1700: "SHA-512",
        1000: "NTLM", 2500: "WPA-EAPOL", 22000: "WPA-PMKID+EAPOL",
        3200: "bcrypt", 500: "md5crypt", 1800: "sha512crypt",
        3000: "LM", 5600: "NetNTLMv2",
    }
    return names.get(code, f"Type {code}")


def _attack_mode_name(mode: int) -> str:
    names = {0: "Dictionary", 1: "Combination", 3: "Brute-force/Mask", 6: "Hybrid Dict+Mask", 7: "Hybrid Mask+Dict"}
    return names.get(mode, f"Mode {mode}")


def _format_size(size_bytes: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"
