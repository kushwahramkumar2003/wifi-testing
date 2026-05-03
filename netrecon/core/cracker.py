"""
NetRecon — Password Cracker (Enhanced)
Wrappers for aircrack-ng, hashcat (local + distributed), and John the Ripper.
"""

import subprocess
import os
import time
from netrecon.utils.console import (
    console, print_success, print_error, print_info, print_warning, make_table
)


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
