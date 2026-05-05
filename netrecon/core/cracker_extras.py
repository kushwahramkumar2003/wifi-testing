"""
NetRecon — SSID-Based Wordlist Generator & EAP Credential Extractor
Extra cracking helpers that extend netrecon/core/cracker.py.
"""

from __future__ import annotations

import itertools
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Optional

from netrecon.utils.console import (
    console, print_info, print_success, print_warning, print_error, make_table,
)


# ─────────────────────────────────────────────────────────────────────────────
# GPU Detection
# ─────────────────────────────────────────────────────────────────────────────

def detect_gpus() -> dict:
    """Detect available GPUs and return hashcat backend info.

    Returns::

        {
            "gpus": [{"id": 1, "name": "NVIDIA RTX 3080", "backend": "CUDA"}],
            "backend": "CUDA",        # best available
            "gpu_count": 1,
            "cpu_only": False,
            "hashcat_flag": "",       # -D 1 for CPU, -D 2 for GPU
        }
    """
    if not shutil.which("hashcat"):
        return {"gpus": [], "backend": "CPU", "gpu_count": 0, "cpu_only": True, "hashcat_flag": "-D 1"}

    result = {"gpus": [], "backend": "CPU", "gpu_count": 0, "cpu_only": True, "hashcat_flag": "-D 1"}

    try:
        r = subprocess.run(
            ["hashcat", "-I"], capture_output=True, text=True, timeout=15
        )
        output = r.stdout + r.stderr

        gpu_re = re.compile(r"Backend Device ID #(\d+).*?Name\s*:\s*(.+)", re.S)
        for m in gpu_re.finditer(output):
            dev_id = m.group(1)
            name   = m.group(2).strip().split("\n")[0].strip()
            backend = "CUDA" if "nvidia" in name.lower() or "cuda" in output.lower() else (
                      "OpenCL" if "amd" in name.lower() or "opencl" in output.lower() else "OpenCL")
            result["gpus"].append({"id": dev_id, "name": name, "backend": backend})

        if result["gpus"]:
            result["gpu_count"]  = len(result["gpus"])
            result["cpu_only"]   = False
            result["backend"]    = result["gpus"][0]["backend"]
            result["hashcat_flag"] = "-D 2"

    except Exception:
        pass

    return result


def display_gpu_info() -> None:
    """Print GPU/backend info to console."""
    info = detect_gpus()
    table = make_table("GPU / Compute Backend", [("ID", "key"), ("Device", "value"), ("Backend", "accent")])

    if not info["gpus"]:
        table.add_row("—", "CPU (no GPU found)", "CPU-only")
        print_warning("No GPU detected — cracking will use CPU (very slow).")
        print_info("Estimated rockyou.txt time (8-digit WPA): ~8–48 hours on CPU.")
        print_info("With a modern GPU (RTX 3080): ~15 minutes.")
    else:
        for g in info["gpus"]:
            table.add_row(str(g["id"]), g["name"], g["backend"])
    console.print(table)


def estimate_crack_time(attack: str = "dict", wordlist_size: int = 14_000_000,
                        cpu_only: bool = False) -> str:
    """Rough crack-time estimate.

    Args:
        attack:        ``"dict"`` or ``"mask-8digit"``.
        wordlist_size: Candidate count.
        cpu_only:      True if no GPU.

    Returns:
        Human-readable estimate string.
    """
    hashes_per_sec_gpu = 1_000_000     # WPA2 @ ~1 MH/s on RTX 3080
    hashes_per_sec_cpu = 8_000         # WPA2 @ ~8 KH/s on typical CPU

    if attack == "mask-8digit":
        candidates = 10 ** 8          # 100 million (8 digits)
    else:
        candidates = wordlist_size

    rate = hashes_per_sec_cpu if cpu_only else hashes_per_sec_gpu
    secs = candidates / rate

    if secs < 60:
        return f"~{secs:.0f} seconds"
    if secs < 3600:
        return f"~{secs/60:.1f} minutes"
    if secs < 86400:
        return f"~{secs/3600:.1f} hours"
    return f"~{secs/86400:.1f} days"


# ─────────────────────────────────────────────────────────────────────────────
# SSID-Based Wordlist Generator
# ─────────────────────────────────────────────────────────────────────────────

# Common ISP default prefix patterns
_ISP_PREFIXES = [
    "SKY", "BT-Hub", "TALKTALK", "PLUSNET", "VIRGIN", "HYPEROPTIC",
    "ARRIS", "TP-Link", "Linksys", "NETGEAR", "ASUS", "DLink", "DLINK",
    "Vodafone", "EE-BrightBox", "HUAWEI", "BT_", "Sky_",
]

_COMMON_SUFFIXES = [
    "1", "2", "123", "1234", "12345", "123456", "1234567", "12345678",
    "2020", "2021", "2022", "2023", "2024", "2025",
    "!", "@", "#", "home", "wifi", "net", "router", "admin", "_admin",
    "@home", "@2024", "!123", "pass",
]

_COMMON_PREFIXES = [
    "1", "pass", "test", "my", "the",
]


def generate_ssid_wordlist(ssid: str, output_path: Optional[str] = None,
                           channel: Optional[int] = None) -> list[str]:
    """Generate WiFi-specific candidate passwords based on the target SSID.

    Logic:
      - SSID casing variants (lower, upper, title)
      - SSID + common numeric suffixes
      - SSID + year variants (±2 years around current)
      - ISP default pattern detection (TP-Link_XXXX, NETGEAR-XXXX)
      - Strip trailing digits from SSID and combine with year/suffix
      - Router manufacturer default patterns

    Args:
        ssid:        Target network SSID.
        output_path: If given, write candidates to this file path.
        channel:     Optional WiFi channel (used for ISP default guessing).

    Returns:
        Sorted, deduplicated list of candidate strings.

    Example::

        words = generate_ssid_wordlist("HomeWifi2024")
        # → ["HomeWifi2024", "homewifi2024", "homewifi", "HomeWifi123", ...]
    """
    candidates: set[str] = set()
    current_year = int(time.strftime("%Y"))

    # Base variants
    candidates.update([ssid, ssid.lower(), ssid.upper(), ssid.capitalize()])

    # Strip trailing digits
    stripped = re.sub(r"\d+$", "", ssid)
    if stripped and stripped != ssid:
        candidates.update([stripped, stripped.lower(), stripped.upper(), stripped.capitalize()])

    # With common suffixes
    for base in [ssid, stripped]:
        if not base:
            continue
        for suffix in _COMMON_SUFFIXES:
            candidates.add(base + suffix)
            candidates.add(base.lower() + suffix)

    # Year variants ±3 years
    for base in [ssid, stripped]:
        if not base:
            continue
        for delta in range(-3, 4):
            yr = str(current_year + delta)
            candidates.update([base + yr, base.lower() + yr])

    # Word fragments
    words = re.split(r"[\s\-_\.]+", ssid)
    for word in words:
        if len(word) >= 3:
            candidates.update([word, word.lower(), word.upper()])

    # ISP default patterns — detect prefix in SSID
    for prefix in _ISP_PREFIXES:
        if ssid.upper().startswith(prefix.upper()):
            suffix_part = ssid[len(prefix):].strip("_-")
            for c in _generate_isp_defaults(prefix, suffix_part):
                candidates.add(c)

    # Router MAC-based defaults (last 4 hex digits as numeric)
    hex_match = re.search(r"[A-Fa-f0-9]{4,8}$", ssid)
    if hex_match:
        hex_val = hex_match.group()
        candidates.update([hex_val, hex_val.lower(), hex_val.upper()])

    # Remove too-short candidates
    candidates = {c for c in candidates if len(c) >= 8}

    result = sorted(candidates)

    if output_path:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text("\n".join(result) + "\n")
        print_success(f"Generated {len(result)} candidates → {output_path}")

    return result


def _generate_isp_defaults(prefix: str, suffix: str) -> list[str]:
    """Generate ISP router default password patterns."""
    candidates = []
    for sep in ["", "-", "_"]:
        base = f"{prefix}{sep}{suffix}"
        candidates.extend([base, base.lower()])
    # Numeric only suffix guesses (last 4/6/8 digits)
    for length in (4, 6, 8):
        for val in [suffix[:length], suffix[-length:]]:
            if val:
                candidates.extend([f"{prefix}{val}", f"{prefix.lower()}{val}"])
    return candidates


# ─────────────────────────────────────────────────────────────────────────────
# Wordlist Download Manager
# ─────────────────────────────────────────────────────────────────────────────

WORDLIST_SOURCES = {
    "rockyou": {
        "url": "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt",
        "filename": "rockyou.txt",
        "description": "RockYou leak — 14 million common passwords",
        "size_hint": "~133 MB",
    },
    "seclists-wifi": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/WiFi-WPA/probable-v2-wpa-top4800.txt",
        "filename": "seclists_wifi.txt",
        "description": "SecLists WiFi WPA top-4800 probable passwords",
        "size_hint": "~47 KB",
    },
    "xato-net": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/xato-net-10-million-passwords.txt",
        "filename": "xato_net_10M.txt",
        "description": "Xato.net 10-million password list",
        "size_hint": "~96 MB",
    },
    "common-credentials": {
        "url": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt",
        "filename": "top_1M_passwords.txt",
        "description": "Top 1 million common passwords",
        "size_hint": "~8.5 MB",
    },
}

_SYSTEM_WORDLISTS = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
    "/usr/share/seclists/Passwords/WiFi-WPA/probable-v2-wpa-top4800.txt",
]


def list_wordlists(wordlist_dir: str = "wordlists") -> list[dict]:
    """Return info about all local wordlist files.

    Checks both the project wordlist directory and common system paths.
    """
    found = []
    search_dirs = [Path(wordlist_dir)]

    for path in _SYSTEM_WORDLISTS:
        p = Path(path)
        if p.exists():
            found.append({
                "name":     p.name,
                "path":     str(p),
                "size":     p.stat().st_size,
                "location": "system",
            })

    for d in search_dirs:
        if d.exists():
            for f in d.glob("**/*.txt"):
                found.append({
                    "name":     f.name,
                    "path":     str(f),
                    "size":     f.stat().st_size,
                    "location": "project",
                })

    return found


def download_wordlist(name: str, dest_dir: str = "wordlists",
                      url: Optional[str] = None,
                      on_progress: Optional[callable] = None) -> Optional[str]:
    """Download a named wordlist or a custom URL.

    Args:
        name:     Preset name (see ``WORDLIST_SOURCES``) or ``"custom"``.
        dest_dir: Directory to save the file.
        url:      Required when ``name="custom"``.
        on_progress: Optional callback ``on_progress(bytes_downloaded, total)``.

    Returns:
        Path to the downloaded file, or ``None`` on failure.
    """
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)

    if name == "custom":
        if not url:
            print_error("--url is required for custom wordlist download.")
            return None
        filename = url.split("/")[-1].split("?")[0] or "custom_wordlist.txt"
        meta = {"url": url, "filename": filename, "description": "Custom"}
    elif name in WORDLIST_SOURCES:
        meta = WORDLIST_SOURCES[name]
    else:
        print_error(f"Unknown preset: {name}. Available: {', '.join(WORDLIST_SOURCES)}")
        return None

    # Check system for rockyou
    if name == "rockyou":
        for sp in _SYSTEM_WORDLISTS:
            p = Path(sp)
            if p.exists():
                target = dest / "rockyou.txt"
                if not target.exists():
                    import shutil as _shutil
                    if sp.endswith(".gz"):
                        subprocess.run(["gunzip", "-kf", sp], capture_output=True, timeout=120)
                        p = Path(sp[:-3])
                    _shutil.copy(str(p), str(target))
                    print_success(f"Copied from system: {target}")
                else:
                    print_info(f"Already exists: {target}")
                return str(target)

    out_path = dest / meta["filename"]
    if out_path.exists():
        print_info(f"Already downloaded: {out_path}")
        return str(out_path)

    print_info(f"Downloading: {meta['description']} ({meta.get('size_hint', '?')})")
    print_info(f"URL: {meta['url']}")

    try:
        import urllib.request as _urllib
        with _urllib.urlopen(meta["url"], timeout=120) as resp:
            total = int(resp.headers.get("Content-Length", 0))
            downloaded = 0
            chunk = 65536
            with open(out_path, "wb") as fout:
                while True:
                    data = resp.read(chunk)
                    if not data:
                        break
                    fout.write(data)
                    downloaded += len(data)
                    if on_progress and total:
                        on_progress(downloaded, total)

        print_success(f"Downloaded: {out_path}")
        return str(out_path)
    except Exception as e:
        print_error(f"Download failed: {e}")
        return None


# ─────────────────────────────────────────────────────────────────────────────
# WPA Enterprise / EAP Credential Extractor
# ─────────────────────────────────────────────────────────────────────────────

_HOSTAPD_WPE_PATTERN = re.compile(
    r"MSCHAPV2:\s*"
    r"username:\s*(.+?)\s+"
    r"challenge:\s*([0-9a-fA-F:]+)\s+"
    r"response:\s*([0-9a-fA-F:]+)",
    re.I | re.S,
)


def parse_hostapd_wpe_log(log_path: str) -> list[dict]:
    """Extract MSCHAPv2 credentials from a hostapd-wpe log file.

    hostapd-wpe logs EAP credentials in this format::

        MSCHAPV2: username: DOMAIN\\user challenge: aa:bb:cc... response: dd:ee:ff...

    Args:
        log_path: Path to hostapd-wpe.log file.

    Returns:
        List of ``{"username", "domain", "challenge", "response", "hashcat"}`` dicts.

    Raises:
        FileNotFoundError: If log file does not exist.

    Example::

        creds = parse_hostapd_wpe_log("hostapd-wpe.log")
        for cred in creds:
            print(cred["hashcat"])
            # → user::DOMAIN:challenge:response:blob
    """
    path = Path(log_path)
    if not path.exists():
        raise FileNotFoundError(f"hostapd-wpe log not found: {log_path}")

    content  = path.read_text(errors="ignore")
    results  = []
    seen     = set()

    # Also try line-by-line parsing (some versions use different layout)
    lines = content.splitlines()
    i     = 0

    while i < len(lines):
        line = lines[i].strip()

        # Detect username line
        user_match = re.match(r"username:\s*(.+)", line, re.I)
        if user_match:
            raw_username = user_match.group(1).strip()
            domain = ""
            username = raw_username
            # Windows domain format: DOMAIN\user
            if "\\" in raw_username:
                domain, username = raw_username.split("\\", 1)
            elif "/" in raw_username:
                domain, username = raw_username.split("/", 1)

            challenge = response = ""
            # Look ahead up to 5 lines for challenge/response
            for j in range(i + 1, min(i + 6, len(lines))):
                chal = re.match(r"challenge:\s*([0-9a-fA-F:]+)", lines[j].strip(), re.I)
                resp = re.match(r"response:\s*([0-9a-fA-F:]+)", lines[j].strip(), re.I)
                if chal:
                    challenge = chal.group(1).replace(":", "")
                if resp:
                    response = resp.group(1).replace(":", "")

            if challenge and response:
                key = f"{username}:{challenge}:{response}"
                if key not in seen:
                    seen.add(key)
                    # hashcat mode 5600 format: user::domain:challenge:response:blob
                    # For MsCHAPv2 the blob is the full NT response (24 bytes = 48 hex)
                    hashcat_str = f"{username}::{domain}:{challenge}:{response}:{'00' * 24}"
                    results.append({
                        "username":  username,
                        "domain":    domain,
                        "challenge": challenge,
                        "response":  response,
                        "hashcat":   hashcat_str,
                        "mode":      "5600",   # NetNTLMv2
                    })

        i += 1

    # Fallback: block-level regex match
    if not results:
        for m in _HOSTAPD_WPE_PATTERN.finditer(content):
            raw_username = m.group(1).strip()
            challenge    = m.group(2).replace(":", "")
            response     = m.group(3).replace(":", "")
            domain       = ""
            username     = raw_username
            if "\\" in raw_username:
                domain, username = raw_username.split("\\", 1)
            key = f"{username}:{challenge}:{response}"
            if key not in seen:
                seen.add(key)
                hashcat_str = f"{username}::{domain}:{challenge}:{response}:{'00' * 24}"
                results.append({
                    "username":  username,
                    "domain":    domain,
                    "challenge": challenge,
                    "response":  response,
                    "hashcat":   hashcat_str,
                    "mode":      "5600",
                })

    return results


def save_eap_hashes(creds: list[dict], output_path: str = "output/sessions/eap_hashes.txt") -> str:
    """Save extracted EAP hashes to a file in hashcat format.

    Args:
        creds:       Output of ``parse_hostapd_wpe_log()``.
        output_path: Destination file path.

    Returns:
        Path to the saved file.
    """
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    lines = [c["hashcat"] for c in creds]
    Path(output_path).write_text("\n".join(lines) + "\n")
    print_success(f"Saved {len(creds)} EAP hash(es) to {output_path}")
    print_info("Crack with: hashcat -m 5600 -a 0 <file> <wordlist>")
    return output_path


# ─────────────────────────────────────────────────────────────────────────────
# Crack Session History
# ─────────────────────────────────────────────────────────────────────────────

CRACK_HISTORY_FILE = Path("output/crack_history.json")
SESSION_DIR        = Path("output/sessions/crack_sessions")


def record_crack_history(method: str, target: str, password: str, meta: dict) -> None:
    """Append a successful crack to the history log."""
    CRACK_HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if CRACK_HISTORY_FILE.exists():
        try:
            existing = json.loads(CRACK_HISTORY_FILE.read_text())
        except Exception:
            existing = []

    existing.append({
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "method":    method,
        "target":    target,
        "password":  password,
        **meta,
    })
    CRACK_HISTORY_FILE.write_text(json.dumps(existing, indent=2))


def load_crack_history(n: int = 10) -> list[dict]:
    """Return the last ``n`` crack history entries."""
    if not CRACK_HISTORY_FILE.exists():
        return []
    try:
        return json.loads(CRACK_HISTORY_FILE.read_text())[-n:]
    except Exception:
        return []


def save_crack_session(session_name: str, cmd: list, hash_file: str, hash_type: int) -> str:
    """Persist a crack session descriptor for later resume."""
    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    path = SESSION_DIR / f"{session_name}.json"
    path.write_text(json.dumps({
        "session_name": session_name,
        "cmd":          cmd,
        "hash_file":    hash_file,
        "hash_type":    hash_type,
        "created_at":   time.strftime("%Y-%m-%d %H:%M:%S"),
    }, indent=2))
    return str(path)


def list_crack_sessions() -> list[dict]:
    """List all saved crack sessions."""
    SESSION_DIR.mkdir(parents=True, exist_ok=True)
    sessions = []
    for f in sorted(SESSION_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            sessions.append(json.loads(f.read_text()))
        except Exception:
            pass
    return sessions


def resume_crack_session(session_name: str) -> Optional[dict]:
    """Load and return a previously saved crack session.

    Returns the session dict (use ``cmd`` to re-run with hashcat --restore).
    """
    path = SESSION_DIR / f"{session_name}.json"
    if not path.exists():
        raise FileNotFoundError(f"Session not found: {session_name}")
    return json.loads(path.read_text())
