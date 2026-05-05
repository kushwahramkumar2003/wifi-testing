"""
NetRecon — Crack CLI (extended)
Replaces the minimal crack.py with all plan-10 commands.
"""
from __future__ import annotations
import os
import time
from pathlib import Path
from typing import Optional

import typer
from typing_extensions import Annotated
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich import box

from netrecon.utils.console import (
    console, print_section, print_info, print_error,
    print_warning, print_success, make_table, confirm_action,
)

app = typer.Typer(name="crack", help="🔓 Password cracking — WPA, PMKID, masks, hashes, EAP", no_args_is_help=True)
wordlist_app = typer.Typer(name="wordlist", help="📚 Wordlist management", no_args_is_help=True)
app.add_typer(wordlist_app, name="wordlist")


# ── helpers ───────────────────────────────────────────────────────────────────

def _fmt(n: int) -> str:
    for u in ["B","KB","MB","GB"]:
        if n < 1024: return f"{n:.1f} {u}"
        n //= 1024
    return f"{n:.1f} TB"


def _ensure_rules() -> None:
    from netrecon.core.cracker import ensure_rule_files
    ensure_rule_files()


# ── wpa ───────────────────────────────────────────────────────────────────────

@app.command()
def wpa(
    capture:  Annotated[str, typer.Option("-c","--capture",  help=".cap / .hccapx file")],
    wordlist: Annotated[str, typer.Option("-w","--wordlist", help="Wordlist path")],
    bssid:    Annotated[Optional[str], typer.Option("-b","--bssid")] = None,
    rules:    Annotated[Optional[str], typer.Option("-r","--rules",  help="Rule file (name or path)")] = None,
    session:  Annotated[Optional[str], typer.Option("--session")] = None,
):
    """Crack WPA handshake — aircrack-ng (dict) or hashcat (dict+rules)."""
    print_section("WPA Crack")
    if not Path(capture).exists():  print_error(f"Not found: {capture}"); raise typer.Exit(1)
    if not Path(wordlist).exists(): print_error(f"Not found: {wordlist}"); raise typer.Exit(1)

    if rules:
        _ensure_rules()
        from netrecon.core.cracker import crack_hashcat, MASK_PRESETS
        crack_hashcat(capture, 22000, 0, wordlist=wordlist, rules=[rules], session_name=session)
    else:
        from netrecon.core.cracker import crack_wpa
        crack_wpa(capture, wordlist, bssid)


# ── pmkid ────────────────────────────────────────────────────────────────────

@app.command()
def pmkid(
    capture:  Annotated[str, typer.Option("-c","--capture",  help="PMKID hash file (.hc22000 / .16800)")],
    wordlist: Annotated[str, typer.Option("-w","--wordlist", help="Wordlist path")],
    mode:     Annotated[int, typer.Option("-m","--mode",     help="Hash mode: 22000 or 16800")] = 22000,
    rules:    Annotated[Optional[str], typer.Option("-r","--rules")] = None,
    session:  Annotated[Optional[str], typer.Option("--session")] = None,
):
    """Crack WPA PMKID hash (clientless — no handshake needed).

    \\b
    HOW IT WORKS
      The PMKID is embedded in the RSN IE of every AP beacon/probe response.
      You can capture it WITHOUT a client connecting (just ask the AP).
      Capture with: hcxdumptool -i wlan0mon -o cap.pcapng
      Convert:      hcxpcapngtool -o hash.hc22000 cap.pcapng
    """
    print_section("PMKID Crack")
    if not Path(capture).exists():  print_error(f"Not found: {capture}"); raise typer.Exit(1)
    if not Path(wordlist).exists(): print_error(f"Not found: {wordlist}"); raise typer.Exit(1)

    _ensure_rules()
    from netrecon.core.cracker import crack_hashcat
    crack_hashcat(capture, mode, 0, wordlist=wordlist,
                  rules=[rules] if rules else None, session_name=session)


# ── mask ─────────────────────────────────────────────────────────────────────

@app.command()
def mask(
    capture:  Annotated[str, typer.Option("-c","--capture", help="Hash file")],
    mask_str: Annotated[Optional[str], typer.Option("--mask",   help="Hashcat mask, e.g. ?d?d?d?d?d?d?d?d")] = None,
    preset:   Annotated[Optional[str], typer.Option("--preset", help="Preset: 8-digit|8-alpha-num|telecom-uk|date-ddmmyyyy|password-year")] = None,
    mode:     Annotated[int, typer.Option("-m","--mode")] = 22000,
    session:  Annotated[Optional[str], typer.Option("--session")] = None,
    optimized:Annotated[bool, typer.Option("-O","--optimized")] = False,
):
    """Brute-force with a mask pattern (attack mode 3).

    \\b
    MASK CHARS
      ?d = digit  ?l = lowercase  ?u = uppercase  ?a = any printable
    \\b
    PRESETS
      8-digit        → ?d?d?d?d?d?d?d?d
      8-alpha-num    → ?a?a?a?a?a?a?a?a
      telecom-uk     → 07?d?d?d?d?d?d?d?d?d
      date-ddmmyyyy  → ?d?d?d?d20?d?d
      password-year  → password?d?d?d?d
    """
    print_section("Mask / Brute-force Crack")
    if not Path(capture).exists(): print_error(f"Not found: {capture}"); raise typer.Exit(1)

    from netrecon.core.cracker import crack_hashcat, MASK_PRESETS
    from netrecon.core.cracker_extras import detect_gpus, estimate_crack_time

    final_mask = mask_str or MASK_PRESETS.get(preset or "", None)
    if not final_mask:
        print_error("Provide --mask or --preset"); raise typer.Exit(1)

    gpu = detect_gpus()
    est = estimate_crack_time("mask-8digit" if "d" * 8 in final_mask else "dict",
                               cpu_only=gpu["cpu_only"])
    print_info(f"GPU: {gpu['backend']} ({gpu['gpu_count']} device(s))")
    print_info(f"Mask: {final_mask}  |  Est. time: {est}")

    crack_hashcat(capture, mode, 3, mask=final_mask,
                  session_name=session, optimized_kernel=optimized)


# ── hash ─────────────────────────────────────────────────────────────────────

@app.command(name="hash")
def hash_cmd(
    capture:  Annotated[str, typer.Argument(help="Hash string or path to hash file")],
    wordlist: Annotated[str, typer.Option("-w","--wordlist")] = "wordlists/rockyou.txt",
    mode:     Annotated[int, typer.Option("-m","--mode",   help="Hashcat -m code (5600=NTLMv2, 0=MD5, 1000=NTLM)")] = 0,
    rules:    Annotated[Optional[str], typer.Option("-r","--rules")] = None,
    session:  Annotated[Optional[str], typer.Option("--session")] = None,
):
    """Crack a generic hash (NTLM, MD5, SHA, NTLMv2, etc.)."""
    print_section("Hash Crack")
    _ensure_rules()
    from netrecon.core.cracker import crack_hashcat
    crack_hashcat(capture, mode, 0, wordlist=wordlist,
                  rules=[rules] if rules else None, session_name=session)


# ── eap ──────────────────────────────────────────────────────────────────────

@app.command()
def eap(
    log:      Annotated[str, typer.Option("-f","--log",      help="hostapd-wpe.log path")],
    wordlist: Annotated[str, typer.Option("-w","--wordlist",  help="Wordlist path")] = "wordlists/rockyou.txt",
    out:      Annotated[str, typer.Option("-o","--out",      help="Hash output file")] = "output/sessions/eap_hashes.txt",
    crack_now:Annotated[bool,typer.Option("--crack",         help="Immediately crack after extraction")] = False,
    session:  Annotated[Optional[str], typer.Option("--session")] = None,
):
    """Extract MSCHAPv2 hashes from hostapd-wpe log and optionally crack them.

    \\b
    WORKFLOW
      1. Run: netrecon wifi evil-twin (with hostapd-wpe for WPA Enterprise)
      2. Parse: netrecon crack eap -f hostapd-wpe.log --crack
      3. View cracked AD credentials: domain\\\\username:password
    """
    print_section("WPA Enterprise EAP Capture")
    from netrecon.core.cracker_extras import parse_hostapd_wpe_log, save_eap_hashes

    try:
        creds = parse_hostapd_wpe_log(log)
    except FileNotFoundError as e:
        print_error(str(e)); raise typer.Exit(1)

    if not creds:
        print_warning("No MSCHAPv2 hashes found in log."); raise typer.Exit(0)

    t = make_table("EAP Hashes Extracted", [("Username","key"),("Domain","value"),("Challenge","muted")])
    for c in creds:
        t.add_row(c["username"], c["domain"] or "—", c["challenge"][:16]+"…")
    console.print(t)

    hash_file = save_eap_hashes(creds, out)

    if crack_now and Path(wordlist).exists():
        from netrecon.core.cracker import crack_hashcat
        crack_hashcat(hash_file, 5600, 0, wordlist=wordlist, session_name=session)


# ── gpu ───────────────────────────────────────────────────────────────────────

@app.command()
def gpu():
    """Detect available GPUs and show hashcat compute backend info."""
    print_section("GPU / Compute Detection")
    from netrecon.core.cracker_extras import display_gpu_info
    display_gpu_info()


# ── history ───────────────────────────────────────────────────────────────────

@app.command()
def history(
    n: Annotated[int, typer.Option("-n", help="Number of entries to show")] = 10,
):
    """Show last N cracked passwords from crack history."""
    print_section("Crack History")
    from netrecon.core.cracker_extras import load_crack_history
    entries = load_crack_history(n)
    if not entries:
        print_warning("No crack history found."); return

    t = make_table(f"Last {n} Cracked Passwords",
                   [("Time","muted"),("Method","accent"),("Target","key"),("Password","value")])
    for e in reversed(entries):
        t.add_row(e.get("timestamp","?"), e.get("method","?"),
                  Path(e.get("target","?")).name, e.get("password","?"))
    console.print(t)


# ── resume ────────────────────────────────────────────────────────────────────

@app.command()
def resume(
    session_name: Annotated[Optional[str], typer.Argument(help="Session name to resume")] = None,
    list_all:     Annotated[bool, typer.Option("--list","-l", help="List saved sessions")] = False,
):
    """Resume an interrupted hashcat session or list saved sessions."""
    print_section("Session Resume")
    from netrecon.core.cracker_extras import list_crack_sessions, resume_crack_session
    from netrecon.core.cracker import run_hashcat_live

    if list_all or not session_name:
        sessions = list_crack_sessions()
        if not sessions:
            print_warning("No saved sessions."); return
        t = make_table("Saved Crack Sessions",
                       [("Name","key"),("Created","muted"),("Hash Type","accent"),("Hash File","value")])
        for s in sessions:
            t.add_row(s["session_name"], s.get("created_at","?"),
                      str(s.get("hash_type","?")), Path(s.get("hash_file","?")).name)
        console.print(t)
        return

    try:
        s = resume_crack_session(session_name)
    except FileNotFoundError as e:
        print_error(str(e)); raise typer.Exit(1)

    import shutil
    if not shutil.which("hashcat"):
        print_error("hashcat not found."); raise typer.Exit(1)

    cmd = ["hashcat", "--session", session_name, "--restore"]
    print_info(f"Resuming: {session_name}")
    run_hashcat_live(cmd, s["hash_file"], s["hash_type"])


# ── types reference ──────────────────────────────────────────────────────────

@app.command()
def types():
    """Show hashcat hash type reference table."""
    print_section("Hash Type Reference")
    from netrecon.core.cracker import list_hash_types
    list_hash_types()


# ── wordlist list ─────────────────────────────────────────────────────────────

@wordlist_app.command(name="list")
def wl_list(path: Annotated[str, typer.Option("-p","--path")] = "wordlists"):
    """List installed wordlists (project + system)."""
    print_section("Wordlist Inventory")
    from netrecon.core.cracker_extras import list_wordlists
    items = list_wordlists(path)
    if not items:
        print_warning("No wordlists found."); return
    t = make_table("Wordlists", [("Name","key"),("Size","value"),("Location","muted")])
    for i in items:
        t.add_row(i["name"], _fmt(i["size"]), i["location"])
    console.print(t)


# ── wordlist download ─────────────────────────────────────────────────────────

@wordlist_app.command(name="download")
def wl_download(
    name: Annotated[str, typer.Argument(help="Preset name: rockyou | seclists-wifi | xato-net | common-credentials | custom")],
    url:  Annotated[Optional[str], typer.Option("--url",  help="Custom URL (when name=custom)")] = None,
    path: Annotated[str,           typer.Option("-p","--path")] = "wordlists",
):
    """Download a wordlist by preset name or custom URL."""
    print_section(f"Download Wordlist: {name}")
    from netrecon.core.cracker_extras import download_wordlist, WORDLIST_SOURCES

    if name not in WORDLIST_SOURCES and name != "custom":
        avail = ", ".join(WORDLIST_SOURCES)
        print_error(f"Unknown preset '{name}'. Available: {avail}, custom")
        raise typer.Exit(1)

    def _progress(done, total):
        pct = done / total * 100 if total else 0
        print(f"\r  Downloading… {_fmt(done)}/{_fmt(total)} ({pct:.0f}%)  ", end="", flush=True)

    result = download_wordlist(name, path, url=url, on_progress=_progress)
    print()  # newline after progress
    if not result:
        raise typer.Exit(1)


# ── wordlist generate ─────────────────────────────────────────────────────────

@wordlist_app.command(name="generate")
def wl_generate(
    ssid:    Annotated[str, typer.Option("--ssid",    "-s", help="Target SSID")],
    output:  Annotated[Optional[str], typer.Option("-o","--output", help="Output file")] = None,
    channel: Annotated[Optional[int], typer.Option("-c","--channel")] = None,
    show:    Annotated[bool, typer.Option("--show",   help="Print first 20 candidates")] = False,
):
    """Generate SSID-based WiFi password candidates.

    \\b
    EXAMPLE
      netrecon crack wordlist generate --ssid "HomeWifi2024" --show
    """
    print_section("SSID Wordlist Generator")
    from netrecon.core.cracker_extras import generate_ssid_wordlist

    out_path = output or f"wordlists/generated/{ssid}_wordlist.txt"
    words = generate_ssid_wordlist(ssid, out_path, channel)
    print_success(f"Generated {len(words)} candidates → {out_path}")

    if show:
        console.print("\n[dim]First 20 candidates:[/dim]")
        for w in words[:20]:
            console.print(f"  [cyan]{w}[/cyan]")
