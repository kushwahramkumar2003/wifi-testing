"""Crack submenu — WPA, hashcat (local+distributed), John the Ripper, wordlists."""
import os
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_section, print_info, print_warning, print_error, print_success, make_table
from netrecon.menus.helpers import pause, ask_text, ask_number, ask_confirm


def crack_menu():
    while True:
        console.print("\n[title]━━━ 🔓 CRACK ━━━[/title]")
        c = inquirer.select(
            message="Select:", pointer="❯", qmark="",
            choices=[
                {"name": "📡  Crack WPA Handshake (aircrack-ng)", "value": "wpa"},
                Separator("── Hashcat ──"),
                {"name": "#️⃣   Crack Hash — local hashcat", "value": "hash_local"},
                {"name": "🖥️   Distributed Crack — split across machines", "value": "hash_dist"},
                Separator("── John the Ripper ──"),
                {"name": "🔨  Crack with John the Ripper", "value": "john"},
                {"name": "👁   Show cracked (John potfile)", "value": "john_show"},
                Separator("── Reference ──"),
                {"name": "📋  Hash Type Reference Table", "value": "types"},
                {"name": "📋  John Formats List", "value": "john_fmt"},
                {"name": "📝  Wordlist Manager", "value": "wordlist"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        actions = {
            "wpa": _wpa, "hash_local": _hash_local, "hash_dist": _hash_dist,
            "john": _john, "john_show": _john_show, "types": _types,
            "john_fmt": _john_fmt, "wordlist": _wordlist,
        }
        actions[c]()


def _wpa():
    print_section("WPA Crack (aircrack-ng)")
    cap = ask_text("Capture file (.cap):")
    wl = ask_text("Wordlist:", "./wordlists/rockyou.txt")
    bssid = ask_text("BSSID (blank=auto):", "")
    from netrecon.core.cracker import crack_wpa
    crack_wpa(cap, wl, bssid or None)
    pause()


def _hash_local():
    print_section("Hashcat — Local")
    hash_val = ask_text("Hash (or path to hash file):")
    ht = int(ask_number("Hash type (-m code, 0=MD5):", 0))

    mode = inquirer.select(message="Attack mode:", choices=[
        {"name": "Dictionary (wordlist)", "value": 0},
        {"name": "Brute-force / Mask", "value": 3},
        {"name": "Hybrid (dict+mask)", "value": 6},
    ]).execute()

    if mode == 0:
        wl = ask_text("Wordlist:", "./wordlists/rockyou.txt")
        rules = ask_confirm("Enable rules (word mutations)?")
    elif mode == 3:
        wl = ask_text("Mask (e.g. ?a?a?a?a?a?a):", "?a?a?a?a?a?a")
        rules = False
    else:
        wl = ask_text("Wordlist:", "./wordlists/rockyou.txt")
        rules = False

    inc = False
    if mode == 3:
        inc = ask_confirm("Incremental mode?", True)

    from netrecon.core.cracker import crack_hash_local
    crack_hash_local(hash_val, ht, wl, rules=rules, attack_mode=mode, increment=inc)
    pause()


def _hash_dist():
    print_section("Distributed Hashcat")
    console.print("[info]  Split a wordlist attack across multiple machines.[/info]")
    console.print("[muted]  Each machine gets a portion of the wordlist via --skip/--limit.[/muted]\n")

    hash_val = ask_text("Hash (or hash file):")
    ht = int(ask_number("Hash type (-m):", 0))
    wl = ask_text("Wordlist (must be on all machines):", "./wordlists/rockyou.txt")
    n = int(ask_number("Number of machines:", 2, 2, 20))
    rules = ask_confirm("Enable rules?")

    from netrecon.core.cracker import generate_distributed_commands, display_distributed_commands
    cmds = generate_distributed_commands(hash_val, ht, wl, n, rules)
    display_distributed_commands(cmds)

    console.print("\n[info]  Copy each command to the respective machine and run.[/info]")
    console.print("[muted]  After cracking, use: hashcat -m <type> <hash> --show[/muted]")
    pause()


def _john():
    print_section("John the Ripper")
    hf = ask_text("Hash file:")
    fmt = ask_text("Format (blank=auto, e.g. raw-md5, nt, bcrypt):", "")

    mode = inquirer.select(message="Mode:", choices=[
        {"name": "Wordlist attack", "value": "wordlist"},
        {"name": "Incremental (brute-force)", "value": "incremental"},
        {"name": "Default (John decides)", "value": "default"},
    ]).execute()

    wl = None
    inc = False
    rules = None
    if mode == "wordlist":
        wl = ask_text("Wordlist:", "./wordlists/rockyou.txt")
        if ask_confirm("Enable rules?"):
            rules = inquirer.select(message="Rules:", choices=[
                "Jumbo", "best64", "All", "Single", "Extra",
            ]).execute()
    elif mode == "incremental":
        inc = True

    from netrecon.core.cracker import crack_john
    crack_john(hf, wl, fmt or None, rules, inc)
    pause()


def _john_show():
    print_section("Show Cracked (John)")
    hf = ask_text("Hash file:")
    fmt = ask_text("Format (blank=auto):", "")
    from netrecon.core.cracker import john_show
    john_show(hf, fmt or None)
    pause()


def _types():
    print_section("Hash Type Reference")
    from netrecon.core.cracker import list_hash_types
    list_hash_types()
    pause()


def _john_fmt():
    print_section("John the Ripper Formats")
    from netrecon.core.cracker import list_john_formats
    list_john_formats()
    pause()


def _wordlist():
    print_section("Wordlist Manager")
    action = inquirer.select(message="Action:", choices=[
        {"name": "📋  List wordlists", "value": "list"},
        {"name": "⚙️   Generate test wordlist", "value": "gen"},
        {"name": "⬇️   Download rockyou.txt", "value": "dl"},
    ]).execute()

    path = "./wordlists"
    os.makedirs(path, exist_ok=True)

    if action == "list":
        files = [f for f in os.listdir(path) if f.endswith(".txt")] if os.path.exists(path) else []
        if files:
            table = make_table("Wordlists", [("File", "key"), ("Size", "value")])
            for f in files:
                sz = os.path.getsize(os.path.join(path, f))
                table.add_row(f, f"{sz/1024:.1f} KB" if sz > 1024 else f"{sz} B")
            console.print(table)
        else:
            print_warning("No wordlists found.")
    elif action == "gen":
        words = ["password","123456","12345678","qwerty","abc123","letmein","dragon",
                 "master","sunshine","passw0rd","shadow","123123","superman","admin",
                 "welcome","admin123","root","toor","default","guest","wifi","wireless",
                 "internet","network","router","password1","password123","batman","football"]
        with open(f"{path}/test_wordlist.txt", "w") as f:
            f.write("\n".join(words) + "\n")
        print_success(f"Generated: {path}/test_wordlist.txt ({len(words)} words)")
    elif action == "dl":
        sys_paths = ["/usr/share/wordlists/rockyou.txt.gz", "/usr/share/wordlists/rockyou.txt"]
        for p in sys_paths:
            if os.path.exists(p):
                print_success(f"Found system copy: {p}")
                print_info(f"Copy: cp {p} {path}/rockyou.txt")
                pause(); return
        print_info("Download: curl -L -o wordlists/rockyou.txt https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt")
    pause()
