"""
NetRecon — Crack Commands
Password and hash cracking: WPA handshake, hash files, hash type reference.
"""

import typer
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import console, print_section, print_info, print_error, print_warning
from netrecon.utils.root_check import require_root

app = typer.Typer(
    name="crack",
    help="🔓 Password cracking — WPA handshakes & hash files",
    no_args_is_help=True,
)


@app.command()
def wpa(
    capture: Annotated[str, typer.Option("-c", "--capture", help="Path to .cap file with handshake")],
    wordlist: Annotated[str, typer.Option("-w", "--wordlist", help="Path to wordlist file")],
    bssid: Annotated[Optional[str], typer.Option("-b", "--bssid", help="Target BSSID (if multiple in capture)")] = None,
):
    """Crack a WPA handshake using aircrack-ng with a wordlist."""
    print_section("WPA Handshake Cracking")

    from netrecon.utils.validators import validate_file_exists
    from netrecon.core.cracker import crack_wpa

    if not validate_file_exists(capture):
        print_error(f"Capture file not found: {capture}")
        raise typer.Exit(1)

    if not validate_file_exists(wordlist):
        print_error(f"Wordlist not found: {wordlist}")
        raise typer.Exit(1)

    crack_wpa(capture, wordlist, bssid)


@app.command()
def hash(
    hash_value: Annotated[str, typer.Argument(help="Hash string or path to hash file")],
    hash_type: Annotated[int, typer.Option("-t", "--type", help="Hashcat hash type code (use 'netrecon crack types' to see list)")] = 0,
    wordlist: Annotated[str, typer.Option("-w", "--wordlist", help="Path to wordlist file")] = "./wordlists/rockyou.txt",
    rules: Annotated[bool, typer.Option("--rules", help="Enable hashcat rules for word mutations")] = False,
):
    """Crack a password hash using hashcat."""
    print_section("Hash Cracking")

    from netrecon.core.cracker import crack_hash

    crack_hash(hash_value, hash_type, wordlist, rules)


@app.command()
def types():
    """Show common hashcat hash type codes for reference."""
    print_section("Hashcat Hash Types")

    from netrecon.core.cracker import list_hash_types
    list_hash_types()

    console.print("\n[muted]  Full list: hashcat --help | grep -i 'hash mode'[/muted]")
    console.print("[muted]  Or visit: https://hashcat.net/wiki/doku.php?id=example_hashes[/muted]")


@app.command()
def wordlist(
    generate: Annotated[bool, typer.Option("--generate", help="Generate a basic test wordlist")] = False,
    download: Annotated[bool, typer.Option("--download", help="Download rockyou.txt wordlist")] = False,
    path: Annotated[str, typer.Option("-p", "--path", help="Wordlist directory")] = "./wordlists",
):
    """Manage wordlists — generate test lists or download popular ones."""
    import os

    print_section("Wordlist Manager")

    if generate:
        # Generate a basic test wordlist
        output_file = os.path.join(path, "test_wordlist.txt")
        os.makedirs(path, exist_ok=True)

        common_passwords = [
            "password", "123456", "12345678", "qwerty", "abc123",
            "monkey", "1234567", "letmein", "trustno1", "dragon",
            "baseball", "iloveyou", "master", "sunshine", "ashley",
            "bailey", "passw0rd", "shadow", "123123", "654321",
            "superman", "qazwsx", "michael", "football", "password1",
            "password123", "batman", "login", "admin", "welcome",
            "hello", "charlie", "donald", "princess", "starwars",
            "wifi", "wireless", "internet", "network", "router",
            "admin123", "root", "toor", "default", "guest",
        ]

        with open(output_file, "w") as f:
            f.write("\n".join(common_passwords) + "\n")

        from netrecon.utils.console import print_success
        print_success(f"Test wordlist generated: {output_file} ({len(common_passwords)} words)")

    elif download:
        import subprocess

        output_file = os.path.join(path, "rockyou.txt")
        os.makedirs(path, exist_ok=True)

        if os.path.exists(output_file):
            print_warning(f"rockyou.txt already exists at {output_file}")
            return

        # Check if rockyou.txt.gz exists on the system (common on Kali/Arch)
        system_paths = [
            "/usr/share/wordlists/rockyou.txt.gz",
            "/usr/share/wordlists/rockyou.txt",
            "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
        ]

        for sys_path in system_paths:
            if os.path.exists(sys_path):
                if sys_path.endswith(".gz"):
                    print_info(f"Found compressed: {sys_path}")
                    print_info("Decompressing...")
                    subprocess.run(
                        ["gunzip", "-k", sys_path],
                        capture_output=True, timeout=60
                    )
                    decompressed = sys_path[:-3]
                    if os.path.exists(decompressed):
                        subprocess.run(["cp", decompressed, output_file], timeout=30)
                        from netrecon.utils.console import print_success
                        print_success(f"rockyou.txt copied to {output_file}")
                        return
                else:
                    subprocess.run(["cp", sys_path, output_file], timeout=30)
                    from netrecon.utils.console import print_success
                    print_success(f"rockyou.txt copied to {output_file}")
                    return

        # Download from web
        print_info("Downloading rockyou.txt (this may take a while)...")
        try:
            subprocess.run(
                [
                    "curl", "-L", "-o", output_file + ".gz",
                    "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt"
                ],
                timeout=300,
            )
            from netrecon.utils.console import print_success
            print_success(f"Downloaded to {output_file}")
        except Exception as e:
            print_error(f"Download failed: {e}")

    else:
        # List existing wordlists
        if os.path.exists(path):
            files = os.listdir(path)
            wordlists = [f for f in files if f.endswith(".txt")]
            if wordlists:
                from netrecon.utils.console import make_table
                table = make_table("Available Wordlists", [
                    ("File", "key"),
                    ("Size", "value"),
                    ("Lines (est.)", "muted"),
                ])
                for wl in wordlists:
                    full_path = os.path.join(path, wl)
                    size = os.path.getsize(full_path)
                    # Estimate lines
                    lines_est = size // 10  # rough estimate
                    size_str = _format_size(size)
                    table.add_row(wl, size_str, f"~{lines_est:,}")
                console.print(table)
            else:
                print_warning("No wordlists found. Use --generate or --download")
        else:
            print_warning(f"Wordlist directory not found: {path}")


def _format_size(size_bytes: int) -> str:
    """Format bytes to human readable size."""
    for unit in ["B", "KB", "MB", "GB"]:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"
