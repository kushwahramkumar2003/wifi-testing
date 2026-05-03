"""
NetRecon — Interactive TUI Entry Point
Main menu loop with session management and auto-cleanup.
"""

import sys
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_banner
from netrecon.utils.root_check import is_root
from netrecon.core.session import session
from netrecon.menus.recon_menu import recon_menu
from netrecon.menus.wifi_menu import wifi_menu
from netrecon.menus.crack_menu import crack_menu
from netrecon.menus.stress_menu import stress_menu
from netrecon.menus.utils_menu import utils_menu
from netrecon.menus.workflow_menu import workflow_menu


def run_interactive():
    """Main interactive menu loop with cleanup on exit."""
    print_banner()

    # Register cleanup so monitor mode is always restored on exit
    session.register_cleanup()

    if not is_root():
        console.print("[warning]  ⚠ Not running as root. WiFi ops need sudo.[/warning]")
        console.print("[muted]  Run: sudo .venv/bin/netrecon[/muted]\n")

    menu_map = {
        "workflow": workflow_menu,
        "recon": recon_menu,
        "wifi": wifi_menu,
        "crack": crack_menu,
        "stress": stress_menu,
        "utils": utils_menu,
    }

    while True:
        try:
            # Status bar
            console.print(f"\n[muted]  {session.get_status_line()}[/muted]")

            choice = inquirer.select(
                message="Select module:",
                choices=[
                    {"name": "🚀  Workflows   — Guided end-to-end testing", "value": "workflow"},
                    Separator("── Modules ──"),
                    {"name": "🔍  Recon       — Scanning & discovery", "value": "recon"},
                    {"name": "📡  WiFi        — Monitor, deauth, handshake", "value": "wifi"},
                    {"name": "🔓  Crack       — WPA, hashcat, John the Ripper", "value": "crack"},
                    {"name": "⚡  Stress      — Network load testing", "value": "stress"},
                    {"name": "🛠   Utils       — Interfaces, MAC, checks", "value": "utils"},
                    Separator(),
                    {"name": "🚪  Exit", "value": "exit"},
                ],
                pointer="❯",
                qmark="⚡",
            ).execute()

            if choice == "exit":
                session.cleanup()
                console.print("\n[success]  Goodbye! Stay ethical. 🔐[/success]\n")
                sys.exit(0)

            menu_map[choice]()

        except KeyboardInterrupt:
            console.print("\n[warning]  Ctrl+C — cleaning up...[/warning]")
            session.cleanup()
            console.print("[success]  Goodbye! 🔐[/success]\n")
            sys.exit(0)
        except EOFError:
            session.cleanup()
            sys.exit(0)


if __name__ == "__main__":
    run_interactive()
