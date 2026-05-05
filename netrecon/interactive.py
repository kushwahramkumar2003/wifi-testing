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
from netrecon.config_manager import config_manager
from netrecon.utils.logger import setup_logger
from netrecon.menus.recon_menu import recon_menu
from netrecon.menus.wifi_menu import wifi_menu
from netrecon.menus.crack_menu import crack_menu
from netrecon.menus.stress_menu import stress_menu
from netrecon.menus.utils_menu import utils_menu
from netrecon.menus.workflow_menu import workflow_menu
from netrecon.menus.safe_ops_menu import safe_ops_menu
from netrecon.menus.mitm_menu import mitm_menu
from netrecon.menus.evil_twin_menu import evil_twin_menu
from netrecon.menus.report_menu import report_menu


def run_interactive():
    """Main interactive menu loop with cleanup on exit."""
    config = config_manager.load()
    setup_logger(config["output_dir"], config["log_level"])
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
        "mitm": mitm_menu,
        "evil_twin": evil_twin_menu,
        "utils": utils_menu,
        "safe_ops": safe_ops_menu,
        "report": report_menu,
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
                    {"name": "👿  Evil Twin   — Rogue AP, KARMA, captive portal", "value": "evil_twin"},
                    {"name": "🔓  Crack       — WPA, hashcat, John the Ripper", "value": "crack"},
                    {"name": "⚡  Stress      — Network load testing", "value": "stress"},
                    {"name": "🕵️   MITM        — ARP poison, intercept, SSL strip", "value": "mitm"},
                    {"name": "🧭  Safe Ops    — Profiles, modules, capture metadata", "value": "safe_ops"},
                    {"name": "📊  Reports     — Sessions, exports, replay", "value": "report"},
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
