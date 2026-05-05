"""Safe operations menu for v2 architecture surfaces."""

from InquirerPy import inquirer

from netrecon.menus.helpers import pause, ask_text
from netrecon.utils.console import print_section


def safe_ops_menu():
    while True:
        print_section("SAFE OPS")
        choice = inquirer.select(
            message="Select:",
            pointer="❯",
            qmark="",
            choices=[
                {"name": "📶  Adapter capability audit", "value": "profile"},
                {"name": "🧩  Safe module registry", "value": "modules"},
                {"name": "📁  Capture metadata", "value": "pcap"},
                {"name": "🖥  Dashboard snapshot", "value": "dashboard"},
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if choice == "back":
            return
        if choice == "profile":
            from netrecon.commands.scan import profile
            profile()
        elif choice == "modules":
            from netrecon.commands.scan import modules
            modules()
        elif choice == "pcap":
            from netrecon.commands.sniff import pcap_info
            path = ask_text("Capture file path:")
            pcap_info(path)
        elif choice == "dashboard":
            from netrecon.commands.dashboard import show
            show(0)
        pause()
