"""Automated Workflows — menu router only."""
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console


def workflow_menu():
    while True:
        console.print("\n[title]━━━ 🚀 WORKFLOWS ━━━[/title]")
        c = inquirer.select(
            message="Select workflow:", pointer="❯", qmark="",
            choices=[
                {"name": "🔐  WiFi Password Strength Test (full pipeline)", "value": "wifi_pwd"},
                {"name": "⚡  Network Stress Test (scan → clients → deauth)", "value": "stress"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        if c == "wifi_pwd":
            from netrecon.menus.workflow_password import run_wifi_password_workflow
            run_wifi_password_workflow()
        elif c == "stress":
            from netrecon.menus.workflow_stress import run_stress_workflow
            run_stress_workflow()
