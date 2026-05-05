"""Report menu for saved sessions, exports, and merges."""

from InquirerPy import inquirer

from netrecon.menus.helpers import ask_confirm, ask_number, ask_text, pause
from netrecon.utils.console import print_error, print_section
from netrecon.utils.reporter import clean_reports, generate_session_report, list_sessions, merge_sessions, save_session_payload


def report_menu():
    while True:
        print_section("REPORTS")
        choice = inquirer.select(
            message="Select:",
            pointer="❯",
            qmark="",
            choices=[
                {"name": "📋  List sessions", "value": "list"},
                {"name": "🧾  Generate report", "value": "generate"},
                {"name": "🧩  Merge sessions", "value": "merge"},
                {"name": "🖥  Replay session", "value": "replay"},
                {"name": "🧹  Clean old artifacts", "value": "clean"},
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if choice == "back":
            return
        if choice == "list":
            from netrecon.commands.report import list_reports
            list_reports()
        elif choice == "generate":
            session_id = ask_text("Session ID (blank=latest):", "")
            latest = not session_id
            fmt = inquirer.select(message="Format:", choices=["html", "json", "csv", "pdf"], pointer="❯").execute()
            auto_open = ask_confirm("Open HTML report after generation?", default=(fmt == "html"))
            try:
                generate_session_report(session_id=session_id or None, latest=latest, fmt=fmt, auto_open=auto_open)
            except Exception as exc:
                print_error(str(exc))
        elif choice == "replay":
            sessions = list_sessions()
            if not sessions:
                print_error("No sessions available.")
            else:
                choices = [{"name": item["session_id"], "value": item["session_id"]} for item in sessions]
                selected = inquirer.select(message="Session:", choices=choices, pointer="❯").execute()
                from netrecon.commands.dashboard import replay
                replay(selected, False)
        elif choice == "merge":
            sessions = list_sessions()
            if len(sessions) < 2:
                print_error("At least two sessions are required.")
            else:
                choices = [{"name": item["session_id"], "value": item["session_id"]} for item in sessions]
                selected = inquirer.checkbox(
                    message="Select sessions to merge:",
                    choices=choices,
                    pointer="❯",
                    instruction="(↑↓ move, SPACE select, ENTER confirm)",
                ).execute()
                if len(selected) < 2:
                    print_error("Select at least two sessions.")
                else:
                    merged_id = ask_text("Merged session ID (blank=auto):", "")
                    try:
                        payload = merge_sessions(selected, merged_session_id=merged_id or None)
                        path = save_session_payload(payload)
                        from netrecon.utils.console import print_success
                        print_success(f"Merged session saved: {path}")
                    except Exception as exc:
                        print_error(str(exc))
        elif choice == "clean":
            days = int(ask_number("Remove older than (days):", 30, 1, 3650))
            removed = clean_reports(days)
            from netrecon.utils.console import print_success
            print_success(f"Removed {removed} old artifact(s).")
        pause()
