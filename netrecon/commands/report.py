"""
Session reporting commands.
"""

import os

import typer
from typing_extensions import Annotated

from netrecon.config_manager import config_manager
from netrecon.utils.console import console, make_table, print_error, print_info, print_section, print_success
from netrecon.utils.reporter import clean_reports, generate_session_report, list_sessions, load_session, merge_sessions, open_report_path, save_session_payload

app = typer.Typer(
    name="report",
    help="📊 Session reporting and export",
    no_args_is_help=True,
)


@app.command("list")
def list_reports():
    """List saved sessions."""
    print_section("Saved Sessions")
    sessions = list_sessions()
    if not sessions:
        print_info("No saved sessions found.")
        return
    table = make_table("Sessions", [
        ("Session ID", "key"),
        ("Type", "value"),
        ("Status", "value"),
        ("Started", "muted"),
    ])
    for session in sessions:
        table.add_row(
            session.get("session_id", "n/a"),
            session.get("attack_type", "n/a"),
            session.get("status", "n/a"),
            session.get("started_at", "n/a"),
        )
    console.print(table)


@app.command("generate")
def generate(
    session_id: Annotated[str | None, typer.Argument(help="Session id", show_default=False)] = None,
    latest: Annotated[bool, typer.Option("--latest", help="Use the latest session")] = False,
    fmt: Annotated[str, typer.Option("-f", "--format", help="html, json, csv, pdf")] = "html",
    auto_open: Annotated[bool, typer.Option("--open", help="Open HTML report after generation")] = False,
):
    """Generate a report for a session."""
    try:
        generate_session_report(session_id=session_id, latest=latest, fmt=fmt, auto_open=auto_open)
    except Exception as exc:
        print_error(str(exc))
        raise typer.Exit(1)


@app.command("open")
def open_session_report(
    session_id: Annotated[str | None, typer.Argument(help="Session id", show_default=False)] = None,
    latest: Annotated[bool, typer.Option("--latest", help="Use the latest session")] = False,
):
    """Open an existing generated HTML report, or generate one first."""
    session = load_session(session_id=session_id, latest=latest)
    if not session:
        print_error("No matching session found")
        raise typer.Exit(1)
    output_dir = config_manager.get()["output_dir"]
    path = os.path.join(output_dir, "reports", f"session_{session['session_id']}.html")
    if not os.path.exists(path):
        path = generate_session_report(session_id=session["session_id"], fmt="html", auto_open=False)
    open_report_path(path)


@app.command("clean")
def clean(
    older_than: Annotated[int, typer.Option("--older-than", help="Age in days")] = 30,
):
    """Remove old session and report artifacts."""
    removed = clean_reports(older_than)
    print_success(f"Removed {removed} old artifact(s).")


@app.command("merge")
def merge(
    session_ids: Annotated[list[str], typer.Argument(help="Session ids to combine")],
    merged_id:   Annotated[str | None, typer.Option("--id", help="Optional merged session id")] = None,
):
    """Merge multiple saved sessions into one aggregate assessment session."""
    try:
        payload = merge_sessions(session_ids, merged_session_id=merged_id)
        path = save_session_payload(payload)
        print_success(f"Merged session saved: {path}")
    except Exception as exc:
        print_error(str(exc))
        raise typer.Exit(1)


@app.command("export")
def export(
    session_id: Annotated[str | None, typer.Argument(help="Session id", show_default=False)] = None,
    latest:     Annotated[bool, typer.Option("--latest")] = False,
    fmt:        Annotated[str,  typer.Option("-f","--format", help="csv | json | pdf | timeline")] = "csv",
    auto_open:  Annotated[bool, typer.Option("--open")] = False,
):
    """Export session data — csv, json, pdf, or interactive timeline HTML.

    \\b
    FORMATS
      csv       Spreadsheet with hosts, ports, WiFi, credentials, MITM flows
      json      Machine-readable full report
      pdf       PDF via weasyprint (install: pip install weasyprint)
      timeline  Interactive Chart.js timeline HTML
    """
    print_section(f"Export Report ({fmt.upper()})")
    from netrecon.utils.reporter import (
        generate_session_report, load_session, record_to_session_summary,
        generate_timeline_html, _report_dir,
    )
    if fmt == "timeline":
        session = load_session(session_id=session_id, latest=latest)
        if not session:
            print_error("No matching session found"); raise typer.Exit(1)
        report = record_to_session_summary(session)
        stem   = f"timeline_{report['session_id']}"
        out    = str(_report_dir() / f"{stem}.html")
        generate_timeline_html(report, out)
        print_success(f"Timeline HTML → {out}")
        if auto_open:
            open_report_path(out)
    else:
        try:
            generate_session_report(session_id=session_id, latest=latest,
                                    fmt=fmt, auto_open=auto_open)
        except Exception as exc:
            print_error(str(exc)); raise typer.Exit(1)


@app.command("timeline")
def timeline(
    session_id: Annotated[str | None, typer.Argument()] = None,
    latest:     Annotated[bool, typer.Option("--latest")] = False,
    auto_open:  Annotated[bool, typer.Option("--open")] = True,
):
    """Generate and open an interactive Chart.js session timeline."""
    print_section("Timeline Export")
    from netrecon.utils.reporter import (
        load_session, record_to_session_summary,
        generate_timeline_html, _report_dir,
    )
    session = load_session(session_id=session_id, latest=latest)
    if not session:
        print_error("No matching session found"); raise typer.Exit(1)
    report = record_to_session_summary(session)
    out = str(_report_dir() / f"timeline_{report['session_id']}.html")
    generate_timeline_html(report, out)
    print_success(f"Timeline → {out}")
    if auto_open:
        open_report_path(out)

