"""
NetRecon — Traditional CLI Mode (subcommand-based)
Access via: netrecon --cli [command] [options]
"""

import typer
from netrecon.utils.console import print_banner, console
from netrecon.commands import recon, wifi, crack, stress, utils, mitm, spoof, sniff, scan, report, dashboard
from netrecon.commands.plugins import plugins_app, profile_app
from netrecon.config_manager import config_manager
from netrecon.utils.logger import setup_logger

app = typer.Typer(
    name="netrecon",
    help="⚡ NetRecon — WiFi & Network Security Testing CLI",
    no_args_is_help=True,
    rich_markup_mode="rich",
    pretty_exceptions_enable=True,
    pretty_exceptions_show_locals=False,
)

app.add_typer(recon.app,      name="recon")
app.add_typer(wifi.app,       name="wifi")
app.add_typer(crack.app,      name="crack")
app.add_typer(stress.app,     name="stress")
app.add_typer(stress.app,     name="dos")
app.add_typer(utils.app,      name="utils")
app.add_typer(mitm.app,       name="mitm")
app.add_typer(spoof.app,      name="spoof")
app.add_typer(sniff.app,      name="sniff")
app.add_typer(scan.app,       name="scan")
app.add_typer(report.app,     name="report")
app.add_typer(dashboard.app,  name="dashboard")
app.add_typer(dashboard.app,  name="tui")
app.add_typer(plugins_app,    name="plugins")
app.add_typer(profile_app,    name="profile")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", "-v", help="Show version"),
    set_config: list[str] = typer.Option(None, "--set", help="Override config values: key=value"),
):
    """⚡ NetRecon v2.0.0 — CLI Mode"""
    print_banner()
    if version:
        from netrecon import __version__
        console.print(f"[title]NetRecon[/title] v{__version__}")
        raise typer.Exit()
    config_manager.load()
    if set_config:
        config_manager.apply_override_strings(set_config)
    config = config_manager.get()
    setup_logger(config["output_dir"], config["log_level"])
