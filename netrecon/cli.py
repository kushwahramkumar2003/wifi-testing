"""
NetRecon — Traditional CLI Mode (subcommand-based)
Access via: netrecon --cli [command] [options]
"""

import typer
from netrecon.utils.console import print_banner, console
from netrecon.commands import recon, wifi, crack, stress, utils

app = typer.Typer(
    name="netrecon",
    help="⚡ NetRecon — WiFi & Network Security Testing CLI",
    no_args_is_help=True,
    rich_markup_mode="rich",
    pretty_exceptions_enable=True,
    pretty_exceptions_show_locals=False,
)

app.add_typer(recon.app, name="recon")
app.add_typer(wifi.app, name="wifi")
app.add_typer(crack.app, name="crack")
app.add_typer(stress.app, name="stress")
app.add_typer(utils.app, name="utils")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", "-v", help="Show version"),
):
    """⚡ NetRecon v1.0.0 — CLI Mode"""
    print_banner()
    if version:
        from netrecon import __version__
        console.print(f"[title]NetRecon[/title] v{__version__}")
        raise typer.Exit()
