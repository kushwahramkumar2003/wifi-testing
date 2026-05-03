"""
NetRecon — Main Entry Point
Launches the interactive TUI menu by default.
Also supports CLI subcommands via --cli flag.
"""

import sys


def app_entry():
    """Entry point called by the `netrecon` console script."""
    # If --cli flag is passed, use the traditional CLI mode
    if "--cli" in sys.argv:
        sys.argv.remove("--cli")
        from netrecon.cli import app
        app()
    else:
        # Default: interactive TUI menu
        from netrecon.interactive import run_interactive
        run_interactive()


if __name__ == "__main__":
    app_entry()
