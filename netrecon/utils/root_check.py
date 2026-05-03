"""
NetRecon — Root Privilege Checker
Ensures CLI is running with sudo / root for raw socket operations.
"""

import os
import sys
from netrecon.utils.console import console, print_error


def require_root():
    """Exit immediately if not running as root."""
    if os.geteuid() != 0:
        print_error("NetRecon requires root privileges for network operations.")
        console.print("[muted]  Run with: [bold]sudo netrecon <command>[/bold][/muted]")
        sys.exit(1)


def is_root() -> bool:
    """Check if running as root without exiting."""
    return os.geteuid() == 0
