"""
NetRecon — Stress Test Commands
Network load testing: deauth flood, beacon flood, ARP flood.
FOR AUTHORIZED TESTING ONLY.
"""

import typer
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import console, print_section, print_error, print_warning
from netrecon.utils.root_check import require_root

app = typer.Typer(
    name="stress",
    help="⚡ Network stress testing — FOR AUTHORIZED USE ONLY",
    no_args_is_help=True,
)


@app.command()
def deauth(
    channel: Annotated[int, typer.Option("-c", "--channel", help="WiFi channel to flood")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Flood duration in seconds")] = 30,
):
    """Broadcast deauth flood on a channel — disconnects all clients."""
    require_root()
    print_section("Deauth Flood Stress Test")

    from netrecon.utils.validators import validate_channel
    from netrecon.core.stress_engine import deauth_flood

    if not validate_channel(channel):
        print_error(f"Invalid channel: {channel}")
        raise typer.Exit(1)

    deauth_flood(interface, channel, duration)


@app.command()
def beacon(
    channel: Annotated[int, typer.Option("-c", "--channel", help="Channel to broadcast on")] = 6,
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    count: Annotated[int, typer.Option("-n", "--count", help="Number of fake SSIDs")] = 50,
    duration: Annotated[int, typer.Option("-d", "--duration", help="Flood duration in seconds")] = 30,
    ssids: Annotated[Optional[str], typer.Option("-s", "--ssids", help="Comma-separated custom SSID names")] = None,
):
    """Beacon flood — create fake WiFi networks to confuse scanners."""
    require_root()
    print_section("Beacon Flood Stress Test")

    from netrecon.core.stress_engine import beacon_flood

    ssid_list = ssids.split(",") if ssids else None
    beacon_flood(interface, ssid_list, channel, count, duration)


@app.command()
def arp(
    target: Annotated[str, typer.Argument(help="Target IP address to flood")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Network interface")] = "wlan0",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Flood duration in seconds")] = 30,
):
    """ARP flood — overwhelm a target with ARP requests."""
    require_root()
    print_section("ARP Flood Stress Test")

    from netrecon.utils.validators import validate_ip
    from netrecon.core.stress_engine import arp_flood

    if not validate_ip(target):
        print_error(f"Invalid IP address: {target}")
        raise typer.Exit(1)

    arp_flood(interface, target, duration)
