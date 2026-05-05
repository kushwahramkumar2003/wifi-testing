"""
NetRecon — WiFi Commands
WiFi attacks: monitor mode, deauth, handshake capture, channel control, client enumeration.
"""

import typer
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import console, print_section, print_info, print_error, print_warning
from netrecon.utils.root_check import require_root

app = typer.Typer(
    name="wifi",
    help="📡 WiFi operations — monitor mode, deauth, handshake capture",
    no_args_is_help=True,
)


@app.command()
def monitor(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Wireless interface")] = "wlan0",
    off: Annotated[bool, typer.Option("--off", help="Disable monitor mode instead of enabling")] = False,
):
    """Enable or disable monitor mode on a wireless interface."""
    require_root()

    from netrecon.core.wifi_manager import enable_monitor, disable_monitor

    if off:
        print_section("Disable Monitor Mode")
        disable_monitor(interface)
    else:
        print_section("Enable Monitor Mode")
        mon_iface = enable_monitor(interface)
        if mon_iface:
            print_info(f"Use '{mon_iface}' for WiFi commands now.")


@app.command()
def deauth(
    ap: Annotated[str, typer.Option("-a", "--ap", help="Access Point BSSID (MAC address)")],
    target: Annotated[str, typer.Option("-t", "--target", help="Target client MAC (broadcast if omitted)")] = "ff:ff:ff:ff:ff:ff",
    count: Annotated[int, typer.Option("-c", "--count", help="Number of deauth frames (0=infinite)")] = 10,
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    method: Annotated[str, typer.Option("-m", "--method", help="Method: scapy or aireplay")] = "scapy",
    interval: Annotated[float, typer.Option("--interval", help="Delay between frames (seconds)")] = 0.1,
):
    """Send deauthentication frames to disconnect a client from an AP."""
    require_root()
    print_section("Deauthentication Attack")

    from netrecon.utils.validators import validate_mac

    if not validate_mac(ap):
        print_error(f"Invalid AP MAC: {ap}")
        raise typer.Exit(1)

    if target != "ff:ff:ff:ff:ff:ff" and not validate_mac(target):
        print_error(f"Invalid target MAC: {target}")
        raise typer.Exit(1)

    if method == "aireplay":
        from netrecon.core.deauth import send_deauth_aireplay
        send_deauth_aireplay(interface, ap, target if target != "ff:ff:ff:ff:ff:ff" else None, count)
    else:
        from netrecon.core.deauth import send_deauth
        send_deauth(interface, ap, target, count, interval)


@app.command()
def capture(
    ap: Annotated[str, typer.Option("-a", "--ap", help="Target AP BSSID")],
    channel: Annotated[int, typer.Option("-c", "--channel", help="AP channel")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    output: Annotated[Optional[str], typer.Option("-o", "--output", help="Output file path (without extension)")] = None,
    timeout: Annotated[int, typer.Option("-t", "--timeout", help="Capture timeout in seconds")] = 60,
    no_deauth: Annotated[bool, typer.Option("--no-deauth", help="Don't send deauth to trigger handshake")] = False,
):
    """Capture a WPA handshake from a target access point."""
    require_root()
    print_section("WPA Handshake Capture")

    from netrecon.utils.validators import validate_mac
    from netrecon.core.handshake import capture_handshake

    if not validate_mac(ap):
        print_error(f"Invalid AP MAC: {ap}")
        raise typer.Exit(1)

    capture_handshake(
        interface=interface,
        ap_bssid=ap,
        channel=channel,
        output_file=output,
        timeout=timeout,
        deauth=not no_deauth,
    )


@app.command()
def channel(
    ch: Annotated[int, typer.Argument(help="Channel number to set")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
):
    """Set the wireless interface to a specific channel."""
    require_root()

    from netrecon.utils.validators import validate_channel
    from netrecon.core.wifi_manager import set_channel

    if not validate_channel(ch):
        print_error(f"Invalid WiFi channel: {ch}")
        raise typer.Exit(1)

    set_channel(interface, ch)


@app.command()
def clients(
    ap: Annotated[str, typer.Option("-a", "--ap", help="Target AP BSSID")],
    ch: Annotated[int, typer.Option("-c", "--channel", help="AP channel")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Scan duration in seconds")] = 15,
    save: Annotated[bool, typer.Option("--save", help="Save results to file")] = False,
):
    """List clients connected to a specific access point."""
    require_root()
    print_section("Client Enumeration")

    from netrecon.utils.validators import validate_mac
    from netrecon.core.wifi_manager import scan_clients, display_clients

    if not validate_mac(ap):
        print_error(f"Invalid AP MAC: {ap}")
        raise typer.Exit(1)

    results = scan_clients(interface, ap, ch, duration)
    if results:
        display_clients(results)
        if save:
            from netrecon.utils.reporter import save_scan_results
            save_scan_results(results, "client_scan")
    else:
        print_warning("No clients found.")


# ── Register Evil Twin & KARMA commands ───────────────────────────────────────
from netrecon.commands.evil_twin_cmds import register_evil_twin_commands  # noqa: E402
register_evil_twin_commands(app)
