"""
NetRecon — Recon Commands
Network reconnaissance: ARP scan, port scan, WiFi scan, interface info.
"""

import typer
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import console, print_section, print_info, print_error, print_warning
from netrecon.utils.root_check import require_root

app = typer.Typer(
    name="recon",
    help="🔍 Network reconnaissance — scanning & discovery",
    no_args_is_help=True,
)


@app.command()
def scan(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Network interface")] = "wlan0",
    network: Annotated[Optional[str], typer.Option("-n", "--network", help="Target network CIDR (auto-detected if omitted)")] = None,
    timeout: Annotated[int, typer.Option("-t", "--timeout", help="Scan timeout in seconds")] = 3,
    save: Annotated[bool, typer.Option("--save", help="Save results to file")] = False,
    fmt: Annotated[str, typer.Option("-f", "--format", help="Output format: json or txt")] = "json",
):
    """Discover all devices on your local network using ARP scan."""
    require_root()
    print_section("ARP Network Scan")

    from netrecon.core.scanner import arp_scan, display_hosts
    from netrecon.utils.interface import get_interface_network

    # Auto-detect network if not specified
    if network is None:
        network = get_interface_network(interface)
        if network is None:
            print_error(f"Could not detect network for {interface}. Specify with --network")
            raise typer.Exit(1)
        print_info(f"Auto-detected network: {network}")

    hosts = arp_scan(interface, network, timeout)
    if hosts:
        display_hosts(hosts)
        if save:
            from netrecon.utils.reporter import save_scan_results
            save_scan_results(hosts, "arp_scan", fmt)
    else:
        print_warning("No hosts found. Check interface and network.")


@app.command()
def ports(
    target: Annotated[str, typer.Argument(help="Target IP address to scan")],
    port_range: Annotated[str, typer.Option("-p", "--ports", help="Port range (e.g., '1-1000' or '80,443,8080')")] = "1-1024",
    timeout: Annotated[float, typer.Option("-t", "--timeout", help="Timeout per port in seconds")] = 1.0,
    save: Annotated[bool, typer.Option("--save", help="Save results to file")] = False,
    fmt: Annotated[str, typer.Option("-f", "--format", help="Output format: json or txt")] = "json",
):
    """Scan ports on a target IP address using TCP SYN scan."""
    require_root()
    print_section("Port Scan")

    from netrecon.utils.validators import validate_ip, validate_port_range, parse_port_range
    from netrecon.core.scanner import port_scan, display_ports

    if not validate_ip(target):
        print_error(f"Invalid IP address: {target}")
        raise typer.Exit(1)

    if not validate_port_range(port_range):
        print_error(f"Invalid port range: {port_range}")
        raise typer.Exit(1)

    ports_list = parse_port_range(port_range)
    print_info(f"Scanning {len(ports_list)} port(s) on {target}...")

    results = port_scan(target, ports_list, timeout)
    if results:
        display_ports(results, target)
        if save:
            from netrecon.utils.reporter import save_scan_results
            save_scan_results(results, "port_scan", fmt)
    else:
        print_warning("No open ports found.")


@app.command()
def wifi(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Scan duration in seconds")] = 15,
    save: Annotated[bool, typer.Option("--save", help="Save results to file")] = False,
    fmt: Annotated[str, typer.Option("-f", "--format", help="Output format: json or txt")] = "json",
):
    """Scan for nearby WiFi networks (requires monitor mode)."""
    require_root()
    print_section("WiFi Network Scan")

    from netrecon.core.wifi_manager import scan_networks, display_networks

    networks = scan_networks(interface, duration)
    if networks:
        display_networks(networks)
        if save:
            from netrecon.utils.reporter import save_scan_results
            save_scan_results(networks, "wifi_scan", fmt)
    else:
        print_warning("No networks found. Ensure monitor mode is enabled.")


@app.command()
def info(
    interface: Annotated[Optional[str], typer.Option("-i", "--interface", help="Specific interface to inspect")] = None,
):
    """Show network interface information, IP, MAC, and gateway."""
    print_section("Interface Information")

    from netrecon.utils.interface import display_interfaces, get_default_gateway

    display_interfaces()

    gateway = get_default_gateway()
    if gateway:
        print_info(f"Default Gateway: {gateway}")
    else:
        print_warning("No default gateway detected.")
