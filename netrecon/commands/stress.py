"""
NetRecon — Stress Test Commands
Network load testing: deauth flood, beacon flood, ARP flood.
FOR AUTHORIZED TESTING ONLY.
"""

import typer
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import console, print_section, print_error, print_warning, print_info, print_success
from netrecon.utils.root_check import require_root

app = typer.Typer(
    name="stress",
    help="⚡ Network stress testing — FOR AUTHORIZED USE ONLY",
    no_args_is_help=True,
)


@app.command()
def deauth(
    channel: Annotated[int, typer.Option("-c", "--channel", help="WiFi channel to flood")],
    bssid: Annotated[str, typer.Option("-b", "--bssid", help="AP BSSID to impersonate")] = "ff:ff:ff:ff:ff:ff",
    target_client: Annotated[str, typer.Option("--target-client", "-C", help="Specific client MAC")] = "ff:ff:ff:ff:ff:ff",
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Flood duration in seconds")] = 30,
    reason_code: Annotated[int, typer.Option("--reason-code", help="IEEE 802.11 deauth reason code 1-45")] = 7,
    rate: Annotated[int, typer.Option("--rate", help="Packets per second cap")] = 100,
    channel_hop: Annotated[bool, typer.Option("--channel-hop", help="Hop channels 1-13 while sending")] = False,
):
    """Broadcast deauth flood on a channel — disconnects all clients."""
    require_root()
    print_section("Deauth Flood Stress Test")

    from netrecon.utils.validators import validate_channel
    from netrecon.core.stress_engine import deauth_flood

    if not validate_channel(channel):
        print_error(f"Invalid channel: {channel}")
        raise typer.Exit(1)

    deauth_flood(interface, channel, duration, bssid=bssid, target_client=target_client, reason_code=reason_code, rate=rate, channel_hop=channel_hop)


@app.command()
def beacon(
    channel: Annotated[int, typer.Option("-c", "--channel", help="Channel to broadcast on")] = 6,
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    count: Annotated[int, typer.Option("-n", "--count", help="Number of fake SSIDs")] = 50,
    duration: Annotated[int, typer.Option("-d", "--duration", help="Flood duration in seconds")] = 30,
    ssids: Annotated[Optional[str], typer.Option("-s", "--ssids", help="Comma-separated custom SSID names")] = None,
    ssid_file: Annotated[Optional[str], typer.Option("--ssid-list", help="File containing SSIDs, one per line")] = None,
    encryption: Annotated[str, typer.Option("--encryption", help="Beacon security type: wpa2, wep, open")] = "wpa2",
    mimic_real: Annotated[bool, typer.Option("--mimic-real", help="Reserved: mimic scanned real AP names/BSSIDs where available")] = False,
    rate: Annotated[int, typer.Option("--rate", help="Beacons per second cap")] = 100,
):
    """Beacon flood — create fake WiFi networks to confuse scanners."""
    require_root()
    print_section("Beacon Flood Stress Test")

    from netrecon.core.stress_engine import beacon_flood

    ssid_values = ssids.split(",") if ssids else None
    beacon_flood(interface, ssid_values, channel, count, duration, ssid_file=ssid_file, encryption=encryption, mimic_real=mimic_real, rate=rate)


@app.command()
def arp(
    target: Annotated[Optional[str], typer.Argument(help="Target IP address to flood")] = None,
    interface: Annotated[str, typer.Option("-i", "--interface", help="Network interface")] = "wlan0",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Flood duration in seconds")] = 30,
    subnet: Annotated[Optional[str], typer.Option("--subnet", help="Subnet for ARP storm, e.g. 192.168.1.0/24")] = None,
    rate: Annotated[int, typer.Option("--rate", help="Packets per second cap")] = 1000,
    cam_overflow: Annotated[bool, typer.Option("--cam-overflow", help="Use random source MACs for CAM table pressure")] = True,
):
    """ARP flood/storm — overwhelm a target or subnet with ARP requests."""
    require_root()
    print_section("ARP Flood Stress Test")

    from netrecon.utils.validators import validate_ip
    from netrecon.core.stress_engine import arp_flood, arp_storm

    if subnet:
        arp_storm(interface, subnet, duration, rate=rate, cam_overflow=cam_overflow)
        return
    if not target or not validate_ip(target):
        print_error(f"Invalid IP address: {target}")
        raise typer.Exit(1)

    arp_flood(interface, target, duration, rate=rate)


@app.command("dhcp")
def dhcp(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Network interface")] = "eth0",
    count: Annotated[int, typer.Option("--count", help="DHCP DISCOVER count")] = 500,
    rate: Annotated[int, typer.Option("--rate", help="Packets per second cap")] = 50,
    rogue_server: Annotated[bool, typer.Option("--rogue-server", help="Start rogue DHCP server after starvation burst")] = False,
    gateway: Annotated[str, typer.Option("--gateway", help="Rogue DHCP gateway option")] = "192.168.50.1",
    dns: Annotated[Optional[str], typer.Option("--dns", help="Rogue DHCP DNS option")] = None,
):
    """DHCP starvation with optional rogue server follow-up."""
    require_root()
    print_section("DHCP Starvation Stress Test")
    from netrecon.core.stress_engine import dhcp_starvation
    result = dhcp_starvation(interface, count, rate, rogue_server, gateway, dns)
    print_success(f"DHCP starvation complete: {result}")


@app.command("syn")
def syn(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    port: Annotated[int, typer.Option("-p", "--port", help="Target TCP port")],
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
    rate: Annotated[int, typer.Option("--rate", help="Packets per second cap")] = 1000,
):
    """TCP SYN flood with randomized source IP/port."""
    require_root()
    print_section("TCP SYN Flood")
    from netrecon.core.stress_engine import syn_flood
    syn_flood(target, port, duration, rate)


@app.command("udp")
def udp(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    port: Annotated[int, typer.Option("-p", "--port", help="Target UDP port")],
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
    rate: Annotated[int, typer.Option("--rate", help="Packets per second cap")] = 1000,
    payload_size: Annotated[str, typer.Option("--payload-size", help="Payload size or range, e.g. 64-1400")] = "64-1400",
):
    """UDP datagram flood with randomized source ports."""
    require_root()
    print_section("UDP Flood")
    from netrecon.core.stress_engine import udp_flood
    if "-" in payload_size:
        lo, hi = [int(x) for x in payload_size.split("-", 1)]
    else:
        lo = hi = int(payload_size)
    udp_flood(target, port, duration, rate, lo, hi)


@app.command("icmp")
def icmp(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
    rate: Annotated[int, typer.Option("--rate", help="Packets per second cap")] = 500,
    size: Annotated[int, typer.Option("--size", help="ICMP payload size bytes")] = 1400,
):
    """ICMP echo request flood."""
    require_root()
    print_section("ICMP Flood")
    from netrecon.core.stress_engine import icmp_flood
    icmp_flood(target, duration, rate, size)


@app.command("fragment")
def fragment(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 10,
    rate: Annotated[int, typer.Option("--rate", help="Fragment batches per second cap")] = 100,
):
    """Legacy fragmentation reassembly stress test."""
    require_root()
    print_section("Fragmentation Stress Test")
    from netrecon.core.stress_engine import fragmentation_attack
    sent = fragmentation_attack(target, duration, rate)
    print_success(f"Sent {sent} fragment(s).")


@app.command("wifi-auth-flood")
def wifi_auth_flood_cmd(
    bssid: Annotated[str, typer.Option("-b", "--bssid", help="Target AP BSSID")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
    rate: Annotated[int, typer.Option("--rate", help="Frames per second cap")] = 100,
):
    """WiFi authentication frame flood."""
    require_root()
    from netrecon.core.stress_engine import wifi_auth_flood
    sent = wifi_auth_flood(interface, bssid, duration, rate)
    print_success(f"Sent {sent} auth frame(s).")


@app.command("wifi-assoc-flood")
def wifi_assoc_flood_cmd(
    bssid: Annotated[str, typer.Option("-b", "--bssid", help="Target AP BSSID")],
    ssid: Annotated[str, typer.Option("--ssid", help="Target SSID")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
    rate: Annotated[int, typer.Option("--rate", help="Frames per second cap")] = 100,
):
    """WiFi association frame flood."""
    require_root()
    from netrecon.core.stress_engine import wifi_assoc_flood
    sent = wifi_assoc_flood(interface, bssid, ssid, duration, rate)
    print_success(f"Sent {sent} association frame(s).")


@app.command("cts")
def cts(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 10,
    rate: Annotated[int, typer.Option("--rate", help="Frames per second cap")] = 100,
):
    """CTS-to-self virtual jamming simulation."""
    require_root()
    from netrecon.core.stress_engine import cts_to_self
    sent = cts_to_self(interface, duration, rate)
    print_success(f"Sent {sent} CTS frame(s).")


@app.command("replay-mgmt")
def replay_mgmt(
    pcap: Annotated[str, typer.Argument(help="PCAP containing management frames")],
    interface: Annotated[str, typer.Option("-i", "--interface", help="Monitor mode interface")] = "wlan0mon",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
    rate: Annotated[int, typer.Option("--rate", help="Frames per second cap")] = 100,
):
    """Replay captured 802.11 management frames."""
    require_root()
    from netrecon.core.stress_engine import replay_management_frame
    sent = replay_management_frame(interface, pcap, duration, rate)
    print_success(f"Replayed {sent} frame(s).")


@app.command("bandwidth")
def bandwidth(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    rate: Annotated[str, typer.Option("--rate", help="Target rate, e.g. 10Mbps")] = "10Mbps",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 30,
):
    """Controlled UDP bandwidth stress test."""
    require_root()
    from netrecon.core.stress_engine import bandwidth_test
    print_info(str(bandwidth_test(target, rate, duration)))


@app.command("latency")
def latency(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    duration: Annotated[int, typer.Option("-d", "--duration", help="Duration seconds")] = 60,
):
    """Measure latency, jitter, and packet loss under ping load."""
    from netrecon.core.stress_engine import latency_stress
    print_info(str(latency_stress(target, duration)))


@app.command("concurrent")
def concurrent(
    target: Annotated[str, typer.Option("-t", "--target", help="Target IP")],
    port: Annotated[int, typer.Option("-p", "--port", help="Target TCP port")],
    connections: Annotated[int, typer.Option("--connections", help="Concurrent connection count")] = 100,
    duration: Annotated[int, typer.Option("-d", "--duration", help="Hold duration seconds")] = 30,
):
    """TCP concurrent connection stress test."""
    from netrecon.core.stress_engine import concurrent_connection_storm
    print_info(str(concurrent_connection_storm(target, port, connections, duration)))
