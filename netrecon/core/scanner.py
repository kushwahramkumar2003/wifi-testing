"""
NetRecon — Network Scanner
ARP scanning and TCP SYN port scanning using Scapy.
"""

import time
from netrecon.utils.console import (
    console, print_success, print_error, print_info, print_warning, make_table
)


def arp_scan(interface: str, network: str, timeout: int = 3) -> list[dict]:
    """Perform an ARP scan to discover hosts on the local network.

    Args:
        interface: Network interface to use
        network: Target network in CIDR (e.g., 192.168.1.0/24)
        timeout: Timeout for ARP responses

    Returns:
        List of dicts with keys: ip, mac, vendor
    """
    from scapy.all import ARP, Ether, srp

    print_info(f"ARP scanning {network} on {interface}...")
    console.print("[muted]  Sending ARP requests...[/muted]")

    # Craft ARP request packet
    arp_request = ARP(pdst=network)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    # Send and receive
    try:
        answered, _ = srp(packet, iface=interface, timeout=timeout, verbose=False)
    except PermissionError:
        print_error("Permission denied. Run with sudo.")
        return []
    except Exception as e:
        print_error(f"Scan failed: {e}")
        return []

    # Parse results
    hosts = []
    for sent, received in answered:
        hosts.append({
            "ip": received.psrc,
            "mac": received.hwsrc,
            "vendor": _lookup_vendor(received.hwsrc),
        })

    # Sort by IP
    hosts.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))

    print_success(f"Found {len(hosts)} host(s)")
    return hosts


def port_scan(target: str, ports: list[int], timeout: float = 1.0) -> list[dict]:
    """Perform a TCP SYN port scan on a target.

    Args:
        target: Target IP address
        ports: List of port numbers to scan
        timeout: Timeout per port

    Returns:
        List of dicts with keys: port, state, service
    """
    from scapy.all import IP, TCP, sr1, RandShort
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn

    print_info(f"Scanning {len(ports)} port(s) on {target}...")

    results = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Port scanning...", total=len(ports))

        for port in ports:
            try:
                # Send SYN packet
                syn = IP(dst=target) / TCP(sport=RandShort(), dport=port, flags="S")
                response = sr1(syn, timeout=timeout, verbose=False)

                if response is not None:
                    if response.haslayer(TCP):
                        tcp_flags = response[TCP].flags
                        if tcp_flags == 0x12:  # SYN-ACK
                            results.append({
                                "port": port,
                                "state": "open",
                                "service": _get_service_name(port),
                            })
                            # Send RST to close connection
                            rst = IP(dst=target) / TCP(sport=syn[TCP].sport, dport=port, flags="R")
                            sr1(rst, timeout=0.5, verbose=False)
                        elif tcp_flags == 0x14:  # RST-ACK
                            pass  # Port closed, don't add
                # timeout = filtered, don't add
            except Exception:
                pass

            progress.update(task, advance=1)

    print_success(f"Found {len(results)} open port(s)")
    return results


def display_hosts(hosts: list[dict]):
    """Display ARP scan results in a Rich table."""
    table = make_table("Discovered Hosts", [
        ("#", "muted"),
        ("IP Address", "key"),
        ("MAC Address", "value"),
        ("Vendor", "muted"),
    ])

    for i, host in enumerate(hosts, 1):
        table.add_row(str(i), host["ip"], host["mac"], host["vendor"])

    console.print(table)


def display_ports(ports: list[dict], target: str):
    """Display port scan results in a Rich table."""
    table = make_table(f"Open Ports — {target}", [
        ("Port", "key"),
        ("State", "success"),
        ("Service", "value"),
    ])

    for port_info in ports:
        table.add_row(
            str(port_info["port"]),
            port_info["state"],
            port_info["service"],
        )

    console.print(table)


def _lookup_vendor(mac: str) -> str:
    """Look up the vendor from a MAC address prefix (first 3 octets)."""
    # Common vendor OUI prefixes
    vendors = {
        "00:1a:2b": "Ayecom",
        "00:50:56": "VMware",
        "00:0c:29": "VMware",
        "08:00:27": "VirtualBox",
        "b8:27:eb": "Raspberry Pi",
        "dc:a6:32": "Raspberry Pi",
        "00:16:3e": "Xen",
        "f4:f5:d8": "Google",
        "3c:5a:b4": "Google",
        "00:1e:58": "D-Link",
        "c8:3a:35": "Tenda",
        "10:fe:ed": "TP-Link",
        "50:c7:bf": "TP-Link",
        "74:da:38": "Edimax",
        "00:23:cd": "TP-Link",
        "e4:5f:01": "Raspberry Pi",
        "ac:84:c6": "TP-Link",
        "34:97:f6": "ASUSTek",
        "04:d4:c4": "ASUSTek",
        "78:44:76": "TP-Link",
        "18:a6:f7": "TP-Link",
        "60:32:b1": "Apple",
        "a4:83:e7": "Apple",
        "3c:06:30": "Apple",
        "88:e9:fe": "Apple",
        "f0:18:98": "Apple",
        "a0:99:9b": "Apple",
        "2c:f0:a2": "Samsung",
        "8c:77:12": "Samsung",
        "f8:04:2e": "Samsung",
        "c0:ee:fb": "OnePlus",
        "94:65:2d": "OnePlus",
        "64:a2:f9": "OnePlus",
        "30:07:4d": "Samsung",
        "fc:f5:c4": "Samsung",
    }
    prefix = mac[:8].lower()
    return vendors.get(prefix, "Unknown")


def _get_service_name(port: int) -> str:
    """Get the common service name for a port number."""
    services = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
        80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP",
        135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
        194: "IRC", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
        514: "Syslog", 587: "SMTP-TLS", 631: "IPP", 993: "IMAPS",
        995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 1723: "PPTP",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
        8888: "HTTP-Alt", 9090: "Web-Mgmt", 27017: "MongoDB",
    }
    return services.get(port, "unknown")
