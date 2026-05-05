"""
NetRecon — Network Scanner
ARP scanning and TCP SYN port scanning using Scapy.
"""

import time
import socket
import ssl
import subprocess
import shutil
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


def banner_grab(target: str, ports: list[int], timeout: float = 3.0) -> list[dict]:
    """Attempt safe service banner grabs over TCP."""
    print_info(f"Banner grabbing {len(ports)} port(s) on {target}...")
    results = []
    for port in ports:
        service = _get_service_name(port)
        try:
            entry = _grab_single_banner(target, port, service, timeout)
            if entry:
                results.append(entry)
        except Exception:
            continue
    print_success(f"Collected {len(results)} banner(s)")
    return results


def display_banners(banners: list[dict], target: str):
    """Display service banners in a Rich table."""
    table = make_table(f"Service Banners — {target}", [
        ("Port", "key"),
        ("Service", "value"),
        ("Transport", "muted"),
        ("Banner", "value"),
    ])
    for item in banners:
        table.add_row(
            str(item["port"]),
            item.get("service", "unknown"),
            item.get("transport", "tcp"),
            item.get("banner", "")[:120],
        )
    console.print(table)


NMAP_PROFILES = {
    "quick": "-T4 -F",
    "full": "-T4 -p 1-65535 -sV",
    "stealth": "-sS -T2 -f",
    "aggressive": "-A -T4",
    "vuln": "-T4 --script vuln",
}


def resolve_nmap_profile(profile: str) -> str:
    """Map a named profile to Nmap arguments."""
    return NMAP_PROFILES.get(profile, profile)


def nmap_scan(target: str, profile: str = "quick") -> list[dict]:
    """Run an optional Nmap scan when nmap support is installed."""
    args = resolve_nmap_profile(profile)
    print_info(f"Nmap scan on {target} using profile '{profile}'...")

    try:
        import nmap
    except ImportError:
        print_warning("python-nmap is not installed.")
        return []

    if not shutil.which("nmap"):
        print_warning("nmap binary is not installed.")
        return []

    scanner = nmap.PortScanner()
    try:
        scanner.scan(hosts=target, arguments=args)
    except Exception as exc:
        print_error(f"Nmap scan failed: {exc}")
        return []

    results = []
    for host in scanner.all_hosts():
        host_data = scanner[host]
        os_guess = ""
        if host_data.get("osmatch"):
            os_guess = host_data["osmatch"][0].get("name", "")
        for proto in host_data.all_protocols():
            for port, info in host_data[proto].items():
                results.append({
                    "host": host,
                    "port": int(port),
                    "state": info.get("state", ""),
                    "service": info.get("name", ""),
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                    "extra": info.get("extrainfo", ""),
                    "os": os_guess,
                    "profile": profile,
                })
    print_success(f"Nmap returned {len(results)} record(s)")
    return results


def display_nmap_results(results: list[dict], target: str):
    """Display parsed Nmap results."""
    table = make_table(f"Nmap Results — {target}", [
        ("Host", "muted"),
        ("Port", "key"),
        ("State", "value"),
        ("Service", "value"),
        ("Version", "muted"),
        ("OS", "muted"),
    ])
    for row in results:
        version = " ".join(part for part in [row.get("product", ""), row.get("version", ""), row.get("extra", "")] if part).strip()
        table.add_row(
            row.get("host", target),
            str(row.get("port", "")),
            row.get("state", ""),
            row.get("service", ""),
            version or "n/a",
            row.get("os", "") or "n/a",
        )
    console.print(table)


def topology_snapshot(target: str | None = None) -> dict:
    """Build a conservative local route snapshot."""
    snapshot = {
        "gateway": None,
        "target": target,
        "route": [],
        "traceroute": [],
        "nat_boundary": False,
    }

    try:
        default_route = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=5,
        )
        parts = default_route.stdout.strip().split()
        if "via" in parts:
            snapshot["gateway"] = parts[parts.index("via") + 1]
    except Exception:
        pass

    if target:
        try:
            route = subprocess.run(
                ["ip", "route", "get", target],
                capture_output=True, text=True, timeout=5,
            )
            snapshot["route"] = _parse_route_get(route.stdout)
        except Exception:
            pass

        traceroute_cmd = None
        if shutil.which("tracepath"):
            traceroute_cmd = ["tracepath", "-n", target]
        elif shutil.which("traceroute"):
            traceroute_cmd = ["traceroute", "-n", "-m", "6", target]
        if traceroute_cmd:
            try:
                result = subprocess.run(traceroute_cmd, capture_output=True, text=True, timeout=20)
                snapshot["traceroute"] = _parse_traceroute_output(result.stdout)
            except Exception:
                pass

    route_ips = [hop.get("ip") for hop in snapshot["traceroute"] if hop.get("ip")]
    private_seen = any(_is_private_ipv4(ip) for ip in route_ips)
    public_seen = any((not _is_private_ipv4(ip)) for ip in route_ips if ip not in {"?", None})
    snapshot["nat_boundary"] = private_seen and public_seen
    return snapshot


def display_topology(snapshot: dict):
    """Display local route and topology data."""
    table = make_table("Topology Snapshot", [
        ("Field", "key"),
        ("Value", "value"),
    ])
    table.add_row("Gateway", snapshot.get("gateway") or "n/a")
    table.add_row("Target", snapshot.get("target") or "n/a")
    route_summary = " -> ".join(
        part for part in [
            snapshot.get("route", [{}])[0].get("src") if snapshot.get("route") else None,
            snapshot.get("route", [{}])[0].get("via") if snapshot.get("route") else None,
            snapshot.get("target"),
        ] if part
    ) or "n/a"
    table.add_row("Route", route_summary)
    hops = ", ".join(f"{hop.get('hop')}:{hop.get('ip')}" for hop in snapshot.get("traceroute", [])[:8]) or "n/a"
    table.add_row("Traceroute", hops)
    table.add_row("NAT Boundary", "yes" if snapshot.get("nat_boundary") else "no")
    console.print(table)


def _grab_single_banner(target: str, port: int, service: str, timeout: float) -> dict | None:
    sock = socket.create_connection((target, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        if port in (443, 8443):
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(sock, server_hostname=target) as tls_sock:
                tls_sock.sendall(_request_payload(target, port))
                banner = _recv_banner(tls_sock)
        else:
            sock.sendall(_request_payload(target, port))
            banner = _recv_banner(sock)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    if not banner:
        return None
    return {
        "port": port,
        "service": service,
        "transport": "tcp",
        "banner": banner.strip(),
    }


def _request_payload(target: str, port: int) -> bytes:
    if port in (80, 8080, 8000, 8443, 443):
        return f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n".encode()
    return b""


def _recv_banner(sock: socket.socket) -> str:
    try:
        data = sock.recv(1024)
    except Exception:
        return ""
    return data.decode("utf-8", errors="ignore").strip()


def _parse_route_get(output: str) -> list[dict]:
    entries = []
    stripped = output.strip()
    if not stripped:
        return entries
    parts = stripped.split()
    entry = {"dst": parts[0] if parts else ""}
    if "via" in parts:
        entry["via"] = parts[parts.index("via") + 1]
    if "dev" in parts:
        entry["dev"] = parts[parts.index("dev") + 1]
    if "src" in parts:
        entry["src"] = parts[parts.index("src") + 1]
    entries.append(entry)
    return entries


def _parse_traceroute_output(output: str) -> list[dict]:
    hops = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if not parts[0].isdigit():
            continue
        hop = {"hop": int(parts[0]), "ip": "?", "raw": stripped}
        for token in parts[1:]:
            if token[0].isdigit():
                hop["ip"] = token
                break
        hops.append(hop)
    return hops


def _is_private_ipv4(ip: str) -> bool:
    if not ip or ip == "?":
        return False
    try:
        first, second, *_ = [int(part) for part in ip.split(".")]
    except Exception:
        return False
    return (
        first == 10 or
        (first == 172 and 16 <= second <= 31) or
        (first == 192 and second == 168)
    )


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
