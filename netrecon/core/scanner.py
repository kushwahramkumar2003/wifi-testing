"""
NetRecon — Network Scanner
ARP scanning and TCP SYN port scanning using Scapy.
"""

import json
import time
import socket
import ssl
import subprocess
import shutil
from pathlib import Path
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


def nmap_scan(target: str, profile: str = "quick", output_dir: str | None = None) -> list[dict]:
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
    if output_dir:
        _save_nmap_artifacts(scanner, target, results, output_dir)
    print_success(f"Nmap returned {len(results)} record(s)")
    return results


def _save_nmap_artifacts(scanner, target: str, results: list[dict], output_dir: str) -> dict:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    safe = target.replace("/", "_").replace(":", "_")
    paths = {
        "xml": out / f"nmap_{safe}.xml",
        "json": out / f"nmap_{safe}.json",
    }
    try:
        paths["xml"].write_text(scanner.get_nmap_last_output().decode("utf-8", errors="ignore"))
    except Exception:
        paths["xml"].write_text("")
    paths["json"].write_text(json.dumps(results, indent=2))
    return {k: str(v) for k, v in paths.items()}


def parse_masscan_json(path: str) -> list[dict]:
    try:
        data = json.loads(Path(path).read_text())
    except Exception:
        return []
    results = []
    for item in data:
        ip = item.get("ip")
        for port in item.get("ports", []):
            results.append({
                "host": ip,
                "port": int(port.get("port", 0)),
                "proto": port.get("proto", "tcp"),
                "state": port.get("status", "open"),
            })
    return results


def masscan_sweep(target: str, ports: str = "1-65535", rate: int = 10000, output_dir: str = "output/sessions/scan") -> list[dict]:
    if not shutil.which("masscan"):
        print_warning("masscan binary is not installed.")
        return []
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    safe = target.replace("/", "_").replace(":", "_")
    path = out / f"masscan_{safe}.json"
    cmd = ["masscan", f"-p{ports}", target, f"--rate={rate}", "-oJ", str(path)]
    print_info(f"Running: {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=False)
    except Exception as exc:
        print_error(f"masscan failed: {exc}")
        return []
    results = parse_masscan_json(str(path))
    print_success(f"Masscan found {len(results)} open port(s)")
    return results


def masscan_then_nmap(target: str, rate: int = 10000, output_dir: str = "output/sessions/scan") -> list[dict]:
    sweep = masscan_sweep(target, rate=rate, output_dir=output_dir)
    by_host: dict[str, list[int]] = {}
    for row in sweep:
        by_host.setdefault(row["host"], []).append(row["port"])
    enriched = []
    for host, ports in by_host.items():
        port_arg = "-sV -T4 -p " + ",".join(str(p) for p in sorted(set(ports)))
        enriched.extend(nmap_scan(host, port_arg, output_dir=output_dir))
    return enriched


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


def display_masscan_results(results: list[dict], target: str):
    table = make_table(f"Masscan Sweep — {target}", [
        ("Host", "key"), ("Port", "accent"), ("Proto", "muted"), ("State", "success"),
    ])
    for row in results:
        table.add_row(str(row.get("host", "")), str(row.get("port", "")), row.get("proto", "tcp"), row.get("state", "open"))
    console.print(table)


OS_FINGERPRINTS = [
    {"os": "Windows 10/11", "ttl": 128, "window": 65535, "confidence": 85},
    {"os": "Linux", "ttl": 64, "window": 29200, "confidence": 80},
    {"os": "iOS/macOS", "ttl": 64, "window": 65535, "confidence": 75},
    {"os": "Android", "ttl": 64, "window": 65535, "mss": 1460, "confidence": 70},
]


def match_os_fingerprint(signature: dict) -> dict:
    ttl = int(signature.get("ttl", 0) or 0)
    window = int(signature.get("window", 0) or 0)
    mss = signature.get("mss")
    best = {"os": "Unknown", "confidence": 0, "reason": "no signature match"}
    for fp in OS_FINGERPRINTS:
        score = 0
        if ttl and abs(ttl - fp["ttl"]) <= 4:
            score += 40
        if window == fp["window"]:
            score += 35
        if fp.get("mss") and mss == fp["mss"]:
            score += 15
        if score > best["confidence"]:
            best = {"os": fp["os"], "confidence": min(fp["confidence"], score), "reason": f"ttl={ttl} window={window} mss={mss or '?'}"}
    return best


def passive_os_fingerprint(interface: str, duration: int = 60, output_dir: str = "output/sessions/scan") -> list[dict]:
    from scapy.all import AsyncSniffer, IP, TCP
    profiles: dict[str, dict] = {}

    def _handle(pkt):
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return
        tcp = pkt[TCP]
        if tcp.flags != "S":
            return
        opts = [name for name, _value in tcp.options]
        mss = next((value for name, value in tcp.options if name == "MSS"), None)
        sig = {
            "ip": pkt[IP].src,
            "ttl": int(pkt[IP].ttl),
            "window": int(tcp.window),
            "mss": mss,
            "tcp_options": opts,
            "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        sig.update(match_os_fingerprint(sig))
        profiles[sig["ip"]] = sig

    sniffer = AsyncSniffer(iface=interface, filter="tcp[tcpflags] & tcp-syn != 0", prn=_handle, store=False)
    sniffer.start()
    try:
        time.sleep(duration)
    finally:
        if sniffer.running:
            sniffer.stop()
    results = sorted(profiles.values(), key=lambda p: p["ip"])
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "host_profiles.json").write_text(json.dumps(results, indent=2))
    return results


def display_os_fingerprints(results: list[dict]):
    table = make_table("Passive OS Fingerprints", [
        ("Host", "key"), ("OS Guess", "value"), ("Confidence", "accent"), ("TTL", "muted"), ("Window", "muted"), ("TCP Options", "muted"),
    ])
    for row in results:
        table.add_row(row["ip"], row["os"], f"{row['confidence']}%", str(row["ttl"]), str(row["window"]), ",".join(row.get("tcp_options", [])))
    console.print(table)


DEFAULT_CVE_CACHE = Path("netrecon/data/cve_cache.json")


def load_cve_cache(path: str | Path = DEFAULT_CVE_CACHE) -> list[dict]:
    p = Path(path)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(_default_cves(), indent=2))
    try:
        return json.loads(p.read_text())
    except Exception:
        return []


def lookup_cves(service: str, version: str = "", cache_path: str | Path = DEFAULT_CVE_CACHE) -> list[dict]:
    service_l = (service or "").lower()
    version_l = (version or "").lower()
    matches = []
    for row in load_cve_cache(cache_path):
        if row.get("service", "").lower() not in service_l:
            continue
        affected = str(row.get("version", "")).lower()
        if affected and affected not in version_l:
            continue
        matches.append(row)
    return matches


def cve_scan(target: str, ports: list[int] | None = None, output_dir: str = "output/sessions/scan") -> list[dict]:
    ports = ports or [21, 22, 23, 25, 80, 443, 445, 1883, 3306, 3389, 5432, 8080, 8443]
    banners = banner_grab(target, ports)
    findings = []
    for banner in banners:
        haystack = " ".join([banner.get("service", ""), banner.get("banner", "")])
        for cve in lookup_cves(banner.get("service", ""), haystack):
            finding = dict(cve)
            finding.update({"host": target, "port": banner["port"], "banner": banner.get("banner", "")})
            findings.append(finding)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"cve_{target.replace(':', '_')}.json").write_text(json.dumps(findings, indent=2))
    return findings


def display_cves(findings: list[dict]):
    table = make_table("CVE Findings", [
        ("Host", "key"), ("Port", "accent"), ("CVE", "warning"), ("CVSS", "danger"), ("Description", "value"), ("URL", "muted"),
    ])
    for f in findings:
        table.add_row(str(f.get("host", "")), str(f.get("port", "")), f.get("cve", ""), str(f.get("cvss", "")), f.get("description", "")[:90], f.get("url", ""))
    console.print(table)


def update_cve_cache(path: str | Path = DEFAULT_CVE_CACHE, entries: list[dict] | None = None) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(entries or _default_cves(), indent=2))
    return str(p)


def _default_cves() -> list[dict]:
    return [
        {"service": "apache", "version": "2.4.49", "cve": "CVE-2021-41773", "cvss": 7.5, "description": "Apache path traversal and file disclosure", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"},
        {"service": "openssh", "version": "7.2", "cve": "CVE-2016-0777", "cvss": 5.3, "description": "OpenSSH roaming information leak", "url": "https://nvd.nist.gov/vuln/detail/CVE-2016-0777"},
        {"service": "vsftpd", "version": "2.3.4", "cve": "CVE-2011-2523", "cvss": 10.0, "description": "vsftpd backdoor command execution", "url": "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"},
        {"service": "smb", "version": "", "cve": "CVE-2017-0144", "cvss": 8.1, "description": "SMBv1 remote code execution class", "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-0144"},
        {"service": "mqtt", "version": "", "cve": "INFO-MQTT-OPEN", "cvss": 5.0, "description": "Unauthenticated MQTT broker exposure", "url": "https://owasp.org/www-project-internet-of-things/"},
    ]


def topology_snapshot(target: str | None = None) -> dict:
    """Build a conservative local route snapshot."""
    snapshot = {
        "gateway": None,
        "target": target,
        "route": [],
        "traceroute": [],
        "nat_boundary": False,
        "routers": [],
        "ttl_anomalies": [],
    }

    # 1. Try default route via `ip route show default`
    try:
        r = subprocess.run(["ip", "route", "show", "default"],
                           capture_output=True, text=True, timeout=5)
        parts = r.stdout.strip().split()
        if "via" in parts:
            snapshot["gateway"] = parts[parts.index("via") + 1]
    except Exception:
        pass

    # 2. Fallback: scan all routes for any default gateway
    if not snapshot["gateway"]:
        try:
            r = subprocess.run(["ip", "route", "show"],
                               capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                parts = line.split()
                if parts and parts[0] == "default" and "via" in parts:
                    snapshot["gateway"] = parts[parts.index("via") + 1]
                    break
        except Exception:
            pass

    # 3. Fallback: try `ip neigh` to find the MAC gateway from ARP table
    if not snapshot["gateway"]:
        try:
            r = subprocess.run(["ip", "neigh", "show"],
                               capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                # Typically: <gateway_ip> dev <iface> lladdr <mac> REACHABLE
                if "REACHABLE" in line or "STALE" in line or "DELAY" in line:
                    parts = line.split()
                    if parts and _is_private_ipv4(parts[0]):
                        snapshot["gateway"] = parts[0]
                        break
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
    snapshot["routers"] = [
        {"ip": ip, "type": "private-router" if _is_private_ipv4(ip) else "public-router"}
        for ip in route_ips
    ]
    prev_hop = 0
    for hop in snapshot["traceroute"]:
        num = hop.get("hop", 0)
        if prev_hop and num != prev_hop + 1:
            snapshot["ttl_anomalies"].append({"after": prev_hop, "observed": num, "raw": hop.get("raw", "")})
        prev_hop = num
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
    _display_topology_tree(snapshot)


def _display_topology_tree(snapshot: dict):
    console.print("[title]Topology Tree[/title]")
    route = snapshot.get("route") or [{}]
    src = route[0].get("src") or "attacker"
    console.print(f"[key]{src}[/key]")
    gateway = snapshot.get("gateway")
    if gateway:
        console.print(f"  └── [accent]{gateway}[/accent]  [muted](gateway)[/muted]")
    parent_indent = "      " if gateway else "  "
    for hop in snapshot.get("traceroute", []):
        console.print(f"{parent_indent}└── hop {hop.get('hop')}: [value]{hop.get('ip')}[/value]")
        parent_indent += "    "
    if snapshot.get("target"):
        console.print(f"{parent_indent}└── [key]{snapshot['target']}[/key]  [muted](target)[/muted]")


def _grab_single_banner(target: str, port: int, service: str, timeout: float) -> dict | None:
    if port == 3389:
        return _detect_simple_protocol(target, port, service, timeout, b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00", "RDP detected")
    if port == 445:
        return _detect_simple_protocol(target, port, service, timeout, b"\x00\x00\x00\x85\xffSMBr\x00\x00\x00\x00\x18\x53\xc8", "SMB service detected")
    if port in (1883, 8883):
        return _detect_simple_protocol(target, port, service, timeout, b"\x10\x0e\x00\x04MQTT\x04\x02\x00\x3c\x00\x02nr", "MQTT broker detected")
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


def _detect_simple_protocol(target: str, port: int, service: str, timeout: float, payload: bytes, label: str) -> dict | None:
    try:
        sock = socket.create_connection((target, port), timeout=timeout)
        sock.settimeout(timeout)
        try:
            if payload:
                sock.sendall(payload)
            data = sock.recv(128)
        except Exception:
            data = b""
        finally:
            sock.close()
        return {"port": port, "service": service, "transport": "tcp", "banner": (data.decode("utf-8", errors="ignore").strip() or label)}
    except Exception:
        return None


IOT_PORTS = [1883, 5683, 8883, 502, 554, 1900, 2323, 8080, 8443]


def iot_discovery(target: str, timeout: float = 3.0) -> list[dict]:
    banners = banner_grab(target, IOT_PORTS, timeout)
    findings = []
    for b in banners:
        port = b["port"]
        kind = {
            1883: "MQTT broker",
            8883: "MQTT TLS broker",
            5683: "CoAP endpoint",
            502: "Modbus/ICS controller",
            554: "RTSP camera/media",
            1900: "UPnP/SSDP device",
            2323: "IoT Telnet variant",
        }.get(port, b.get("service", "IoT service"))
        finding = dict(b)
        finding["device_hint"] = kind
        finding["risk"] = "high" if port in (1883, 5683, 502, 2323) else "medium"
        finding["default_credential_check"] = "manual-review"
        findings.append(finding)
    return findings


def display_iot_findings(findings: list[dict], target: str):
    table = make_table(f"IoT Discovery — {target}", [
        ("Port", "key"), ("Device Hint", "value"), ("Risk", "warning"), ("Banner", "muted"),
    ])
    for f in findings:
        table.add_row(str(f["port"]), f.get("device_hint", ""), f.get("risk", ""), f.get("banner", "")[:100])
    console.print(table)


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
