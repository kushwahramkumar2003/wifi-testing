"""
Safe scan commands for system and profile auditing.
"""

from __future__ import annotations

import typer
from typing_extensions import Annotated

from netrecon.config_manager import config_manager
from netrecon.core.session import session
from netrecon.registry import registry
from netrecon.utils.console import console, make_table, print_info, print_section, print_warning
from netrecon.utils.interface import display_wireless_capabilities
from netrecon.utils.root_check import require_root
from netrecon.utils.validators import validate_ip, validate_port_range, parse_port_range

app = typer.Typer(
    name="scan",
    help="🧭 Safe scan utilities — profiles, capabilities, module inventory",
    no_args_is_help=True,
)


@app.command("profile")
def profile(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Wireless interface")] = "wlan0",
):
    """Show the configured adapter profile and detected capabilities."""
    print_section("Adapter Profile")
    config = config_manager.get()
    hardware = config.get("hardware", {})
    table = make_table("Configured Hardware Profile", [("Field", "key"), ("Value", "value")])
    table.add_row("Primary Band", str(hardware.get("primary_band", "unknown")))
    table.add_row("Preferred 2.4 GHz Channels", ", ".join(map(str, hardware.get("preferred_channels_24ghz", []))) or "n/a")
    table.add_row("Monitor Mode", str(hardware.get("supports_monitor_mode", False)).lower())
    table.add_row("Packet Injection", str(hardware.get("supports_packet_injection", False)).lower())
    console.print(table)
    display_wireless_capabilities(interface)


@app.command("modules")
def modules():
    """List registered safe modules and their dependency status."""
    print_section("Module Registry")
    rows = registry.list_modules()
    table = make_table("Discovered Modules", [
        ("Name", "key"),
        ("Category", "value"),
        ("Root", "muted"),
        ("Dependencies", "muted"),
    ])
    for module in rows:
        states = [f"{name}:{'ok' if ok else 'missing'}" for name, ok in module.dependency_status().items()]
        table.add_row(module.name, module.category, "yes" if module.required_root else "no", ", ".join(states) or "none")
    console.print(table)
    print_info("Only safe audit/inspection modules are enabled in this build.")


@app.command("hosts")
def hosts(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Network interface")] = "wlan0",
    network: Annotated[str | None, typer.Option("-n", "--network", help="Target CIDR")] = None,
    timeout: Annotated[int, typer.Option("-t", "--timeout", help="Scan timeout seconds")] = 3,
    save: Annotated[bool, typer.Option("--save", help="Save standalone report file")] = False,
):
    """Run a safe host discovery and persist it as a session."""
    require_root()
    print_section("Host Discovery")
    from netrecon.core.scanner import arp_scan, display_hosts
    from netrecon.utils.interface import get_interface_network
    from netrecon.utils.reporter import save_scan_results

    if network is None:
        network = get_interface_network(interface)
        if network is None:
            raise typer.BadParameter(f"Could not detect network for {interface}")

    attack = session.start_attack_session("host_discovery", interface=interface, target_ip=network)
    session.record_attack_event("arp_scan_started", "running", details={"network": network, "timeout": timeout})
    try:
        results = arp_scan(interface, network, timeout)
        display_hosts(results)
        output_files = []
        if save and results:
            output_files.append(save_scan_results(results, "arp_scan"))
        session.complete_attack_session(
            results={"discovered_hosts": results},
            output_files=output_files,
            status="completed",
        )
        print_info(f"Session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise


@app.command("ports")
def ports(
    target: Annotated[str, typer.Argument(help="Target IP address")],
    port_range: Annotated[str, typer.Option("-p", "--ports", help="Port range")] = "1-1024",
    profile: Annotated[str | None, typer.Option("--profile", help="Nmap profile: quick, full, stealth, aggressive, vuln, custom args")] = None,
    timeout: Annotated[float, typer.Option("-t", "--timeout", help="Timeout per port")] = 1.0,
    save: Annotated[bool, typer.Option("--save", help="Save standalone report file")] = False,
):
    """Run TCP SYN scan or an Nmap profile scan and persist it as a session."""
    require_root()
    print_section("Port Discovery")
    from netrecon.core.scanner import port_scan, display_ports, nmap_scan, display_nmap_results
    from netrecon.utils.reporter import save_scan_results

    if not validate_ip(target):
        raise typer.BadParameter(f"Invalid IP address: {target}")
    if not profile and not validate_port_range(port_range):
        raise typer.BadParameter(f"Invalid port range: {port_range}")
    ports_list = parse_port_range(port_range) if not profile else []

    attack = session.start_attack_session("port_discovery", target_ip=target)
    session.record_attack_event("port_scan_started", "running", details={"ports": len(ports_list), "timeout": timeout, "profile": profile})
    try:
        if profile:
            results = nmap_scan(target, profile, output_dir=f"output/sessions/{attack.session_id}")
            display_nmap_results(results, target)
        else:
            results = port_scan(target, ports_list, timeout)
            display_ports(results, target)
        output_files = []
        if save and results:
            output_files.append(save_scan_results(results, "port_scan"))
        session.complete_attack_session(
            results={"open_ports": results, "profile": profile},
            output_files=output_files,
            status="completed",
        )
        print_info(f"Session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise


@app.command("banner")
def banner(
    target: Annotated[str, typer.Argument(help="Target IP address")],
    port_range: Annotated[str, typer.Option("-p", "--ports", help="Ports to probe")] = "21,22,80,443,8080",
    timeout: Annotated[float, typer.Option("-t", "--timeout", help="Socket timeout")] = 3.0,
    save: Annotated[bool, typer.Option("--save", help="Save standalone report file")] = False,
):
    """Safely grab public service banners."""
    print_section("Banner Grabbing")
    from netrecon.core.scanner import banner_grab, display_banners
    from netrecon.utils.reporter import save_scan_results

    if not validate_ip(target):
        raise typer.BadParameter(f"Invalid IP address: {target}")
    if not validate_port_range(port_range):
        raise typer.BadParameter(f"Invalid port range: {port_range}")
    ports_list = parse_port_range(port_range)

    attack = session.start_attack_session("banner_grab", target_ip=target)
    session.record_attack_event("banner_grab_started", "running", details={"ports": ports_list})
    try:
        results = banner_grab(target, ports_list, timeout)
        if results:
            display_banners(results, target)
        else:
            print_warning("No banners collected.")
        output_files = []
        if save and results:
            output_files.append(save_scan_results(results, "banner_scan"))
        session.complete_attack_session(
            results={"service_banners": results},
            output_files=output_files,
            status="completed",
        )
        print_info(f"Session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise


@app.command("wifi")
def wifi(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Wireless interface")] = "wlan0",
    duration: Annotated[int, typer.Option("-d", "--duration", help="Scan duration in seconds")] = 15,
    map_view: Annotated[bool, typer.Option("--map", help="Show channel usage analysis")] = False,
    save: Annotated[bool, typer.Option("--save", help="Save standalone report file")] = False,
):
    """Scan WiFi networks and optionally analyze channel usage."""
    require_root()
    print_section("WiFi Environment Scan")
    from netrecon.core.wifi_manager import (
        scan_networks, display_networks, analyze_channel_usage, display_channel_analysis,
        display_rssi_histogram,
    )
    from netrecon.utils.reporter import save_scan_results

    attack = session.start_attack_session("wifi_environment_map", interface=interface)
    session.record_attack_event("wifi_scan_started", "running", details={"duration": duration, "map_view": map_view})
    try:
        networks = scan_networks(interface, duration)
        if networks:
            display_networks(networks)
            analysis = analyze_channel_usage(networks)
            if map_view:
                display_channel_analysis(analysis)
                display_rssi_histogram(networks)
        else:
            analysis = {}
            print_warning("No networks found.")
        output_files = []
        if save and networks:
            output_files.append(save_scan_results(networks, "wifi_scan"))
        session.complete_attack_session(
            results={"wifi_networks": networks, "wifi_channel_analysis": analysis},
            output_files=output_files,
            status="completed",
        )
        print_info(f"Session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise


@app.command("nmap")
def nmap(
    target: Annotated[str, typer.Argument(help="Target IP address or host")],
    profile_name: Annotated[str, typer.Option("--profile", help="quick, full, stealth, aggressive, vuln")] = "quick",
    save: Annotated[bool, typer.Option("--save", help="Save standalone report file")] = False,
):
    """Run an optional Nmap enrichment scan and persist it as a session."""
    require_root()
    print_section("Nmap Enrichment")
    from netrecon.core.scanner import nmap_scan, display_nmap_results
    from netrecon.utils.reporter import save_scan_results

    attack = session.start_attack_session("nmap_enrichment", target_ip=target)
    session.record_attack_event("nmap_started", "running", details={"profile": profile_name})
    try:
        results = nmap_scan(target, profile_name, output_dir=f"output/sessions/{attack.session_id}")
        if results:
            display_nmap_results(results, target)
        else:
            print_warning("No Nmap results available.")
        output_files = []
        if save and results:
            output_files.append(save_scan_results(results, "nmap_scan"))
        session.complete_attack_session(
            results={"nmap_results": results},
            output_files=output_files,
            status="completed",
        )
        print_info(f"Session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise


@app.command("topology")
def topology(
    target: Annotated[str | None, typer.Option("-t", "--target", help="Optional remote target for route lookup")] = None,
    save: Annotated[bool, typer.Option("--save", help="Save standalone report file")] = False,
):
    """Build a safe local route and topology snapshot."""
    print_section("Topology Snapshot")
    from netrecon.core.scanner import topology_snapshot, display_topology
    from netrecon.utils.reporter import save_json_report

    attack = session.start_attack_session("topology_snapshot", target_ip=target)
    session.record_attack_event("topology_started", "running", details={"target": target})
    try:
        result = topology_snapshot(target)
        display_topology(result)
        output_files = []
        if save:
            output_files.append(save_json_report(result, "topology_snapshot"))
        session.complete_attack_session(
            results={"topology": result},
            output_files=output_files,
            status="completed",
        )
        print_info(f"Session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise


@app.command("sweep")
def sweep(
    subnet: Annotated[str, typer.Argument(help="Target subnet/CIDR")],
    ports: Annotated[str, typer.Option("-p", "--ports", help="Port range for masscan")] = "1-65535",
    rate: Annotated[int, typer.Option("--rate", help="Masscan rate: 1000 slow, 10000 medium, 100000 fast")] = 10000,
    enrich: Annotated[bool, typer.Option("--enrich", help="Feed masscan results into targeted nmap -sV")] = False,
):
    """Run a masscan port sweep and optionally enrich with Nmap."""
    require_root()
    print_section("Masscan Sweep")
    from netrecon.core.scanner import masscan_sweep, masscan_then_nmap, display_masscan_results, display_nmap_results
    if enrich:
        results = masscan_then_nmap(subnet, rate=rate)
        display_nmap_results(results, subnet)
    else:
        results = masscan_sweep(subnet, ports=ports, rate=rate)
        display_masscan_results(results, subnet)


@app.command("passive")
def passive(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Interface to sniff")] = "eth0",
    duration: Annotated[int, typer.Option("--duration", help="Sniff duration seconds")] = 60,
):
    """Passively fingerprint host OSes from TCP SYN packets."""
    require_root()
    print_section("Passive OS Fingerprinting")
    from netrecon.core.scanner import passive_os_fingerprint, display_os_fingerprints
    results = passive_os_fingerprint(interface, duration)
    if results:
        display_os_fingerprints(results)
    else:
        print_warning("No TCP SYN signatures observed.")


@app.command("cve")
def cve(
    target: Annotated[str, typer.Argument(help="Target IP")],
    port_range: Annotated[str, typer.Option("-p", "--ports", help="Ports to banner-grab before CVE matching")] = "21,22,23,25,80,443,445,1883,3306,3389,5432,8080,8443",
):
    """Run banner detection and match versions against the local CVE cache."""
    print_section("CVE Cross Reference")
    from netrecon.core.scanner import cve_scan, display_cves
    if not validate_ip(target):
        raise typer.BadParameter(f"Invalid IP address: {target}")
    if not validate_port_range(port_range):
        raise typer.BadParameter(f"Invalid port range: {port_range}")
    findings = cve_scan(target, parse_port_range(port_range))
    if findings:
        display_cves(findings)
    else:
        print_warning("No local CVE matches found.")


@app.command("update-cve-db")
def update_cve_db():
    """Refresh the bundled offline CVE cache."""
    print_section("Update CVE Cache")
    from netrecon.core.scanner import update_cve_cache
    path = update_cve_cache()
    print_info(f"CVE cache ready: {path}")


@app.command("iot")
def iot(
    target: Annotated[str | None, typer.Option("-t", "--target", help="Specific host to inspect")] = None,
    interface: Annotated[str, typer.Option("-i", "--interface", help="Interface for local host discovery")] = "eth0",
    network: Annotated[str | None, typer.Option("-n", "--network", help="Network CIDR if target omitted")] = None,
):
    """Discover IoT-relevant services on a target or local subnet hosts."""
    require_root()
    print_section("IoT Device Discovery")
    from netrecon.core.scanner import arp_scan, iot_discovery, display_iot_findings
    from netrecon.utils.interface import get_interface_network
    targets = []
    if target:
        targets = [target]
    else:
        network = network or get_interface_network(interface)
        if not network:
            raise typer.BadParameter("Provide --target or a detectable/provided --network")
        targets = [h["ip"] for h in arp_scan(interface, network, 3)]
    for host in targets:
        findings = iot_discovery(host)
        if findings:
            display_iot_findings(findings, host)


@app.command("all")
def scan_all(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Primary network interface")] = "wlan0",
    network: Annotated[str | None, typer.Option("-n", "--network", help="Local CIDR for host scan")] = None,
    target: Annotated[str | None, typer.Option("-t", "--target", help="Specific target for ports/banner/nmap/topology")] = None,
    port_range: Annotated[str, typer.Option("-p", "--ports", help="Port range for target scans")] = "21,22,80,443,8080",
    wifi_interface: Annotated[str | None, typer.Option("--wifi-interface", help="Optional WiFi interface for environment scan")] = None,
    wifi_duration: Annotated[int, typer.Option("--wifi-duration", help="WiFi scan duration seconds")] = 15,
    nmap_profile: Annotated[str, typer.Option("--nmap-profile", help="Nmap profile name")] = "quick",
):
    """Run a safe multi-step recon pipeline and persist one aggregate session."""
    require_root()
    print_section("Full Safe Recon Pipeline")
    from netrecon.core.scanner import (
        arp_scan, display_hosts, port_scan, display_ports, banner_grab, display_banners,
        nmap_scan, display_nmap_results, topology_snapshot, display_topology,
        passive_os_fingerprint, cve_scan, iot_discovery,
    )
    from netrecon.core.wifi_manager import (
        scan_networks, display_networks, analyze_channel_usage, display_channel_analysis,
    )
    from netrecon.utils.interface import get_interface_network, get_interfaces

    # Graceful network detection — try specified interface, then auto-detect from any UP interface
    if network is None:
        network = get_interface_network(interface)
    if network is None:
        # Try to find any interface that has an IP
        for iface_info in get_interfaces():
            candidate = get_interface_network(iface_info["name"])
            if candidate:
                print_warning(f"{interface} has no IP. Using {iface_info['name']} ({candidate}) for host scan.")
                interface = iface_info["name"]
                network = candidate
                break
    if network is None:
        print_warning(
            f"Could not detect a local network on '{interface}'. "
            "Host scanning will be skipped. Provide --network <CIDR> to enable it, "
            "or connect to a network first."
        )
    if target and not validate_ip(target):
        raise typer.BadParameter(f"Invalid target IP address: {target}")
    if not validate_port_range(port_range):
        raise typer.BadParameter(f"Invalid port range: {port_range}")

    ports_list = parse_port_range(port_range)
    attack = session.start_attack_session("full_safe_recon", interface=interface, target_ip=target or network or "unknown")
    session.record_attack_event("pipeline_started", "running", details={
        "network": network,
        "target": target,
        "wifi_interface": wifi_interface,
        "nmap_profile": nmap_profile,
    })

    try:
        hosts_results = []
        if network:
            hosts_results = arp_scan(interface, network, 3)
            display_hosts(hosts_results)
            session.record_attack_event("hosts_complete", "completed", details={"count": len(hosts_results)})
        else:
            print_warning("Skipping host scan (no network detected).")

        selected_target = target or (hosts_results[0]["ip"] if hosts_results else None)

        ports_results = []
        banner_results = []
        nmap_results = []
        passive_results = []
        cve_results = []
        iot_results = {}
        topology_results = {}

        if selected_target:
            ports_results = port_scan(selected_target, ports_list, 1.0)
            if ports_results:
                display_ports(ports_results, selected_target)
            session.record_attack_event("ports_complete", "completed", details={"count": len(ports_results), "target": selected_target})

            banner_ports = [item["port"] for item in ports_results] if ports_results else ports_list
            banner_results = banner_grab(selected_target, banner_ports, 3.0)
            if banner_results:
                display_banners(banner_results, selected_target)
            session.record_attack_event("banners_complete", "completed", details={"count": len(banner_results)})

            nmap_results = nmap_scan(selected_target, nmap_profile)
            if nmap_results:
                display_nmap_results(nmap_results, selected_target)
            session.record_attack_event("nmap_complete", "completed", details={"count": len(nmap_results), "profile": nmap_profile})

            topology_results = topology_snapshot(selected_target)
            display_topology(topology_results)
            session.record_attack_event("topology_complete", "completed", details={"nat_boundary": topology_results.get("nat_boundary", False)})

            cve_results = cve_scan(selected_target, banner_ports)
            session.record_attack_event("cve_complete", "completed", details={"count": len(cve_results)})

            iot_results[selected_target] = iot_discovery(selected_target)
            session.record_attack_event("iot_complete", "completed", details={"count": len(iot_results[selected_target])})
        else:
            print_warning("No target selected for ports/banner/nmap/topology stages.")

        wifi_results = []
        wifi_analysis = {}
        if wifi_interface:
            wifi_results = scan_networks(wifi_interface, wifi_duration)
            if wifi_results:
                display_networks(wifi_results)
                wifi_analysis = analyze_channel_usage(wifi_results)
                display_channel_analysis(wifi_analysis)
            session.record_attack_event("wifi_complete", "completed", details={"count": len(wifi_results)})

        try:
            passive_results = passive_os_fingerprint(interface, 10)
            session.record_attack_event("passive_os_complete", "completed", details={"count": len(passive_results)})
        except Exception:
            passive_results = []

        session.complete_attack_session(
            results={
                "discovered_hosts": hosts_results,
                "open_ports": ports_results,
                "service_banners": banner_results,
                "nmap_results": nmap_results,
                "topology": topology_results,
                "wifi_networks": wifi_results,
                "wifi_channel_analysis": wifi_analysis,
                "passive_os": passive_results,
                "cve_findings": cve_results,
                "iot_findings": iot_results,
            },
            status="completed",
        )
        print_info(f"Aggregate session saved: {attack.session_id}")
    except Exception:
        session.complete_attack_session(status="failed")
        raise
