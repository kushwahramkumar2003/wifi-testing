"""
NetRecon — `sniff` CLI commands
Live packet display, PCAP capture, credential harvest, DNS/HTTP monitors.

⚠️  Only use on networks you own or have explicit written permission to test.
"""

from __future__ import annotations

import time
from typing import Optional

import typer
from typing_extensions import Annotated
from rich import box
from rich.columns import Columns
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netrecon.utils.console import (
    console, make_table, print_error, print_info,
    print_section, print_success, print_warning,
)
from netrecon.utils.root_check import require_root
from netrecon.modules.packet_sniffer import FILTER_PRESETS

app = typer.Typer(
    name="sniff",
    help="👁  Packet sniffing — live capture, credential harvest, DNS/HTTP monitor",
    no_args_is_help=True,
)

# ── protocol colour map ───────────────────────────────────────────────────────
_PROTO_STYLE = {
    "DNS":    "bright_green",
    "HTTP":   "yellow",
    "FTP":    "bright_red",
    "SMTP":   "bright_red",
    "Telnet": "bright_red",
    "ICMP":   "bright_blue",
    "TLS":    "magenta",
    "DHCP":   "cyan",
    "NBNS":   "cyan",
    "mDNS":   "cyan",
    "TCP":    "white",
    "UDP":    "dim white",
    "RAW":    "dim",
}

def _proto_cell(proto: str) -> Text:
    style = _PROTO_STYLE.get(proto, "white")
    return Text(proto, style=style)

def _build_live_table(rows: list, iface: str, bpf: str, stats) -> Panel:
    """Construct the full live display panel."""
    t = Table(
        box=box.ROUNDED, border_style="bright_cyan",
        show_header=True, header_style="bold white on grey23",
        expand=True,
    )
    t.add_column("#",    style="dim",          width=5,  no_wrap=True)
    t.add_column("Time", style="cyan",         width=10, no_wrap=True)
    t.add_column("Src",  style="bright_white", width=18, no_wrap=True)
    t.add_column("Dst",  style="bright_white", width=18, no_wrap=True)
    t.add_column("Proto",width=8,              no_wrap=True)
    t.add_column("Len",  style="dim",          width=6,  no_wrap=True)
    t.add_column("Info", style="white",        no_wrap=False)

    for pp in rows[-40:]:   # show last 40 rows
        row_style = "on dark_red" if pp.cred else ""
        t.add_row(
            str(pp.index), pp.timestamp,
            pp.src_ip[:17], pp.dst_ip[:17],
            _proto_cell(pp.protocol),
            str(pp.length), pp.info[:70],
            style=row_style,
        )

    # Stats bar
    top = stats.top_n_talkers(3)
    top_str = "  ".join(f"{ip}({n})" for ip, n in top)
    proto_str = "  ".join(
        f"[{_PROTO_STYLE.get(p,'white')}]{p}:{c}[/]"
        for p, c in sorted(stats.proto_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    )
    footer = (
        f"[dim]pkt/s:[/dim][bold green]{stats.pps():.0f}[/bold green]  "
        f"[dim]KB/s:[/dim][bold green]{stats.bps()/1024:.1f}[/bold green]  "
        f"[dim]creds:[/dim][bold red]{stats.cred_count}[/bold red]  "
        f"[dim]talkers:[/dim]{top_str}  {proto_str}"
    )
    bpf_label = f"[dim]BPF: {bpf or 'none'}[/dim]" if bpf else ""
    return Panel(
        t,
        title=f"[bold bright_cyan]📡 NetRecon Sniffer — {iface}  {bpf_label}[/bold bright_cyan]",
        subtitle=footer,
        border_style="bright_cyan",
        padding=(0, 0),
    )


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff live`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("live")
def live_sniff(
    interface: Annotated[str, typer.Option("-i", "--interface",
        help="Interface to capture on (e.g. eth0, wlan0mon)")] = "eth0",

    bpf: Annotated[Optional[str], typer.Option("-f", "--filter",
        help=(
            "BPF filter or preset name.\n\n"
            "Presets: web, dns, ftp, smtp, telnet, credentials, dhcp, mdns, nbns, icmp\n"
            "Custom:  \"tcp port 80 and host 192.168.1.5\"\n"
            "Example: netrecon --cli sniff live -i eth0 -f credentials"
        ))] = None,

    count: Annotated[int, typer.Option("-n", "--count",
        help="Stop after N packets (0 = unlimited). Example: -n 200"
    )] = 0,

    show_os: Annotated[bool, typer.Option("--show-os",
        help="Show passive OS fingerprint in info column for TCP SYN packets."
    )] = False,
):
    """📡 Live scrolling packet display with protocol colour-coding.

    \b
    EXAMPLES
      All traffic on eth0:
        sudo netrecon --cli sniff live -i eth0

      Only credentials (FTP/HTTP/SMTP/Telnet):
        sudo netrecon --cli sniff live -i eth0 -f credentials

      DNS on wireless monitor interface:
        sudo netrecon --cli sniff live -i wlan0mon -f dns

      First 100 packets then stop:
        sudo netrecon --cli sniff live -i eth0 -n 100
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer
    from netrecon.modules.credential_harvester import CredentialHarvester

    harvester = CredentialHarvester()
    sniffer   = PacketSniffer(
        interface=interface,
        filter_str=bpf or "",
        max_packets=count,
        on_credential=harvester.handle,
    )
    sniffer.start()
    rows: list = []

    print_info(f"Sniffing on [bold]{interface}[/bold] — Press Ctrl+C to stop.")
    try:
        with Live(console=console, refresh_per_second=4) as live:
            while sniffer.is_running() or not sniffer._parsed_q.empty():
                pp = sniffer.get_packet(timeout=0.25)
                if pp:
                    if show_os and pp.os_guess:
                        pp.info = f"[OS:{pp.os_guess}] {pp.info}"
                    rows.append(pp)
                live.update(_build_live_table(rows, interface, bpf or "", sniffer.stats))
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()

    _print_final_stats(sniffer.stats, harvester)


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff capture`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("capture")
def capture(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
    output:    Annotated[str, typer.Option("-o", "--output",
        help="Output PCAP file path. Example: -o output/captures/session.pcap"
    )] = "output/captures/capture.pcap",
    count:     Annotated[int, typer.Option("-n", "--count",
        help="Number of packets to capture then stop (0 = until Ctrl+C). Example: -n 500"
    )] = 0,
    bpf:       Annotated[Optional[str], typer.Option("-f", "--filter")] = None,
):
    """💾 Capture packets to a PCAP file (no live display — maximum speed).

    \b
    EXAMPLES
      Capture 500 packets to file:
        sudo netrecon --cli sniff capture -i eth0 -n 500 -o output/captures/lab.pcap

      Capture HTTP traffic indefinitely:
        sudo netrecon --cli sniff capture -i eth0 -f web -o output/captures/http.pcap
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer

    sniffer = PacketSniffer(interface=interface, filter_str=bpf or "",
                            max_packets=count, output_file=output)
    sniffer.start()
    print_info(f"Capturing on [bold]{interface}[/bold] → [bold]{output}[/bold]  (Ctrl+C to stop)")

    try:
        with console.status("[bright_cyan]Capturing…[/bright_cyan]", spinner="dots"):
            while sniffer.is_running():
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()

    n = sniffer.stats.total_packets
    print_success(f"Saved {n:,} packets → {output}")


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff replay`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("replay")
def replay(
    path: Annotated[str, typer.Argument(help="Path to .pcap file to replay")],
):
    """▶  Replay a saved PCAP file through the protocol parsers and display results.

    \b
    EXAMPLE
      netrecon --cli sniff replay output/captures/lab.pcap
    """
    from netrecon.listeners.pcap_writer import load_pcap, pcap_summary
    from netrecon.modules import protocol_parsers as P
    from netrecon.modules.packet_sniffer import ParsedPacket, SnifferStats

    meta = pcap_summary(path)
    if not meta["exists"]:
        print_error(f"File not found: {path}")
        raise typer.Exit(1)

    print_section(f"Replaying — {meta['size_human']}")
    pkts = load_pcap(path)
    print_info(f"Loaded {len(pkts):,} packets from {path}")

    rows: list[ParsedPacket] = []
    stats = SnifferStats()

    # Re-use the sniffer's _parse logic via a minimal wrapper
    from netrecon.modules.packet_sniffer import PacketSniffer
    dummy = PacketSniffer.__new__(PacketSniffer)
    dummy._counter = 0

    for pkt in pkts:
        pp = dummy._parse(pkt)
        rows.append(pp)
        stats.record(pp)

    console.print(_build_live_table(rows, path, "", stats))
    _print_final_stats(stats, None)


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff creds`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("creds")
def creds_only(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
    save_dir:  Annotated[str, typer.Option("--save-dir",
        help="Session directory for credentials.json output."
    )] = "output/sessions/harvest",
):
    """🔑 Credential-harvest mode — only display captured credentials.

    Sniffs FTP, HTTP Basic Auth, SMTP AUTH, and Telnet in real-time.
    All other packets are silently discarded from the display.

    \b
    EXAMPLE
      sudo netrecon --cli sniff creds -i eth0
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer
    from netrecon.modules.credential_harvester import CredentialHarvester

    harvester = CredentialHarvester(session_dir=save_dir)
    sniffer   = PacketSniffer(
        interface=interface,
        filter_str="credentials",
        on_credential=harvester.handle,
    )
    sniffer.start()
    console.print(Panel(
        f"[bold]Interface:[/bold] {interface}\n"
        f"[bold]Filter:[/bold]    FTP / HTTP Basic / SMTP / Telnet\n"
        f"[bold]Save to:[/bold]   {save_dir}/credentials.json\n\n"
        "[dim]Waiting for cleartext credentials… (Ctrl+C to stop)[/dim]",
        title="[bold bright_red]🔑 Credential Harvester — NetRecon v2.0[/bold bright_red]",
        border_style="bright_red",
    ))
    try:
        while sniffer.is_running():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()

    all_creds = harvester.get_all()
    if all_creds:
        t = make_table("Harvested Credentials", [
            ("Protocol","key"), ("Src IP","muted"), ("Username","value"), ("Password","warning"),
        ])
        for c in all_creds:
            t.add_row(c["protocol"], c["src_ip"], c["user"], c["pass"])
        console.print(t)
        print_success(f"Saved {len(all_creds)} credential(s) → {save_dir}/credentials.json")
    else:
        print_warning("No credentials captured.")


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff dns`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("dns")
def dns_monitor(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
):
    """🌐 DNS-only live monitor — shows all domain queries and answers.

    \b
    EXAMPLE
      sudo netrecon --cli sniff dns -i eth0
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer
    from netrecon.modules.protocol_parsers import parse_dns, summarise_dns

    sniffer = PacketSniffer(interface=interface, filter_str="dns")
    sniffer.start()

    t = Table(title="[bold bright_green]🌐 DNS Monitor[/bold bright_green]",
              box=box.ROUNDED, border_style="bright_green",
              header_style="bold white on grey23", expand=True)
    t.add_column("Time",   style="cyan",         width=10)
    t.add_column("Src",    style="bright_white",  width=16)
    t.add_column("Dir",    width=4,               no_wrap=True)
    t.add_column("Domain", style="bright_green",  no_wrap=False)
    t.add_column("Type",   style="dim",           width=6)
    t.add_column("Answer", style="yellow",        no_wrap=False)

    print_info(f"DNS monitor on [bold]{interface}[/bold] — Ctrl+C to stop")
    try:
        with Live(t, refresh_per_second=4, console=console):
            while sniffer.is_running():
                pp = sniffer.get_packet(timeout=0.25)
                if pp and pp.protocol == "DNS":
                    from netrecon.modules.protocol_parsers import parse_dns
                    r = parse_dns(pp.raw)
                    if r:
                        arrow = "←" if r["is_response"] else "→"
                        t.add_row(
                            pp.timestamp, pp.src_ip[:15],
                            arrow, r["qname"], r["qtype"],
                            ", ".join(r["answers"])[:50],
                        )
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff stats`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("stats")
def stats_only(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
    duration:  Annotated[int, typer.Option("-d", "--duration",
        help="Seconds to collect stats for (0 = until Ctrl+C). Example: -d 30"
    )] = 0,
):
    """📊 Collect and display protocol statistics without showing packet details.

    \b
    EXAMPLE
      sudo netrecon --cli sniff stats -i eth0 -d 30
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer

    sniffer = PacketSniffer(interface=interface)
    sniffer.start()
    deadline = time.time() + duration if duration > 0 else float("inf")
    print_info(f"Collecting stats on [bold]{interface}[/bold]…")

    try:
        with console.status("[bright_cyan]Collecting…[/bright_cyan]", spinner="dots"):
            while sniffer.is_running():
                sniffer.get_packet(timeout=0.5)   # drain queue
                if time.time() >= deadline:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()

    _print_final_stats(sniffer.stats, None)


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff presets`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("presets")
def list_presets():
    """📋 List all built-in BPF filter presets usable with --filter.

    \b
    EXAMPLE
      netrecon --cli sniff presets
    """
    t = make_table("BPF Filter Presets", [("Name", "key"), ("BPF Expression", "value")])
    for name, expr in FILTER_PRESETS.items():
        t.add_row(name, expr)
    console.print(t)
    print_info("Use with: netrecon --cli sniff live -i eth0 --filter <name>")


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff pcap-info`  (keep backward compat)
# ─────────────────────────────────────────────────────────────────────────────

@app.command("pcap-info")
def pcap_info(
    path: Annotated[str, typer.Argument(help="Path to an existing capture file")],
):
    """ℹ  Show metadata for a PCAP file without live capture."""
    from netrecon.listeners.pcap_writer import pcap_summary
    print_section("Capture Metadata")
    meta = pcap_summary(path)
    if not meta["exists"]:
        print_error(f"File not found: {path}")
        raise typer.Exit(1)
    t = make_table("Capture File", [("Field", "key"), ("Value", "value")])
    t.add_row("Path",  meta["path"])
    t.add_row("Size",  meta["size_human"])
    console.print(t)


# ─────────────────────────────────────────────────────────────────────────────
# Shared helper
# ─────────────────────────────────────────────────────────────────────────────

def _print_final_stats(stats, harvester) -> None:
    """Print a final summary table after sniffing stops."""
    print_section("Session Summary")
    t = make_table("Sniff Stats", [("Metric", "key"), ("Value", "value")])
    t.add_row("Total Packets",  f"{stats.total_packets:,}")
    t.add_row("Total Data",     f"{stats.total_bytes/1024:.1f} KB")
    elapsed = time.time() - stats.start_time
    t.add_row("Duration",       f"{elapsed:.1f}s")
    t.add_row("Avg pkt/s",      f"{stats.pps():.1f}")
    if harvester:
        t.add_row("Credentials Found", str(harvester.count()))
    console.print(t)

    if stats.proto_counts:
        p = make_table("Protocol Breakdown", [("Protocol","key"), ("Packets","value")])
        for proto, cnt in sorted(stats.proto_counts.items(), key=lambda x: x[1], reverse=True):
            p.add_row(proto, str(cnt))
        console.print(p)

    top = stats.top_n_talkers(5)
    if top:
        tk = make_table("Top Talkers", [("IP","key"), ("Packets","value")])
        for ip, cnt in top:
            tk.add_row(ip, str(cnt))
        console.print(tk)


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff http` — HTTP monitor with optional body display
# ─────────────────────────────────────────────────────────────────────────────

@app.command("http")
def http_monitor(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
    show_body: Annotated[bool, typer.Option("--show-body",
        help=(
            "Print truncated request/response body below each HTTP row.\n\n"
            "Example: netrecon --cli sniff http -i eth0 --show-body\n"
            "Useful for inspecting form submissions, REST API calls, etc."
        ))] = False,
    geoip: Annotated[bool, typer.Option("--geoip",
        help=(
            "Resolve destination IP to Country/City.\n\n"
            "Uses local MaxMind GeoLite2-City.mmdb if present, otherwise\n"
            "falls back to ip-api.com (requires internet)."
        ))] = False,
):
    """🌐 HTTP-only live monitor with method, URL, host, and optional body.

    \\b
    EXAMPLES
      sudo netrecon --cli sniff http -i eth0
      sudo netrecon --cli sniff http -i eth0 --show-body
      sudo netrecon --cli sniff http -i eth0 --show-body --geoip
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer
    from netrecon.modules.protocol_parsers import parse_http

    sniffer = PacketSniffer(interface=interface, filter_str="web")
    sniffer.start()

    t = Table(
        title="[bold yellow]🌐 HTTP Monitor[/bold yellow]",
        box=box.ROUNDED, border_style="yellow",
        header_style="bold white on grey23", expand=True,
    )
    t.add_column("Time",   style="cyan",         width=10, no_wrap=True)
    t.add_column("Src",    style="bright_white",  width=17, no_wrap=True)
    t.add_column("Dst",    style="bright_white",  width=17, no_wrap=True)
    t.add_column("Method", style="bold yellow",   width=8,  no_wrap=True)
    t.add_column("Host",   style="bright_green",  no_wrap=True)
    t.add_column("Path",   style="white",         no_wrap=False)
    if geoip:
        t.add_column("GeoIP", style="dim cyan",   width=20, no_wrap=True)

    print_info(f"HTTP monitor on [bold]{interface}[/bold] — Ctrl+C to stop")
    try:
        with Live(t, refresh_per_second=4, console=console):
            while sniffer.is_running():
                pp = sniffer.get_packet(timeout=0.25)
                if not pp or pp.protocol != "HTTP":
                    continue
                r = parse_http(pp.raw)
                if not r:
                    continue
                method = r.get("method", "")
                host   = r.get("host", "")
                path   = r.get("url", "")[:80]
                geo    = _geoip_lookup(pp.dst_ip) if geoip else None

                row = [pp.timestamp, pp.src_ip[:16], pp.dst_ip[:16], method, host, path]
                if geoip:
                    row.append(geo or "")
                t.add_row(*row)

                if show_body and r.get("body"):
                    body_preview = r["body"][:200].replace("\n", " ")
                    t.add_row(
                        "", "", "", "",
                        f"[dim]└─ {body_preview}[/dim]", "",
                        *([""] if geoip else []),
                    )
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff save-filter` — persist a custom BPF filter
# ─────────────────────────────────────────────────────────────────────────────

@app.command("save-filter")
def save_filter(
    name: Annotated[str, typer.Option("--name", "-n",
        help="Name for the filter. Example: --name myhttp"
    )],
    bpf: Annotated[str, typer.Option("--bpf", "-b",
        help='BPF expression to save. Example: --bpf "tcp port 8080 and host 10.0.0.1"'
    )],
    delete: Annotated[bool, typer.Option("--delete", "-d",
        help="Delete the named filter instead of saving it."
    )] = False,
):
    """💾 Save (or delete) a named custom BPF filter preset.

    Saved filters are stored in ~/.netrecon/custom_filters.json and can
    be used with --filter just like built-in presets.

    \\b
    EXAMPLES
      Save a filter:
        netrecon --cli sniff save-filter --name myhttp --bpf "tcp port 8080"

      Use it:
        sudo netrecon --cli sniff live -i eth0 -f myhttp

      Delete it:
        netrecon --cli sniff save-filter --name myhttp --delete
    """
    import json
    from pathlib import Path

    cfg_dir  = Path.home() / ".netrecon"
    cfg_dir.mkdir(exist_ok=True)
    cfg_file = cfg_dir / "custom_filters.json"

    filters: dict = {}
    if cfg_file.exists():
        try:
            filters = json.loads(cfg_file.read_text())
        except Exception:
            pass

    if delete:
        if name in filters:
            del filters[name]
            cfg_file.write_text(json.dumps(filters, indent=2))
            print_success(f"Deleted filter: '{name}'")
        else:
            print_warning(f"Filter '{name}' not found.")
        return

    filters[name] = bpf
    cfg_file.write_text(json.dumps(filters, indent=2))
    print_success(f"Saved filter '{name}' → \"{bpf}\"")
    print_info(f"Use with: netrecon --cli sniff live -i eth0 -f {name}")

    # Show all saved filters
    t = make_table("Custom Filters", [("Name", "key"), ("BPF Expression", "value")])
    for k, v in filters.items():
        t.add_row(k, v)
    console.print(t)


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff devices` — live device profiling table
# ─────────────────────────────────────────────────────────────────────────────

@app.command("devices")
def live_devices(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
    save_dir:  Annotated[str, typer.Option("--save-dir",
        help="Directory to write devices.json"
    )] = "output/sessions/devices",
    duration:  Annotated[int, typer.Option("-d", "--duration",
        help="Seconds to collect (0 = until Ctrl+C)"
    )] = 0,
):
    """🖥  Passively profile every device on the network.

    Tracks MAC, IP, hostname (DHCP/NBNS), OS fingerprint, observed ports
    and protocols for every device seen during the capture window.

    \\b
    EXAMPLES
      sudo netrecon --cli sniff devices -i eth0
      sudo netrecon --cli sniff devices -i eth0 -d 60 --save-dir output/lab
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer
    from netrecon.modules.device_profiler import DeviceProfiler

    profiler = DeviceProfiler(session_dir=save_dir)
    sniffer  = PacketSniffer(interface=interface)
    sniffer.add_callback(profiler.handle)
    sniffer.start()

    deadline = time.time() + duration if duration > 0 else float("inf")
    print_info(f"Device profiling on [bold]{interface}[/bold] — Ctrl+C to stop")

    def _build_table():
        t = Table(
            title=f"[bold bright_cyan]🖥  Device Profiler — {interface}[/bold bright_cyan]",
            box=box.ROUNDED, border_style="bright_cyan",
            header_style="bold white on grey23", expand=True,
        )
        t.add_column("#",        style="dim",          width=4, no_wrap=True)
        t.add_column("IP",       style="bright_white", width=16, no_wrap=True)
        t.add_column("MAC",      style="cyan",         width=18, no_wrap=True)
        t.add_column("Vendor",   style="dim white",    width=14, no_wrap=True)
        t.add_column("Hostname", style="bright_green", no_wrap=True)
        t.add_column("OS",       style="yellow",       width=16, no_wrap=True)
        t.add_column("Ports",    style="dim",          no_wrap=True)
        t.add_column("Protos",   style="dim cyan",     no_wrap=True)
        t.add_column("Last Seen",style="dim",          width=10, no_wrap=True)

        for i, dev in enumerate(profiler.get_all(), 1):
            ports_str = ",".join(str(p) for p in sorted(dev.open_ports)[:8])
            proto_str = ",".join(dev.protocols[:5])
            t.add_row(
                str(i), dev.ip, dev.mac,
                dev.vendor or "-",
                dev.hostname or "-",
                dev.os_guess or "-",
                ports_str or "-",
                proto_str or "-",
                dev.last_seen_str(),
            )
        return t

    try:
        with Live(console=console, refresh_per_second=2) as live:
            while sniffer.is_running():
                sniffer.get_packet(timeout=0.5)
                live.update(_build_table())
                if time.time() >= deadline:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        path = profiler.save()
        print_success(f"Profiled {profiler.count()} device(s) → {path}")


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff anomalies` — real-time anomaly detection
# ─────────────────────────────────────────────────────────────────────────────

@app.command("anomalies")
def live_anomalies(
    interface: Annotated[str, typer.Option("-i", "--interface")] = "eth0",
    port_scan: Annotated[int, typer.Option("--port-scan",
        help="Distinct ports in 5s to flag port scan (default 15)"
    )] = 15,
    syn_flood: Annotated[int, typer.Option("--syn-flood",
        help="TCP SYN packets/s to flag SYN flood (default 100)"
    )] = 100,
):
    """🚨 Real-time network anomaly detector.

    Detects: port scans, SYN floods, auth floods, DNS tunneling,
    ARP spoofing (via ARP listener), and deauth attacks.

    \\b
    EXAMPLES
      sudo netrecon --cli sniff anomalies -i eth0
      sudo netrecon --cli sniff anomalies -i eth0 --port-scan 10 --syn-flood 50
    """
    require_root()
    from netrecon.modules.packet_sniffer import PacketSniffer
    from netrecon.modules.anomaly_detector import AnomalyDetector, Severity
    from netrecon.listeners.eth_listener import EthernetListener

    events_all = []

    def _on_anomaly(event):
        events_all.append(event)

    detector = AnomalyDetector(
        on_anomaly=_on_anomaly,
        port_scan_threshold=port_scan,
        syn_flood_threshold=syn_flood,
    )

    sniffer  = PacketSniffer(interface=interface)
    sniffer.add_callback(detector.handle_packet)
    sniffer.start()

    # Also attach ARP listener for spoofing detection
    arp_listener = EthernetListener(interface=interface, on_event=detector.handle_arp_event)
    arp_listener.start()

    _SEVERITY_STYLE = {
        Severity.LOW:      "dim white",
        Severity.MEDIUM:   "yellow",
        Severity.HIGH:     "bold bright_red",
        Severity.CRITICAL: "bold bright_red on dark_red",
    }

    def _build_table():
        t = Table(
            title=f"[bold bright_red]🚨 Anomaly Detector — {interface}[/bold bright_red]",
            box=box.ROUNDED, border_style="bright_red",
            header_style="bold white on grey23", expand=True,
        )
        t.add_column("Time",     style="cyan",   width=10, no_wrap=True)
        t.add_column("Severity", width=10,        no_wrap=True)
        t.add_column("Type",     style="yellow",  width=14, no_wrap=True)
        t.add_column("Src IP",   width=16,        no_wrap=True)
        t.add_column("Description", style="white", no_wrap=False)

        for ev in events_all[-30:]:
            sev_text = Text(ev.severity.value, style=_SEVERITY_STYLE.get(ev.severity, "white"))
            t.add_row(
                ev.timestamp_str(),
                sev_text,
                ev.kind.replace("_", " ").title(),
                ev.src_ip or "-",
                ev.description,
            )
        return t

    print_info(f"Anomaly detection on [bold]{interface}[/bold] — Ctrl+C to stop")
    try:
        with Live(console=console, refresh_per_second=4) as live:
            while sniffer.is_running():
                sniffer.get_packet(timeout=0.5)
                live.update(_build_table())
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        arp_listener.stop()
        print_section("Anomaly Summary")
        print_info(f"Total anomalies detected: {len(events_all)}")
        by_kind = {}
        for e in events_all:
            by_kind[e.kind] = by_kind.get(e.kind, 0) + 1
        if by_kind:
            t = make_table("Anomaly Breakdown", [("Type", "key"), ("Count", "value")])
            for k, v in sorted(by_kind.items(), key=lambda x: x[1], reverse=True):
                t.add_row(k.replace("_", " ").title(), str(v))
            console.print(t)


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff wireshark` — open PCAP in Wireshark
# ─────────────────────────────────────────────────────────────────────────────

@app.command("wireshark")
def open_wireshark(
    path: Annotated[str, typer.Argument(help="Path to .pcap file")],
):
    """📂 Open a captured PCAP file directly in Wireshark.

    Tries Wireshark first, then xdg-open as fallback.
    Shows installation hints if Wireshark is not found.

    \\b
    EXAMPLE
      netrecon --cli sniff wireshark output/captures/lab.pcap
    """
    import shutil
    import subprocess
    from pathlib import Path

    pcap = Path(path)
    if not pcap.exists():
        print_error(f"File not found: {path}")
        raise typer.Exit(1)

    print_info(f"Opening: {path}")

    # Try wireshark
    if shutil.which("wireshark"):
        subprocess.Popen(["wireshark", str(pcap)])
        print_success("Launched Wireshark.")
        return

    # Try tshark (text-only summary)
    if shutil.which("tshark"):
        print_warning("Wireshark GUI not found. Opening with tshark (text mode)…")
        subprocess.run(["tshark", "-r", str(pcap), "-c", "50"])
        return

    # Try xdg-open
    if shutil.which("xdg-open"):
        subprocess.Popen(["xdg-open", str(pcap)])
        print_success("Opened with xdg-open.")
        return

    print_error("Wireshark not installed.")
    console.print(
        "\n[bold]Install Wireshark:[/bold]\n"
        "  [cyan]Arch:[/cyan]   sudo pacman -S wireshark-qt\n"
        "  [cyan]Ubuntu:[/cyan] sudo apt install wireshark\n"
        "  [cyan]Fedora:[/cyan] sudo dnf install wireshark\n"
    )


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon sniff wifi` — 802.11 management frame monitor
# ─────────────────────────────────────────────────────────────────────────────

@app.command("wifi")
def wifi_monitor(
    interface: Annotated[str, typer.Option("-i", "--interface",
        help="Monitor-mode interface (e.g. wlan0mon)"
    )] = "wlan0mon",
    channel: Annotated[Optional[int], typer.Option("-c", "--channel",
        help="Lock to specific channel (optional). Default: current channel."
    )] = None,
    show_clients: Annotated[bool, typer.Option("--clients",
        help="Show client table instead of AP table."
    )] = False,
):
    """📡 802.11 management frame monitor (requires monitor mode).

    Discovers APs and clients by passively sniffing management frames:
    Beacon, Probe Request/Response, Deauth, Association.

    \\b
    REQUIRES
      Monitor mode: sudo airmon-ng start wlan0

    \\b
    EXAMPLES
      sudo netrecon --cli sniff wifi -i wlan0mon
      sudo netrecon --cli sniff wifi -i wlan0mon -c 6
      sudo netrecon --cli sniff wifi -i wlan0mon --clients
    """
    require_root()
    from netrecon.listeners.wifi_listener import WiFiListener

    listener = WiFiListener(interface=interface, channel=channel)
    listener.start()

    print_info(f"802.11 listener on [bold]{interface}[/bold]" +
               (f" CH:{channel}" if channel else "") + " — Ctrl+C to stop")

    def _build_ap_table():
        t = Table(
            title=f"[bold bright_cyan]📡 WiFi Networks — {interface}[/bold bright_cyan]",
            box=box.ROUNDED, border_style="bright_cyan",
            header_style="bold white on grey23", expand=True,
        )
        t.add_column("#",       style="dim",         width=4,  no_wrap=True)
        t.add_column("SSID",    style="bright_green",           no_wrap=True)
        t.add_column("BSSID",   style="cyan",        width=18, no_wrap=True)
        t.add_column("CH",      style="dim",         width=4,  no_wrap=True)
        t.add_column("Signal",  style="yellow",      width=8,  no_wrap=True)
        t.add_column("Enc",     style="bright_red",  width=6,  no_wrap=True)
        t.add_column("Clients", style="dim white",   width=8,  no_wrap=True)
        t.add_column("Beacons", style="dim",         width=8,  no_wrap=True)

        for i, ap in enumerate(listener.get_networks(), 1):
            signal_str = f"{ap.signal} dBm" if ap.signal else "-"
            t.add_row(
                str(i),
                ap.ssid or "[hidden]",
                ap.bssid,
                str(ap.channel or "-"),
                signal_str,
                ap.enc,
                str(len(ap.clients)),
                str(ap.beacon_count),
            )
        return t

    def _build_client_table():
        t = Table(
            title=f"[bold bright_cyan]📱 WiFi Clients — {interface}[/bold bright_cyan]",
            box=box.ROUNDED, border_style="bright_cyan",
            header_style="bold white on grey23", expand=True,
        )
        t.add_column("#",        style="dim",         width=4,  no_wrap=True)
        t.add_column("MAC",      style="bright_white",width=18, no_wrap=True)
        t.add_column("Assoc AP", style="cyan",        width=18, no_wrap=True)
        t.add_column("Probing",  style="bright_green",          no_wrap=False)
        t.add_column("Frames",   style="dim",         width=8,  no_wrap=True)

        for i, c in enumerate(listener.get_clients(), 1):
            probes = ", ".join(c.probe_ssids[:5])
            t.add_row(
                str(i), c.mac,
                c.associated_bssid or "-",
                probes or "-",
                str(c.frame_count),
            )
        return t

    try:
        with Live(console=console, refresh_per_second=2) as live:
            while listener.is_running():
                live.update(_build_client_table() if show_clients else _build_ap_table())
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        listener.stop()
        stats = listener.get_stats()
        print_section("WiFi Scan Summary")
        t = make_table("Results", [("Metric", "key"), ("Value", "value")])
        t.add_row("Networks found", str(stats["networks"]))
        t.add_row("Clients found",  str(stats["clients"]))
        t.add_row("Events (deauths etc.)", str(stats["events"]))
        console.print(t)


# ─────────────────────────────────────────────────────────────────────────────
# GeoIP helper (shared by http and live)
# ─────────────────────────────────────────────────────────────────────────────

def _geoip_lookup(ip: str) -> Optional[str]:
    """Return 'Country, City' string for an IP, or None on failure."""
    if not ip or ip.startswith(("10.", "192.168.", "172.", "127.", "169.254.")):
        return "private"  # Skip RFC1918

    # 1. Try local MaxMind database
    try:
        import geoip2.database
        from pathlib import Path
        db_paths = [
            Path.home() / ".netrecon" / "GeoLite2-City.mmdb",
            Path("/usr/share/GeoIP/GeoLite2-City.mmdb"),
        ]
        for db_path in db_paths:
            if db_path.exists():
                with geoip2.database.Reader(str(db_path)) as reader:
                    resp = reader.city(ip)
                    city    = resp.city.name or ""
                    country = resp.country.iso_code or ""
                    return f"{country},{city}".strip(",")
    except Exception:
        pass

    # 2. Fallback: ip-api.com (requires internet)
    try:
        import urllib.request, json
        url = f"http://ip-api.com/json/{ip}?fields=country,city,status"
        with urllib.request.urlopen(url, timeout=2) as r:
            data = json.loads(r.read())
        if data.get("status") == "success":
            return f"{data.get('country','')},{data.get('city','')}".strip(",")
    except Exception:
        pass

    return None

