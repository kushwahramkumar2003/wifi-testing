"""
NetRecon reporting utilities.
"""

from __future__ import annotations

import csv
import json
import os
import webbrowser
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from netrecon import __version__
from netrecon.config_manager import config_manager
from netrecon.utils.console import console, print_info, print_success, print_warning


def ensure_output_dir(output_dir: str = "output") -> Path:
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def generate_filename(prefix: str, extension: str, output_dir: str = "output") -> str:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return str(ensure_output_dir(output_dir) / f"{prefix}_{timestamp}.{extension}")


def save_json_report(data: dict | list, prefix: str = "report", output_dir: str = "output") -> str:
    filepath = generate_filename(prefix, "json", output_dir)
    report = {
        "tool": f"NetRecon v{__version__}",
        "timestamp": datetime.now().isoformat(),
        "type": prefix,
        "data": data,
    }
    with open(filepath, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, default=str)
    print_success(f"JSON report saved: {filepath}")
    return filepath


def save_txt_report(lines: list[str], prefix: str = "report", output_dir: str = "output") -> str:
    filepath = generate_filename(prefix, "txt", output_dir)
    header = [
        "=" * 60,
        f"  NetRecon v{__version__} - {prefix.replace('_', ' ').title()} Report",
        f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 60,
        "",
    ]
    with open(filepath, "w", encoding="utf-8") as handle:
        handle.write("\n".join(header + lines + ["\n" + "=" * 60]))
    print_success(f"TXT report saved: {filepath}")
    return filepath


def save_scan_results(results: list[dict], scan_type: str, fmt: str = "json", output_dir: str = "output") -> str:
    if fmt == "json":
        return save_json_report(results, scan_type, output_dir)
    lines = []
    for index, result in enumerate(results, 1):
        lines.append(f"  [{index}]")
        for key, value in result.items():
            lines.append(f"    {key}: {value}")
        lines.append("")
    return save_txt_report(lines, scan_type, output_dir)


def _session_dir() -> Path:
    output_dir = config_manager.get()["output_dir"]
    return Path(output_dir) / "sessions"


def _report_dir() -> Path:
    output_dir = config_manager.get()["output_dir"]
    return ensure_output_dir(str(Path(output_dir) / "reports"))


def list_sessions() -> list[dict[str, Any]]:
    sessions = []
    directory = _session_dir()
    if not directory.exists():
        return sessions
    for path in sorted(directory.glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
        data = json.loads(path.read_text(encoding="utf-8"))
        data["_path"] = str(path)
        sessions.append(data)
    return sessions


def load_session(session_id: str | None = None, latest: bool = False) -> dict[str, Any] | None:
    sessions = list_sessions()
    if latest:
        return sessions[0] if sessions else None
    for session in sessions:
        if session.get("session_id") == session_id:
            return session
    return None


def merge_sessions(session_ids: list[str], merged_session_id: str | None = None,
                   attack_type: str = "assessment_bundle") -> dict[str, Any]:
    """Merge multiple saved sessions into one aggregate session payload."""
    loaded = []
    for session_id in session_ids:
        session = load_session(session_id=session_id)
        if not session:
            raise FileNotFoundError(f"Session not found: {session_id}")
        loaded.append(session)
    if not loaded:
        raise ValueError("At least one session id is required")

    merged_results: dict[str, Any] = {}
    merged_events: list[dict[str, Any]] = []
    merged_output_files: list[str] = []
    interfaces = []
    targets = []

    for session in loaded:
        results = session.get("results", {}) or {}
        for key, value in results.items():
            if isinstance(value, list):
                merged_results.setdefault(key, [])
                merged_results[key].extend(value)
            elif isinstance(value, dict):
                merged_results.setdefault(key, {})
                merged_results[key].update(value)
            else:
                merged_results[key] = value
        # Aggregate extra artefact categories
        for cat in ("packet_credentials", "mitm_flows", "crack_results",
                    "portal_credentials", "ntlmv2_hashes"):
            items = session.get(cat, []) or results.get(cat, [])
            if items:
                merged_results.setdefault(cat, [])
                merged_results[cat].extend(items)
        merged_events.extend(session.get("events", []) or [])
        merged_output_files.extend(session.get("output_files", []) or [])
        if session.get("interface"):
            interfaces.append(session["interface"])
        if session.get("target_ip"):
            targets.append(session["target_ip"])

    merged = {
        "session_id": merged_session_id or f"assessment-{int(datetime.now().timestamp())}",
        "attack_type": attack_type,
        "interface": interfaces[0] if interfaces else None,
        "target_ip": ", ".join(dict.fromkeys(targets)) if targets else None,
        "target_mac": None,
        "status": "completed",
        "started_at": min((item.get("started_at") or datetime.now().isoformat()) for item in loaded),
        "finished_at": max((item.get("finished_at") or datetime.now().isoformat()) for item in loaded),
        "results": _dedupe_merged_results(merged_results),
        "output_files": list(dict.fromkeys(merged_output_files)),
        "events": sorted(merged_events, key=lambda item: item.get("timestamp", "")),
        "source_sessions": session_ids,
    }
    return merged


def save_session_payload(session_payload: dict[str, Any]) -> str:
    """Persist an arbitrary session payload into the session store directory."""
    session_dir = _session_dir()
    session_dir.mkdir(parents=True, exist_ok=True)
    path = session_dir / f"{session_payload['session_id']}.json"
    path.write_text(json.dumps(session_payload, indent=2), encoding="utf-8")
    return str(path)


def record_to_session_summary(session: dict[str, Any]) -> dict[str, Any]:
    results = session.get("results", {}) or {}
    hosts        = results.get("discovered_hosts", []) or results.get("hosts", []) or []
    ports        = results.get("open_ports", []) or results.get("ports", []) or []
    wifi         = results.get("wifi_networks", []) or results.get("networks", []) or []
    banners      = results.get("service_banners", []) or []
    wifi_analysis= results.get("wifi_channel_analysis", {}) or {}
    nmap_results = results.get("nmap_results", []) or []
    topology     = results.get("topology", {}) or {}
    # New aggregated categories
    pkt_creds    = results.get("packet_credentials", []) or session.get("packet_credentials", []) or []
    mitm_flows   = results.get("mitm_flows", []) or session.get("mitm_flows", []) or []
    crack_results= results.get("crack_results", []) or session.get("crack_results", []) or []
    portal_creds = results.get("portal_credentials", []) or session.get("portal_credentials", []) or []
    ntlm_hashes  = results.get("ntlmv2_hashes", []) or session.get("ntlmv2_hashes", []) or []
    all_creds    = pkt_creds + portal_creds + ntlm_hashes

    findings = _build_findings(
        session, hosts, ports, wifi, banners, wifi_analysis,
        nmap_results, topology, all_creds, mitm_flows, crack_results,
    )
    score = _compute_security_score(hosts, ports, wifi, findings, all_creds)
    return {
        "session_id":   session.get("session_id"),
        "attack_type":  session.get("attack_type"),
        "status":       session.get("status"),
        "interface":    session.get("interface"),
        "target_ip":    session.get("target_ip"),
        "target_mac":   session.get("target_mac"),
        "started_at":   session.get("started_at"),
        "finished_at":  session.get("finished_at"),
        "output_files": session.get("output_files", []),
        "timeline":     session.get("events", []),
        "results": {
            "discovered_hosts":     hosts,
            "open_ports":           ports,
            "wifi_networks":        wifi,
            "service_banners":      banners,
            "wifi_channel_analysis":wifi_analysis,
            "nmap_results":         nmap_results,
            "topology":             topology,
            "packet_credentials":   pkt_creds,
            "mitm_flows":           mitm_flows,
            "crack_results":        crack_results,
            "portal_credentials":   portal_creds,
            "ntlmv2_hashes":        ntlm_hashes,
        },
        "summary": {
            "host_count":   len(hosts),
            "port_count":   len(ports),
            "wifi_count":   len(wifi),
            "banner_count": len(banners),
            "nmap_count":   len(nmap_results),
            "cred_count":   len(all_creds),
            "mitm_count":   len(mitm_flows),
            "crack_count":  len(crack_results),
        },
        "findings":  findings,
        "score":     score,
    }


def _compute_security_score(hosts: list[dict], ports: list[dict], wifi: list[dict],
                            findings: list[dict], credentials: list[dict] | None = None) -> int:
    score = 100
    score -= min(20, max(0, len(hosts) - 3) * 2)
    score -= min(30, len(ports) * 3)
    weak_wifi = sum(
        1 for ap in wifi
        if "open" in str(ap.get("encryption", "")).lower()
        or "wep"  in str(ap.get("encryption", "")).lower()
    )
    score -= min(30, weak_wifi * 10)
    # Penalise captured credentials heavily
    score -= min(30, len(credentials or []) * 5)
    critical = sum(1 for item in findings if item["severity"] == "critical")
    warning  = sum(1 for item in findings if item["severity"] == "warning")
    score -= critical * 10
    score -= warning  * 4
    return max(0, min(100, score))


def _build_findings(session: dict[str, Any], hosts: list[dict], ports: list[dict], wifi: list[dict],
                    banners: list[dict], wifi_analysis: dict, nmap_results: list[dict],
                    topology: dict, credentials: list[dict] | None = None,
                    mitm_flows: list[dict] | None = None,
                    crack_results: list[dict] | None = None) -> list[dict]:
    findings = []
    if len(hosts) > 10:
        findings.append({"severity": "warning", "message": f"High host count observed on local segment: {len(hosts)}"})
    if any(port.get("port") in {22, 23, 80, 445, 3389} for port in ports):
        findings.append({"severity": "warning", "message": "Common management or legacy service ports are exposed."})
    for ap in wifi:
        enc = str(ap.get("encryption", "")).lower()
        ssid = ap.get("essid") or "<hidden>"
        if "open" in enc or not enc.strip():
            findings.append({"severity": "critical", "message": f"WiFi network '{ssid}' appears open."})
        elif "wep" in enc:
            findings.append({"severity": "critical", "message": f"WiFi network '{ssid}' uses WEP."})
        elif "wpa" in enc and "wpa3" not in enc:
            findings.append({"severity": "info", "message": f"WiFi network '{ssid}' does not advertise WPA3."})
    for banner in banners:
        if banner.get("port") in {23, 21}:
            findings.append({"severity": "warning", "message": f"Legacy service banner exposed on port {banner['port']} ({banner.get('service', 'unknown')})."})
    for item in nmap_results:
        service = str(item.get("service", "")).lower()
        if service in {"telnet", "ftp"}:
            findings.append({"severity": "warning", "message": f"Nmap identified legacy service '{service}' on port {item.get('port')}."})
    overlap = wifi_analysis.get("overlap_channels", {})
    if overlap:
        noisy = ", ".join(str(channel) for channel in sorted(overlap))
        findings.append({"severity": "warning", "message": f"Overlapping 2.4 GHz channels detected: {noisy}."})
    if topology.get("nat_boundary"):
        findings.append({"severity": "info", "message": "A private-to-public route transition was detected."})
    # Credential findings
    if credentials:
        findings.append({"severity": "critical",
                         "message": f"{len(credentials)} credential(s) captured (packet sniff / portal / NTLM)."})
    if mitm_flows:
        findings.append({"severity": "warning",
                         "message": f"{len(mitm_flows)} HTTP/HTTPS flow(s) intercepted via MITM."})
    if crack_results:
        cracked = [c for c in crack_results if c.get("password")]
        if cracked:
            findings.append({"severity": "critical",
                             "message": f"{len(cracked)} WiFi/hash password(s) cracked."})
    if not findings:
        findings.append({"severity": "info",
                         "message": f"No high-severity findings for session '{session.get('session_id')}'."})
    return findings


def _render_html(report: dict[str, Any]) -> str:
    template_path = Path(__file__).resolve().parent.parent / "data" / "report_templates" / "report.html"
    try:
        from jinja2 import Template
        template = Template(template_path.read_text(encoding="utf-8"))
        return template.render(report=report)
    except Exception:
        rows = "".join(f"<li>{item['message']}</li>" for item in report["findings"])
        return (
            f"<html><body><h1>NetRecon Report {report['session_id']}</h1>"
            f"<p>Score: {report['score']}/100</p><ul>{rows}</ul></body></html>"
        )


def generate_session_report(session_id: str | None = None, latest: bool = False,
                            fmt: str = "html", auto_open: bool = False) -> str:
    session = load_session(session_id=session_id, latest=latest)
    if not session:
        raise FileNotFoundError("No matching session found")
    report = record_to_session_summary(session)
    report_dir = _report_dir()
    stem = f"session_{report['session_id']}"

    if fmt == "json":
        path = report_dir / f"{stem}.json"
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    elif fmt == "csv":
        path = report_dir / f"{stem}.csv"
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["section", "field", "value"])
            for key, value in report["summary"].items():
                writer.writerow(["summary", key, value])
            for finding in report["findings"]:
                writer.writerow(["finding", finding["severity"], finding["message"]])
            for host in report["results"]["discovered_hosts"]:
                writer.writerow(["host", host.get("ip", ""), host.get("mac", "")])
            for port in report["results"]["open_ports"]:
                writer.writerow(["port", port.get("port", ""), port.get("service", "")])
            for ap in report["results"]["wifi_networks"]:
                writer.writerow(["wifi", ap.get("essid", ""), ap.get("encryption", "")])
            # New categories
            for cred in report["results"].get("packet_credentials", []):
                writer.writerow(["pkt_cred", cred.get("username",""), cred.get("password","")])
            for flow in report["results"].get("mitm_flows", []):
                writer.writerow(["mitm_flow", flow.get("url",""), flow.get("method","")])
            for crack in report["results"].get("crack_results", []):
                writer.writerow(["crack", crack.get("target",""), crack.get("password","")])
    elif fmt == "pdf":
        html = _render_html(report)
        path = report_dir / f"{stem}.pdf"
        try:
            from weasyprint import HTML
            HTML(string=html).write_pdf(path)
        except Exception as exc:
            raise RuntimeError(f"PDF generation unavailable: {exc}") from exc
    else:
        path = report_dir / f"{stem}.html"
        path.write_text(_render_html(report), encoding="utf-8")

    print_success(f"{fmt.upper()} report saved: {path}")
    if auto_open and fmt in ("html", "timeline"):
        open_report_path(str(path))
    return str(path)


def generate_timeline_html(report: dict[str, Any], output_path: str) -> str:
    """Export the session timeline as a standalone Chart.js HTML file.

    Produces a dark-themed interactive timeline chart showing all session
    events plotted by time with module/action labels.  No internet required
    (Chart.js is inlined from CDN only if available, fallback to table).

    Args:
        report:      Session summary dict (from ``record_to_session_summary``).
        output_path: Output HTML file path.

    Returns:
        Path to the written file.
    """
    events = report.get("timeline", [])
    session_id = report.get("session_id", "unknown")

    # Build data for Chart.js scatter/bar chart
    labels = []
    points = []
    colours = []
    _sev_col = {"critical": "#ef4444", "warning": "#f59e0b", "info": "#22d3ee"}

    for i, ev in enumerate(events):
        ts   = ev.get("timestamp", ev.get("time", str(i)))
        mod  = ev.get("module", ev.get("action", "event"))
        sev  = ev.get("severity", "info")
        labels.append(f"{ts} | {mod}")
        points.append(i)
        colours.append(_sev_col.get(sev, "#22d3ee"))

    import json as _json
    labels_js  = _json.dumps(labels)
    points_js  = _json.dumps(points)
    colours_js = _json.dumps(colours)

    rows_html = ""
    for ev in events:
        ts  = ev.get("timestamp", ev.get("time", ""))
        mod = ev.get("module",    ev.get("action", ""))
        act = ev.get("action",    ev.get("result", ""))
        sev = ev.get("severity", "info")
        col = _sev_col.get(sev, "#22d3ee")
        rows_html += (
            f'<tr><td style="color:#aaa">{ts}</td>'
            f'<td style="color:{col}">{mod}</td>'
            f'<td style="color:#e2e8f0">{act}</td></tr>\n'
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>NetRecon Timeline — {session_id}</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js"></script>
  <style>
    body{{background:#0f172a;color:#e2e8f0;font-family:'Segoe UI',monospace;padding:24px}}
    h1{{color:#38bdf8;margin-bottom:4px}} h2{{color:#94a3b8;font-size:.9em;margin-bottom:24px}}
    canvas{{max-height:220px;margin-bottom:32px}}
    table{{width:100%;border-collapse:collapse;font-size:.82em}}
    th{{background:#1e293b;color:#94a3b8;padding:6px 10px;text-align:left}}
    td{{padding:5px 10px;border-bottom:1px solid #1e293b}}
    tr:hover td{{background:#1e293b44}}
  </style>
</head>
<body>
<h1>🕐 Session Timeline</h1>
<h2>Session: {session_id} &nbsp;|&nbsp; {len(events)} events</h2>
<canvas id="timelineChart"></canvas>
<script>
new Chart(document.getElementById('timelineChart'), {{
  type: 'bar',
  data: {{
    labels: {labels_js},
    datasets: [{{
      label: 'Events',
      data: {points_js},
      backgroundColor: {colours_js},
      borderWidth: 0,
    }}]
  }},
  options: {{
    indexAxis: 'y',
    plugins: {{ legend: {{ display: false }},
               tooltip: {{ callbacks: {{ label: ctx => 'Event #' + ctx.dataIndex }} }} }},
    scales: {{ x: {{ display: false }}, y: {{ ticks: {{ color: '#94a3b8', font: {{ size: 10 }} }} }} }},
    maintainAspectRatio: false,
  }}
}});
</script>
<h2 style="color:#38bdf8;margin-top:0">Event Log</h2>
<table><thead><tr><th>Time</th><th>Module</th><th>Action / Result</th></tr></thead>
<tbody>{rows_html}</tbody></table>
</body></html>"""

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(html, encoding="utf-8")
    return output_path


def open_report_path(path: str) -> None:
    uri = Path(path).resolve().as_uri()
    try:
        webbrowser.open(uri)
        print_info(f"Opened report: {path}")
    except Exception as exc:
        print_warning(f"Could not open browser automatically: {exc}")


def clean_reports(older_than_days: int) -> int:
    threshold = datetime.now() - timedelta(days=older_than_days)
    removed = 0
    for directory in (_report_dir(), _session_dir()):
        if not directory.exists():
            continue
        for path in directory.glob("*"):
            if datetime.fromtimestamp(path.stat().st_mtime) < threshold:
                path.unlink(missing_ok=True)
                removed += 1
    return removed


def _dedupe_merged_results(results: dict[str, Any]) -> dict[str, Any]:
    deduped: dict[str, Any] = {}
    for key, value in results.items():
        if isinstance(value, list):
            seen = set()
            merged_list = []
            for item in value:
                marker = json.dumps(item, sort_keys=True, default=str)
                if marker in seen:
                    continue
                seen.add(marker)
                merged_list.append(item)
            deduped[key] = merged_list
        else:
            deduped[key] = value
    return deduped
