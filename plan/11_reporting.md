# 📊 Module 11 — Reporting, Visualization & Export

> **Priority**: 🟢 LOW  
> **Depends on**: All previous modules  
> **Files**: `netrecon/utils/reporter.py` (extended), `netrecon/data/report_templates/`  
> **Commands**: `netrecon report`

---

## 📋 Checklist

### HTML Report Engine (`netrecon/utils/reporter.py`)
- [x] Jinja2 HTML template: `netrecon/data/report_templates/report.html`
- [x] Sections: Executive Summary, Hosts Discovered, Open Ports, Vulnerabilities, WiFi Networks, Credentials Found, Timeline
- [x] Color-coded severity: 🔴 Critical / 🟡 Warning / 🟢 Info
- [x] Embedded charts (Chart.js, offline-capable): `generate_timeline_html()` with bar chart + event log table
- [x] `netrecon report generate --session <id> --format html`
- [x] `netrecon report generate --format json` — machine-readable
- [x] `netrecon report generate --format csv` — spreadsheet export (hosts, ports, WiFi, creds, MITM flows, crack results)
- [x] `netrecon report generate --format pdf` — via `weasyprint`
- [x] Auto-open HTML report in browser after generation

### Session Aggregator
- [x] Merge results from multiple sub-modules into single report:
  - [x] ARP scan hosts
  - [x] Nmap port/service results
  - [x] Packet capture credentials (`packet_credentials`)
  - [x] WiFi networks + security scores
  - [x] MITM intercepted flows (`mitm_flows`)
  - [x] Crack results (`crack_results`)
  - [x] Portal credentials (`portal_credentials`)
  - [x] NTLMv2 hashes (`ntlmv2_hashes`)
- [x] Calculate overall "Network Security Score" (0–100, penalises captured credentials)

### Timeline View
- [x] Chronological log of all actions during a session
- [x] Each event: timestamp, module, action, result
- [x] Export as text log + HTML timeline visualization (`generate_timeline_html`)

### CLI Commands
- [x] `netrecon report list` — list all sessions with dates
- [x] `netrecon report generate <session-id>` — generate full report
- [x] `netrecon report generate --latest` — latest session
- [x] `netrecon report open <session-id>` — open in browser
- [x] `netrecon report export <session-id> --format csv` — export CSV/JSON/PDF/timeline
- [x] `netrecon report timeline <session-id>` — interactive Chart.js timeline
- [x] `netrecon report clean --older-than 30d` — purge old reports

---

## 🔧 Report Template Structure

```html
<!-- report.html (Jinja2) -->
<html>
<head><title>NetRecon Report — {{ session.id }}</title></head>
<body>
  <h1>🔐 Security Assessment Report</h1>
  <div class="summary">Score: {{ session.score }}/100</div>
  
  <h2>🖥 Discovered Hosts</h2>
  <table>{% for host in hosts %}...{% endfor %}</table>
  
  <h2>📡 WiFi Networks</h2>
  <table>{% for ap in wifi_aps %}...{% endfor %}</table>
  
  <h2>🔑 Credentials Found</h2>
  <table>{% for cred in credentials %}...{% endfor %}</table>
  
  <canvas id="portChart"></canvas>
  <script>/* Chart.js offline */</script>
</body>
</html>
```
