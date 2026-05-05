# 📊 Module 11 — Reporting, Visualization & Export

> **Priority**: 🟢 LOW  
> **Depends on**: All previous modules  
> **Files**: `netrecon/utils/reporter.py` (extended), `netrecon/data/report_templates/`  
> **Commands**: `netrecon report`

---

## 📋 Checklist

### HTML Report Engine (`netrecon/utils/reporter.py`)
- [x] Jinja2 HTML template: `netrecon/data/report_templates/report.html`
- [/] Sections: Executive Summary, Hosts Discovered, Open Ports, Vulnerabilities, WiFi Networks, Credentials Found, Timeline
- [x] Color-coded severity: 🔴 Critical / 🟡 Warning / 🟢 Info
- [ ] Embedded charts (Chart.js, offline): port distribution, protocol pie, timeline
- [ ] `netrecon report generate --session <id> --format html`
- [x] `netrecon report generate --format json` — machine-readable
- [x] `netrecon report generate --format csv` — spreadsheet export
- [ ] `netrecon report generate --format pdf` — via `weasyprint`
- [x] Auto-open HTML report in browser after generation

### Session Aggregator
- [/] Merge results from multiple sub-modules into single report:
  - [x] ARP scan hosts
  - [x] Nmap port/service results
  - [ ] Packet capture credentials
  - [x] WiFi networks + security scores
  - [ ] MITM intercepted flows
  - [ ] Crack results
- [x] Calculate overall "Network Security Score" (0-100)

### Timeline View
- [x] Chronological log of all actions during a session
- [x] Each event: timestamp, module, action, result
- [ ] Export as text log + HTML timeline visualization

### CLI Commands
- [x] `netrecon report list` — list all sessions with dates
- [x] `netrecon report generate <session-id>` — generate full report
- [x] `netrecon report generate --latest` — latest session
- [x] `netrecon report open <session-id>` — open in browser
- [ ] `netrecon report export <session-id> --format csv`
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
