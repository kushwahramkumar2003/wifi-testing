"""
NetRecon — Protocol Parsers
Pure-Python, Scapy-based dissectors for HTTP, DNS, FTP, SMTP, Telnet,
ICMP, TLS SNI, DHCP, and NBNS/mDNS.  Each parser returns a dict or None.
"""

from __future__ import annotations
import base64
import re
from typing import Optional


# ── helpers ───────────────────────────────────────────────────────────────────

def _raw_payload(pkt) -> str:
    """Safely decode a Scapy Raw layer to a UTF-8 string."""
    try:
        from scapy.all import Raw
        if pkt.haslayer(Raw):
            return pkt[Raw].load.decode("utf-8", errors="ignore")
    except Exception:
        pass
    return ""


# ── HTTP ──────────────────────────────────────────────────────────────────────

def parse_http(pkt) -> Optional[dict]:
    """Extract HTTP request/response metadata + credentials.

    Detects:
    - Request line (method, path, host)
    - Authorization: Basic header → decoded username/password
    - Cookie header (truncated to 120 chars)
    - POST body (truncated to 200 chars)

    Returns dict with keys: method, host, path, user_agent, cookie,
    post_data, cred (optional {"user", "pass"}).
    """
    try:
        from scapy.all import TCP
        if not (pkt.haslayer(TCP) and pkt[TCP].dport in (80, 8080, 8000)):
            return None
    except Exception:
        return None

    payload = _raw_payload(pkt)
    if not payload or not payload.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
        return None

    lines = payload.split("\r\n")
    first = lines[0].split()
    result: dict = {
        "method":     first[0] if len(first) > 0 else "?",
        "path":       first[1] if len(first) > 1 else "/",
        "host":       "",
        "user_agent": "",
        "cookie":     "",
        "post_data":  "",
        "cred":       None,
    }

    headers: dict[str, str] = {}
    body_start = payload.find("\r\n\r\n")
    header_block = payload[:body_start] if body_start != -1 else payload
    for line in header_block.split("\r\n")[1:]:
        if ": " in line:
            k, v = line.split(": ", 1)
            headers[k.lower()] = v

    result["host"]       = headers.get("host", "")
    result["user_agent"] = headers.get("user-agent", "")[:80]
    result["cookie"]     = headers.get("cookie", "")[:120]

    if body_start != -1:
        result["post_data"] = payload[body_start + 4 : body_start + 204]

    # Basic Auth
    auth = headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:]).decode("utf-8", errors="ignore")
            if ":" in decoded:
                u, p = decoded.split(":", 1)
                result["cred"] = {"user": u, "pass": p}
        except Exception:
            pass

    return result


def summarise_http(info: dict) -> str:
    """One-line summary for the live table Info column."""
    s = f"{info['method']} {info['host']}{info['path']}"
    if info.get("cred"):
        s += f" [CRED: {info['cred']['user']}]"
    return s[:80]


# ── DNS ───────────────────────────────────────────────────────────────────────

def parse_dns(pkt) -> Optional[dict]:
    """Extract DNS query/response information.

    Returns dict: qname, qtype, is_response, answers (list of IPs/names).
    """
    try:
        from scapy.all import DNS, DNSQR, DNSRR
        if not pkt.haslayer(DNS):
            return None
        dns = pkt[DNS]
        qname = dns.qd.qname.decode("utf-8", errors="ignore").rstrip(".") if dns.qd else ""
        qtype_map = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 2: "NS"}
        qtype = qtype_map.get(dns.qd.qtype, str(dns.qd.qtype)) if dns.qd else "?"
        answers = []
        an = dns.an
        while an and an.type in (1, 28, 5):  # A, AAAA, CNAME
            answers.append(getattr(an, "rdata", str(an)))
            an = an.payload if hasattr(an, "payload") else None
        return {
            "qname":       qname,
            "qtype":       qtype,
            "is_response": bool(dns.qr),
            "answers":     [str(a) for a in answers],
            "id":          dns.id,
        }
    except Exception:
        return None


def summarise_dns(info: dict) -> str:
    arrow = "←" if info["is_response"] else "→"
    ans = ",".join(info["answers"][:2]) or ""
    return f"{info['qtype']} {arrow} {info['qname']}" + (f" = {ans}" if ans else "")


# ── FTP ───────────────────────────────────────────────────────────────────────

def parse_ftp(pkt) -> Optional[dict]:
    """Extract FTP USER and PASS commands.

    Returns dict: command ("USER"/"PASS"), value, and optionally cred.
    """
    try:
        from scapy.all import TCP
        if not pkt.haslayer(TCP):
            return None
        port = pkt[TCP].dport
        if port != 21:
            return None
    except Exception:
        return None

    payload = _raw_payload(pkt).strip()
    if not payload:
        return None

    upper = payload.upper()
    if upper.startswith("USER "):
        return {"command": "USER", "value": payload[5:].strip(), "cred": None}
    if upper.startswith("PASS "):
        return {"command": "PASS", "value": payload[5:].strip(), "cred": None}
    return None


# ── SMTP ──────────────────────────────────────────────────────────────────────

def parse_smtp(pkt) -> Optional[dict]:
    """Detect SMTP AUTH credentials and envelope info.

    Returns dict: command, value, cred (if AUTH decoded).
    """
    try:
        from scapy.all import TCP
        if not pkt.haslayer(TCP):
            return None
        if pkt[TCP].dport not in (25, 587, 465):
            return None
    except Exception:
        return None

    payload = _raw_payload(pkt).strip()
    if not payload:
        return None

    upper = payload.upper()
    result: dict = {"command": "", "value": payload[:120], "cred": None}

    if upper.startswith("AUTH LOGIN"):
        result["command"] = "AUTH"
    elif upper.startswith("MAIL FROM"):
        result["command"] = "FROM"
        m = re.search(r"<(.+?)>", payload)
        result["value"] = m.group(1) if m else payload
    elif upper.startswith("RCPT TO"):
        result["command"] = "TO"
        m = re.search(r"<(.+?)>", payload)
        result["value"] = m.group(1) if m else payload
    else:
        # Attempt base64 decode (AUTH LOGIN sends user/pass as separate b64 lines)
        try:
            decoded = base64.b64decode(payload).decode("utf-8", errors="ignore")
            if decoded and decoded.isprintable():
                result["command"] = "AUTH_DATA"
                result["value"] = decoded
        except Exception:
            return None

    return result if result["command"] else None


# ── Telnet ────────────────────────────────────────────────────────────────────

def parse_telnet(pkt) -> Optional[dict]:
    """Capture Telnet keystrokes (character-by-character).

    Returns dict: data (decoded string, may be single char).
    """
    try:
        from scapy.all import TCP
        if not pkt.haslayer(TCP):
            return None
        if pkt[TCP].dport != 23 and pkt[TCP].sport != 23:
            return None
    except Exception:
        return None

    payload = _raw_payload(pkt)
    # Strip Telnet IAC sequences (0xFF-prefixed control bytes)
    cleaned = re.sub(r"[\xff][\xfb-\xfe].", "", payload, flags=re.DOTALL)
    cleaned = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\xff]", "", cleaned)
    if cleaned.strip():
        return {"data": cleaned}
    return None


# ── ICMP ──────────────────────────────────────────────────────────────────────

def parse_icmp(pkt) -> Optional[dict]:
    """Detect ICMP type/code for sweep and tunnelling detection.

    Returns dict: type_name, code, payload_size.
    """
    try:
        from scapy.all import ICMP
        if not pkt.haslayer(ICMP):
            return None
        icmp = pkt[ICMP]
        type_map = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request",
                    11: "TTL Exceeded", 5: "Redirect"}
        type_name = type_map.get(icmp.type, f"Type {icmp.type}")
        payload_size = len(_raw_payload(pkt))
        return {"type_name": type_name, "code": icmp.code, "payload_size": payload_size}
    except Exception:
        return None


# ── TLS SNI ───────────────────────────────────────────────────────────────────

def parse_tls_sni(pkt) -> Optional[dict]:
    """Extract the SNI hostname from a TLS Client Hello.

    Returns dict: sni (hostname string).
    """
    try:
        from scapy.all import TCP, Raw
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return None
        if pkt[TCP].dport not in (443, 8443, 8080):
            return None
        raw = pkt[Raw].load
        # TLS handshake: content_type=22, version=0x0301+, handshake_type=1
        if len(raw) < 6 or raw[0] != 0x16 or raw[5] != 0x01:
            return None
        # Walk the extensions to find SNI (type=0x0000)
        data = raw
        idx = 43
        if idx + 1 >= len(data):
            return None
        session_len = data[idx]
        idx += 1 + session_len
        if idx + 2 >= len(data):
            return None
        cs_len = int.from_bytes(data[idx:idx+2], "big")
        idx += 2 + cs_len
        if idx + 1 >= len(data):
            return None
        cm_len = data[idx]
        idx += 1 + cm_len
        if idx + 2 >= len(data):
            return None
        ext_len = int.from_bytes(data[idx:idx+2], "big")
        idx += 2
        end = idx + ext_len
        while idx + 4 <= end:
            ext_type = int.from_bytes(data[idx:idx+2], "big")
            ext_data_len = int.from_bytes(data[idx+2:idx+4], "big")
            idx += 4
            if ext_type == 0x0000 and idx + ext_data_len <= len(data):
                # SNI list: 2-byte list_len, 1-byte name_type, 2-byte name_len, name
                name_len = int.from_bytes(data[idx+3:idx+5], "big")
                sni = data[idx+5:idx+5+name_len].decode("utf-8", errors="ignore")
                return {"sni": sni}
            idx += ext_data_len
    except Exception:
        pass
    return None


# ── DHCP ──────────────────────────────────────────────────────────────────────

def parse_dhcp(pkt) -> Optional[dict]:
    """Extract DHCP option fields: hostname, requested IP, message type.

    Returns dict: msg_type, hostname, requested_ip, client_mac.
    """
    try:
        from scapy.all import DHCP, BOOTP
        if not pkt.haslayer(DHCP):
            return None
        dhcp_opts = {k: v for k, v in pkt[DHCP].options if isinstance(k, str)}
        bootp = pkt[BOOTP]
        msg_types = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 5: "ACK", 6: "NAK"}
        return {
            "msg_type":    msg_types.get(dhcp_opts.get("message-type", 0), "OTHER"),
            "hostname":    dhcp_opts.get("hostname", b"").decode("utf-8", errors="ignore"),
            "requested_ip": dhcp_opts.get("requested_addr", ""),
            "client_mac":  bootp.chaddr.hex(":")[0:17].upper() if bootp.chaddr else "",
        }
    except Exception:
        return None


# ── NBNS / mDNS ───────────────────────────────────────────────────────────────

def parse_nbns(pkt) -> Optional[dict]:
    """Detect NetBIOS Name Service queries (port 137) and mDNS (port 5353).

    Returns dict: protocol ("NBNS"/"mDNS"), name.
    """
    try:
        from scapy.all import UDP, DNS
        if not pkt.haslayer(UDP):
            return None
        sport, dport = pkt["UDP"].sport, pkt["UDP"].dport
        if dport == 5353 and pkt.haslayer(DNS):
            dns = pkt["DNS"]
            if dns.qd:
                name = dns.qd.qname.decode("utf-8", errors="ignore").rstrip(".")
                return {"protocol": "mDNS", "name": name}
        if dport == 137:
            payload = _raw_payload(pkt)
            if payload:
                return {"protocol": "NBNS", "name": payload[13:45].strip()}
    except Exception:
        pass
    return None


# ── Passive OS Fingerprinting ─────────────────────────────────────────────────

# Signature format: (ttl_range, window_size_min, window_size_max) → OS label
_OS_SIGNATURES = [
    ((60, 64),  29000, 29500, "Linux"),
    ((60, 64),  65535, 65535, "macOS / iOS"),
    ((60, 64),  14600, 65535, "Linux / Android"),
    ((120, 128), 8192, 65535, "Windows"),
    ((120, 128), 65535, 65535, "Windows 10/11"),
    ((250, 255), 4096, 65535, "Cisco IOS / Network Device"),
]

def fingerprint_os(pkt) -> Optional[str]:
    """Guess the OS from TCP SYN TTL and window size.

    Returns a label string like ``"Windows 10/11"`` or ``None``.
    """
    try:
        from scapy.all import IP, TCP
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return None
        if pkt[TCP].flags != 0x02:   # SYN only
            return None
        ttl  = pkt[IP].ttl
        win  = pkt[TCP].window
        for (tlo, thi), wlo, whi, label in _OS_SIGNATURES:
            if tlo <= ttl <= thi and wlo <= win <= whi:
                return label
    except Exception:
        pass
    return None
