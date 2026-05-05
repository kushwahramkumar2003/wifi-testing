"""
NetRecon — IP Forwarding & iptables NAT Manager
Controls /proc/sys/net/ipv4/ip_forward and iptables PREROUTING redirects
needed for transparent MITM proxying.
"""

from __future__ import annotations
import atexit
import subprocess
from pathlib import Path

_IP_FORWARD_PATH = Path("/proc/sys/net/ipv4/ip_forward")
_ADDED_RULES: list[tuple[str, str]] = []   # (src_port, dst_port)
_FORWARD_WAS_ENABLED: bool | None = None


# ── IP forwarding ─────────────────────────────────────────────────────────────

def _read_ip_forward() -> bool:
    try:
        return _IP_FORWARD_PATH.read_text().strip() == "1"
    except Exception:
        return False


def enable_ip_forward() -> None:
    """Enable kernel IP forwarding (required for MITM routing).

    The original value is saved and restored automatically on program exit.
    """
    global _FORWARD_WAS_ENABLED
    _FORWARD_WAS_ENABLED = _read_ip_forward()
    try:
        _IP_FORWARD_PATH.write_text("1")
    except PermissionError:
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"],
                       capture_output=True, check=True)
    atexit.register(disable_ip_forward)


def disable_ip_forward() -> None:
    """Restore IP forwarding to its original state (0 if it was off before)."""
    global _FORWARD_WAS_ENABLED
    value = "1" if _FORWARD_WAS_ENABLED else "0"
    try:
        _IP_FORWARD_PATH.write_text(value)
    except Exception:
        subprocess.run(["sysctl", "-w", f"net.ipv4.ip_forward={value}"],
                       capture_output=True)
    _FORWARD_WAS_ENABLED = None


def is_ip_forward_enabled() -> bool:
    """Return True if IP forwarding is currently active."""
    return _read_ip_forward()


# ── iptables NAT redirects ────────────────────────────────────────────────────

def add_iptables_redirect(src_port: int, dst_port: int) -> bool:
    """Add a PREROUTING REDIRECT rule to intercept traffic on src_port.

    Redirects incoming TCP packets on ``src_port`` to ``dst_port`` on the
    local machine (typically mitmproxy).

    Args:
        src_port: Port to intercept (e.g. 80 for HTTP).
        dst_port: Local port to redirect to (e.g. 8080 for mitmproxy).

    Returns:
        True if rule was added successfully.

    Example::

        add_iptables_redirect(80,  8080)   # HTTP  → mitmproxy
        add_iptables_redirect(443, 8443)   # HTTPS → mitmproxy TLS
    """
    cmd = [
        "iptables", "-t", "nat", "-A", "PREROUTING",
        "-p", "tcp", "--dport", str(src_port),
        "-j", "REDIRECT", "--to-port", str(dst_port),
    ]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode == 0:
        _ADDED_RULES.append((str(src_port), str(dst_port)))
        atexit.register(flush_iptables_nat)
    return r.returncode == 0


def flush_iptables_nat() -> None:
    """Remove all PREROUTING REDIRECT rules added by NetRecon.

    Called automatically on exit when any redirect was active.
    """
    for src_port, dst_port in list(_ADDED_RULES):
        subprocess.run([
            "iptables", "-t", "nat", "-D", "PREROUTING",
            "-p", "tcp", "--dport", src_port,
            "-j", "REDIRECT", "--to-port", dst_port,
        ], capture_output=True)
    _ADDED_RULES.clear()


def get_nat_rules() -> list[dict]:
    """Return a list of active PREROUTING REDIRECT rules added by NetRecon."""
    return [{"src_port": s, "dst_port": d} for s, d in _ADDED_RULES]
