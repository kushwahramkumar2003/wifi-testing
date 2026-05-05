"""
NetRecon — PCAP Writer / Reader helper
Thin wrapper around Scapy wrpcap/rdpcap with human-readable metadata.
"""

from __future__ import annotations
from pathlib import Path
from typing import List


def save_pcap(packets: list, path: str) -> int:
    """Write a list of Scapy packets to a PCAP file.

    Args:
        packets: List of Scapy packet objects.
        path:    Destination file path (created/overwritten).

    Returns:
        Number of packets written.

    Example::

        save_pcap(captured_packets, "output/captures/session.pcap")
    """
    from scapy.all import wrpcap
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    wrpcap(path, packets)
    return len(packets)


def load_pcap(path: str) -> list:
    """Read packets from an existing PCAP file.

    Args:
        path: Path to a .pcap or .pcapng file.

    Returns:
        List of Scapy packet objects.

    Example::

        pkts = load_pcap("output/captures/session.pcap")
    """
    from scapy.all import rdpcap
    return list(rdpcap(path))


def pcap_summary(path: str) -> dict:
    """Return metadata about a PCAP file without parsing every packet.

    Args:
        path: Path to PCAP file.

    Returns:
        Dict with: path, size_bytes, size_human, exists.
    """
    p = Path(path)
    if not p.exists():
        return {"path": str(p), "exists": False, "size_bytes": 0, "size_human": "N/A"}
    size = p.stat().st_size
    if size > 1_048_576:
        human = f"{size/1_048_576:.1f} MB"
    elif size > 1024:
        human = f"{size/1024:.1f} KB"
    else:
        human = f"{size} B"
    return {"path": str(p), "exists": True, "size_bytes": size, "size_human": human}
