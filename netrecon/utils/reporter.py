"""
NetRecon — Report Generator
Export scan results as JSON or formatted TXT files.
"""

import json
import os
from datetime import datetime
from netrecon.utils.console import console, print_success, print_info


def ensure_output_dir(output_dir: str = "./output"):
    """Create the output directory if it doesn't exist."""
    os.makedirs(output_dir, exist_ok=True)


def generate_filename(prefix: str, extension: str, output_dir: str = "./output") -> str:
    """Generate a timestamped filename for reports."""
    ensure_output_dir(output_dir)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(output_dir, f"{prefix}_{timestamp}.{extension}")


def save_json_report(data: dict | list, prefix: str = "report", output_dir: str = "./output") -> str:
    """Save scan results as a JSON file.

    Args:
        data: The data to save
        prefix: Filename prefix (e.g., 'arp_scan', 'port_scan')
        output_dir: Output directory path

    Returns:
        Path to the saved file
    """
    filepath = generate_filename(prefix, "json", output_dir)

    report = {
        "tool": "NetRecon v1.0.0",
        "timestamp": datetime.now().isoformat(),
        "type": prefix,
        "data": data,
    }

    with open(filepath, "w") as f:
        json.dump(report, f, indent=2, default=str)

    print_success(f"JSON report saved: {filepath}")
    return filepath


def save_txt_report(lines: list[str], prefix: str = "report", output_dir: str = "./output") -> str:
    """Save scan results as a formatted TXT file.

    Args:
        lines: List of text lines to write
        prefix: Filename prefix
        output_dir: Output directory path

    Returns:
        Path to the saved file
    """
    filepath = generate_filename(prefix, "txt", output_dir)

    header = [
        "=" * 60,
        f"  NetRecon v1.0.0 — {prefix.replace('_', ' ').title()} Report",
        f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 60,
        "",
    ]

    with open(filepath, "w") as f:
        f.write("\n".join(header + lines + ["\n" + "=" * 60]))

    print_success(f"TXT report saved: {filepath}")
    return filepath


def save_scan_results(results: list[dict], scan_type: str, fmt: str = "json", output_dir: str = "./output") -> str:
    """Save scan results in the specified format.

    Args:
        results: List of result dictionaries
        scan_type: Type of scan (e.g., 'arp_scan', 'port_scan')
        fmt: Output format ('json' or 'txt')
        output_dir: Output directory path

    Returns:
        Path to the saved file
    """
    if fmt == "json":
        return save_json_report(results, scan_type, output_dir)
    else:
        # Convert dicts to readable lines
        lines = []
        for i, result in enumerate(results, 1):
            lines.append(f"  [{i}]")
            for key, value in result.items():
                lines.append(f"    {key}: {value}")
            lines.append("")
        return save_txt_report(lines, scan_type, output_dir)
