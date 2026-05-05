"""
NetRecon — Plugins & Profiles CLI (Module 13)
  netrecon plugins list|check|info|install
  netrecon profile  list|run|create
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Optional

import typer
from typing_extensions import Annotated

from netrecon.utils.console import (
    console, print_section, print_info, print_success,
    print_warning, print_error, make_table,
)

plugins_app = typer.Typer(name="plugins", help="🔌 Plugin management", no_args_is_help=True)
profile_app = typer.Typer(name="profile", help="📋 Attack profile runner", no_args_is_help=True)

_PROFILE_DIR = Path(__file__).resolve().parent.parent / "profiles"


# ══════════════════════════════════════════════════════════════════════
# PLUGINS
# ══════════════════════════════════════════════════════════════════════

@plugins_app.command("list")
def plugins_list():
    """List all available built-in and community modules."""
    print_section("Plugin / Module Registry")
    from netrecon.registry import registry
    registry.discover()
    registry.load_community_plugins()
    manifests = registry.list_manifests()

    if not manifests:
        print_warning("No manifests found. Modules may be using legacy MODULE_INFO.")
        mods = registry.list_modules()
        t = make_table("Modules", [("Name","key"),("Category","accent"),("Root","muted"),("Deps","value")])
        for m in mods:
            t.add_row(m.name, m.category, "✓" if m.required_root else "—",
                      ", ".join(m.dependencies) or "none")
        console.print(t)
        return

    t = make_table("Modules & Plugins",
                   [("Name","key"),("Category","accent"),("Version","muted"),
                    ("Source","value"),("Deps OK","muted")])
    for m in manifests:
        ok = "✅" if m.all_deps_ok() else "❌"
        t.add_row(m.name, m.category, m.version, m.source, ok)
    console.print(t)
    console.print(f"\n[dim]{len(manifests)} module(s) registered.[/dim]")


@plugins_app.command("info")
def plugins_info(name: Annotated[str, typer.Argument(help="Module name")]):
    """Show detailed manifest info for a module."""
    print_section(f"Plugin Info: {name}")
    from netrecon.registry import registry
    registry.discover()
    registry.load_community_plugins()
    m = registry.get_manifest(name)
    if not m:
        print_error(f"Module '{name}' not found."); raise typer.Exit(1)

    t = make_table(f"Manifest — {m.name}", [("Field","key"),("Value","value")])
    t.add_row("Name",        m.name)
    t.add_row("Category",    m.category)
    t.add_row("Description", m.description)
    t.add_row("Version",     m.version)
    t.add_row("Author",      m.author)
    t.add_row("Source",      m.source)
    t.add_row("Root Req.",   "Yes" if m.requires_root else "No")
    t.add_row("System Deps", ", ".join(m.system_deps) or "none")
    t.add_row("Python Deps", ", ".join(m.python_deps) or "none")
    if m.checksum:
        t.add_row("SHA-256", m.checksum[:16] + "…")
    console.print(t)

    # Dep status
    sys_status = m.check_system_deps()
    py_status  = m.check_python_deps()
    if sys_status or py_status:
        dt = make_table("Dependency Status", [("Dep","key"),("Type","muted"),("Status","value")])
        for dep, ok in sys_status.items():
            dt.add_row(dep, "system", "✅ OK" if ok else "❌ Missing")
        for dep, ok in py_status.items():
            dt.add_row(dep, "python", "✅ OK" if ok else "❌ Missing (pip install)")
        console.print(dt)


@plugins_app.command("check")
def plugins_check():
    """Verify all dependencies for every registered module."""
    print_section("Plugin Dependency Check")
    from netrecon.registry import registry
    registry.discover()
    registry.load_community_plugins()
    results = registry.check_all()

    if not results:
        print_warning("No manifests found."); return

    t = make_table("Dependency Report",
                   [("Module","key"),("OK","muted"),("Missing System","value"),("Missing Python","value")])
    all_ok = True
    for name, r in sorted(results.items()):
        miss_sys = [d for d, ok in r["system"].items() if not ok]
        miss_py  = [d for d, ok in r["python"].items()  if not ok]
        status   = "✅" if r["ok"] else "❌"
        if not r["ok"]:
            all_ok = False
        t.add_row(name, status,
                  ", ".join(miss_sys) or "—",
                  ", ".join(miss_py)  or "—")
    console.print(t)

    if all_ok:
        print_success("All dependencies satisfied.")
    else:
        print_warning("Some dependencies are missing. Install them to use those modules.")


@plugins_app.command("install")
def plugins_install(
    source: Annotated[str, typer.Argument(help="URL to a .py plugin file")],
):
    """Download and install a community plugin from a URL."""
    print_section("Install Plugin")
    from netrecon.registry import registry
    dest = registry.install_plugin(source)
    if dest:
        print_success(f"Plugin installed: {dest}")
        print_info("Run 'netrecon plugins list' to verify.")
    else:
        print_error("Installation failed. Ensure the URL points to a valid .py plugin.")
        raise typer.Exit(1)


# ══════════════════════════════════════════════════════════════════════
# PROFILES
# ══════════════════════════════════════════════════════════════════════

def _load_profile(name: str) -> Optional[dict]:
    """Load a profile JSON by name."""
    for path in [
        _PROFILE_DIR / f"{name}.json",
        Path(name),               # allow absolute/relative path
    ]:
        if path.exists():
            return json.loads(path.read_text())
    return None


def _all_profiles() -> list[dict]:
    profiles = []
    for f in sorted(_PROFILE_DIR.glob("*.json")):
        try:
            profiles.append(json.loads(f.read_text()))
        except Exception:
            pass
    return profiles


@profile_app.command("list")
def profile_list():
    """List all available attack profiles."""
    print_section("Attack Profiles")
    profiles = _all_profiles()
    if not profiles:
        print_warning("No profiles found."); return

    t = make_table("Profiles",
                   [("Name","key"),("Description","value"),("Steps","muted"),("Root","accent")])
    for p in profiles:
        t.add_row(
            p.get("name","?"),
            p.get("description","")[:60],
            str(len(p.get("steps",[]))),
            "✓" if p.get("requires_root") else "—",
        )
    console.print(t)


@profile_app.command("run")
def profile_run(
    name:      Annotated[str, typer.Argument(help="Profile name or path to .json")],
    interface: Annotated[Optional[str], typer.Option("-i","--interface")] = None,
    dry_run:   Annotated[bool, typer.Option("--dry-run", help="Print steps without executing")] = False,
):
    """Run an attack profile — executes each step sequentially.

    \\b
    AVAILABLE PROFILES
      wifi_audit         Full WiFi security assessment
      network_discovery  Host + service discovery
      mitm_basic         ARP + DNS spoof + sniff
      red_team_wifi      Evil Twin + KARMA + harvest
    \\b
    EXAMPLE
      netrecon profile run wifi_audit -i wlan0mon
    """
    print_section(f"Profile Run: {name}")
    profile = _load_profile(name)
    if not profile:
        print_error(f"Profile '{name}' not found."); raise typer.Exit(1)

    print_info(profile.get("description",""))
    steps = profile.get("steps", [])
    console.print(f"\n[dim]{len(steps)} step(s) to execute.[/dim]\n")

    t = make_table("Steps", [("#","muted"),("Module","key"),("Command","accent"),("Args","value")])
    for i, s in enumerate(steps, 1):
        args = dict(s.get("args", {}))
        if interface:
            args["interface"] = interface
        t.add_row(str(i), s["module"], s["command"], str(args))
    console.print(t)

    if dry_run:
        print_info("Dry-run mode — no commands executed."); return

    import subprocess, sys
    netrecon_bin = sys.argv[0]

    for i, step in enumerate(steps, 1):
        module  = step["module"]
        command = step["command"]
        args    = dict(step.get("args", {}))
        if interface:
            args["interface"] = interface

        # Build CLI call
        cmd = [netrecon_bin, module, command]
        for k, v in args.items():
            if v is None:
                continue
            flag = f"--{k.replace('_','-')}"
            if isinstance(v, bool):
                if v:
                    cmd.append(flag)
            else:
                cmd.extend([flag, str(v)])

        console.print(f"\n[bold cyan]Step {i}/{len(steps)}:[/bold cyan] {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, timeout=3600)
            if result.returncode != 0:
                print_warning(f"Step {i} returned non-zero exit code {result.returncode}.")
        except KeyboardInterrupt:
            print_warning("Profile run interrupted by user."); break
        except subprocess.TimeoutExpired:
            print_warning(f"Step {i} timed out."); break
        except Exception as e:
            print_error(f"Step {i} failed: {e}"); break


@profile_app.command("create")
def profile_create(
    name: Annotated[str, typer.Argument(help="Profile name")],
):
    """Interactively create a new attack profile.

    Guides you through adding steps and saves the result to netrecon/profiles/.
    """
    print_section(f"Create Profile: {name}")
    print_info("Enter steps (blank module name to finish).")

    modules = ["wifi","recon","crack","spoof","sniff","mitm","scan","report","evil-twin"]
    steps = []

    while True:
        console.print(f"\n[dim]Available modules: {', '.join(modules)}[/dim]")
        mod = typer.prompt("Module (blank to finish)", default="")
        if not mod.strip():
            break
        cmd = typer.prompt("Command")
        raw = typer.prompt("Args as key=value pairs (comma-separated, blank=none)", default="")
        args: dict = {}
        for pair in raw.split(","):
            pair = pair.strip()
            if "=" in pair:
                k, v = pair.split("=", 1)
                args[k.strip()] = v.strip() or None
        steps.append({"module": mod.strip(), "command": cmd.strip(), "args": args})
        print_success(f"Added step {len(steps)}: {mod} {cmd}")

    if not steps:
        print_warning("No steps defined. Profile not saved."); return

    profile = {
        "name":         name,
        "description":  typer.prompt("Description"),
        "steps":        steps,
        "requires_root":typer.confirm("Requires root?", default=True),
        "system_deps":  [],
    }

    out_path = _PROFILE_DIR / f"{name}.json"
    out_path.write_text(json.dumps(profile, indent=2))
    print_success(f"Profile saved: {out_path}")
    print_info(f"Run with: netrecon profile run {name} -i <interface>")
