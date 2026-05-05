"""
NetRecon — Module Registry & Plugin System (Module 13)
Discovers built-in modules + loads community plugins from ~/.netrecon/plugins/.
"""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import pkgutil
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from shutil import which
from typing import Any, Optional


# ─────────────────────────────────────────────────────────────────────────────
# Data structures
# ─────────────────────────────────────────────────────────────────────────────

@dataclass(slots=True)
class ModuleInfo:
    name: str
    description: str
    category: str
    required_root: bool
    dependencies: list[str]
    safe_capability: str = "informational"

    def dependency_status(self) -> dict[str, bool]:
        return {tool: which(tool) is not None for tool in self.dependencies}

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["dependency_status"] = self.dependency_status()
        return data


@dataclass
class PluginManifest:
    """Standard manifest every plugin/module exposes as ``MANIFEST`` dict."""
    name: str
    category: str
    description: str
    requires_root: bool
    system_deps: list[str] = field(default_factory=list)
    python_deps: list[str] = field(default_factory=list)
    version: str = "1.0.0"
    author: str = "netrecon"
    source: str = "builtin"   # "builtin" | "community" | "local"
    checksum: Optional[str] = None

    # ── Dependency checks ─────────────────────────────────────────────────────

    def check_system_deps(self) -> dict[str, bool]:
        """Return {tool: available} for each system dependency."""
        return {dep: which(dep) is not None for dep in self.system_deps}

    def check_python_deps(self) -> dict[str, bool]:
        """Return {pkg: importable} for each Python dependency."""
        results = {}
        for pkg in self.python_deps:
            try:
                importlib.import_module(pkg.replace("-", "_"))
                results[pkg] = True
            except ImportError:
                results[pkg] = False
        return results

    def all_deps_ok(self) -> bool:
        return (
            all(self.check_system_deps().values())
            and all(self.check_python_deps().values())
        )

    def missing_deps(self) -> dict[str, list[str]]:
        missing: dict[str, list[str]] = {"system": [], "python": []}
        for dep, ok in self.check_system_deps().items():
            if not ok:
                missing["system"].append(dep)
        for dep, ok in self.check_python_deps().items():
            if not ok:
                missing["python"].append(dep)
        return missing

    @classmethod
    def from_dict(cls, d: dict) -> "PluginManifest":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})

    def to_dict(self) -> dict:
        return asdict(self)


# ─────────────────────────────────────────────────────────────────────────────
# Registry
# ─────────────────────────────────────────────────────────────────────────────

_COMMUNITY_DIR = Path.home() / ".netrecon" / "plugins"


class ModuleRegistry:
    """Discovers, registers, and validates all NetRecon modules + plugins.

    Usage::

        registry = ModuleRegistry()
        registry.discover()
        registry.load_community_plugins()   # from ~/.netrecon/plugins/
        for m in registry.list_modules():
            print(m.name, m.all_deps_ok())
    """

    def __init__(self) -> None:
        self._modules:  dict[str, ModuleInfo]    = {}
        self._manifests: dict[str, PluginManifest] = {}

    # ── Built-in discovery ────────────────────────────────────────────────────

    def register(self, info: ModuleInfo) -> None:
        self._modules[info.name] = info

    def register_manifest(self, manifest: PluginManifest) -> None:
        self._manifests[manifest.name] = manifest

    def discover(self, package_name: str = "netrecon.modules") -> dict[str, ModuleInfo]:
        """Scan ``netrecon.modules`` for MODULE_INFO and MANIFEST attributes."""
        try:
            package = importlib.import_module(package_name)
        except ImportError:
            return {}

        for _, module_name, is_pkg in pkgutil.iter_modules(package.__path__):
            if is_pkg:
                continue
            try:
                mod = importlib.import_module(f"{package_name}.{module_name}")
            except Exception:
                continue

            # Legacy MODULE_INFO support
            info = getattr(mod, "MODULE_INFO", None)
            if isinstance(info, ModuleInfo):
                self.register(info)

            # New MANIFEST dict support
            manifest_dict = getattr(mod, "MANIFEST", None)
            if isinstance(manifest_dict, dict):
                try:
                    m = PluginManifest.from_dict(manifest_dict)
                    m.source = "builtin"
                    self.register_manifest(m)
                except Exception:
                    pass

        return dict(self._modules)

    # ── Community plugins ─────────────────────────────────────────────────────

    def load_community_plugins(self, plugin_dir: Path = _COMMUNITY_DIR) -> list[PluginManifest]:
        """Load plugins from ``~/.netrecon/plugins/``.

        Each plugin is a Python file with a ``MANIFEST`` dict at the top level.
        The file is hash-verified against a ``.sha256`` sidecar if present.

        Returns:
            List of loaded ``PluginManifest`` objects.
        """
        if not plugin_dir.exists():
            return []

        loaded = []
        for py_file in sorted(plugin_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            # Hash verification
            sha_file = py_file.with_suffix(".sha256")
            if sha_file.exists():
                expected = sha_file.read_text().strip().split()[0]
                actual   = hashlib.sha256(py_file.read_bytes()).hexdigest()
                if actual != expected:
                    continue  # Reject tampered plugin

            spec = importlib.util.spec_from_file_location(py_file.stem, py_file)
            mod  = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
            except Exception:
                continue

            manifest_dict = getattr(mod, "MANIFEST", None)
            if not isinstance(manifest_dict, dict):
                continue

            try:
                m = PluginManifest.from_dict(manifest_dict)
                m.source = "community"
                m.checksum = hashlib.sha256(py_file.read_bytes()).hexdigest()
                self.register_manifest(m)
                loaded.append(m)
            except Exception:
                pass

        return loaded

    def install_plugin(self, url_or_name: str) -> Optional[Path]:
        """Download and install a community plugin.

        Args:
            url_or_name: URL to a ``.py`` plugin file.

        Returns:
            Path to the installed plugin, or ``None`` on failure.
        """
        _COMMUNITY_DIR.mkdir(parents=True, exist_ok=True)
        if not url_or_name.startswith("http"):
            return None

        filename = url_or_name.split("/")[-1].split("?")[0]
        if not filename.endswith(".py"):
            filename += ".py"
        dest = _COMMUNITY_DIR / filename

        try:
            import urllib.request
            urllib.request.urlretrieve(url_or_name, dest)
            # Write sha256 sidecar
            sha = hashlib.sha256(dest.read_bytes()).hexdigest()
            dest.with_suffix(".sha256").write_text(sha + "\n")
            return dest
        except Exception:
            return None

    # ── Queries ───────────────────────────────────────────────────────────────

    def list_modules(self) -> list[ModuleInfo]:
        if not self._modules:
            self.discover()
        return sorted(self._modules.values(), key=lambda m: m.name)

    def list_manifests(self) -> list[PluginManifest]:
        return sorted(self._manifests.values(), key=lambda m: m.name)

    def get_manifest(self, name: str) -> Optional[PluginManifest]:
        return self._manifests.get(name)

    def module_dir(self) -> Path:
        return Path(__file__).resolve().parent / "modules"

    def check_all(self) -> dict[str, dict]:
        """Run dependency checks for all registered manifests.

        Returns::

            {
                "arp_spoofer": {
                    "ok": True,
                    "system": {"arp": True},
                    "python": {"scapy": True},
                },
                ...
            }
        """
        if not self._manifests:
            self.discover()
        results = {}
        for name, m in self._manifests.items():
            sys_ok = m.check_system_deps()
            py_ok  = m.check_python_deps()
            results[name] = {
                "ok":     all(sys_ok.values()) and all(py_ok.values()),
                "system": sys_ok,
                "python": py_ok,
            }
        return results


registry = ModuleRegistry()
