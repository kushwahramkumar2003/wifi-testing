"""
Safe module registry and auto-discovery.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from importlib import import_module
from pathlib import Path
from shutil import which
from typing import Any
import pkgutil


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


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, ModuleInfo] = {}

    def register(self, info: ModuleInfo) -> None:
        self._modules[info.name] = info

    def discover(self, package_name: str = "netrecon.modules") -> dict[str, ModuleInfo]:
        package = import_module(package_name)
        for _, module_name, is_pkg in pkgutil.iter_modules(package.__path__):
            if is_pkg:
                continue
            module = import_module(f"{package_name}.{module_name}")
            info = getattr(module, "MODULE_INFO", None)
            if isinstance(info, ModuleInfo):
                self.register(info)
        return dict(self._modules)

    def list_modules(self) -> list[ModuleInfo]:
        if not self._modules:
            self.discover()
        return sorted(self._modules.values(), key=lambda module: module.name)

    def module_dir(self) -> Path:
        return Path(__file__).resolve().parent / "modules"


registry = ModuleRegistry()
