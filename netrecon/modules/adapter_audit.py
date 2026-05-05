"""Safe module metadata for adapter capability auditing."""

from netrecon.registry import ModuleInfo


MODULE_INFO = ModuleInfo(
    name="adapter_audit",
    description="Inspect wireless adapter capabilities and 2.4 GHz constraints.",
    category="hardware",
    required_root=False,
    dependencies=["iw", "iwconfig", "ethtool"],
    safe_capability="audit",
)
