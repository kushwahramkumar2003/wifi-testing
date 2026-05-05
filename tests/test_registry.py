from netrecon.registry import registry


def test_registry_discovers_safe_modules():
    modules = registry.discover()
    assert "adapter_audit" in modules
    assert modules["adapter_audit"].safe_capability == "audit"
