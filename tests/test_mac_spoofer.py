"""
Tests for netrecon.modules.mac_spoofer
Run: pytest tests/test_mac_spoofer.py -v
"""

from __future__ import annotations
import pytest
from unittest.mock import MagicMock, patch, call


# ─────────────────────────────────────────────────────────────────────────────
# validate_mac
# ─────────────────────────────────────────────────────────────────────────────

class TestValidateMAC:
    def test_valid_upper(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("A4:C3:F0:1A:2B:3C") is True

    def test_valid_lower(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("a4:c3:f0:1a:2b:3c") is True

    def test_valid_mixed(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("DE:ad:BE:ef:CA:fe") is True

    def test_invalid_too_short(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("A4:C3:F0:1A:2B") is False

    def test_invalid_separator(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("A4-C3-F0-1A-2B-3C") is False

    def test_invalid_non_hex(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("GG:ZZ:XX:YY:PP:QQ") is False

    def test_invalid_empty(self):
        from netrecon.modules.mac_spoofer import validate_mac
        assert validate_mac("") is False


# ─────────────────────────────────────────────────────────────────────────────
# generate_random_mac
# ─────────────────────────────────────────────────────────────────────────────

class TestGenerateRandomMAC:
    def test_format_valid(self):
        from netrecon.modules.mac_spoofer import generate_random_mac, validate_mac
        mac = generate_random_mac()
        assert validate_mac(mac), f"Generated MAC failed format check: {mac}"

    def test_la_bit_set(self):
        """With locally_administered=True the second-LSB of first octet must be 1."""
        from netrecon.modules.mac_spoofer import generate_random_mac
        for _ in range(20):
            mac = generate_random_mac(locally_administered=True)
            first = int(mac.split(":")[0], 16)
            assert first & 0x02, f"LA bit not set: {mac}"

    def test_unicast_bit(self):
        """LSB of first octet must be 0 (unicast)."""
        from netrecon.modules.mac_spoofer import generate_random_mac
        for _ in range(20):
            mac = generate_random_mac()
            first = int(mac.split(":")[0], 16)
            assert not (first & 0x01), f"Multicast bit set: {mac}"

    def test_vendor_prefix_respected(self):
        """Providing an OUI prefix should produce a MAC starting with that prefix."""
        from netrecon.modules.mac_spoofer import generate_random_mac
        mac = generate_random_mac(vendor_prefix="A4:C3:F0", locally_administered=False)
        assert mac.startswith("A4:C3:F0"), mac

    def test_unique_each_call(self):
        """Two consecutive calls should almost never return the same MAC."""
        from netrecon.modules.mac_spoofer import generate_random_mac
        macs = {generate_random_mac() for _ in range(50)}
        assert len(macs) > 45, "Too many collisions in random MAC generation"


# ─────────────────────────────────────────────────────────────────────────────
# lookup_vendor / get_vendor_prefix
# ─────────────────────────────────────────────────────────────────────────────

class TestVendorDB:
    def test_known_apple_oui(self):
        from netrecon.modules.mac_spoofer import lookup_vendor
        assert lookup_vendor("A4:C3:F0:1A:2B:3C") == "Apple"

    def test_unknown_returns_unknown(self):
        from netrecon.modules.mac_spoofer import lookup_vendor
        assert lookup_vendor("FF:FF:FF:00:00:00") == "Unknown"

    def test_get_vendor_prefix_apple(self):
        from netrecon.modules.mac_spoofer import get_vendor_prefix
        prefix = get_vendor_prefix("Apple")
        assert prefix is not None
        assert len(prefix.split(":")) == 3

    def test_get_vendor_prefix_not_found(self):
        from netrecon.modules.mac_spoofer import get_vendor_prefix
        assert get_vendor_prefix("NonExistentVendorXYZ9999") is None

    def test_get_vendor_list_non_empty(self):
        from netrecon.modules.mac_spoofer import get_vendor_list
        vendors = get_vendor_list()
        assert len(vendors) > 10
        assert "Apple" in vendors
        assert "Cisco" in vendors


# ─────────────────────────────────────────────────────────────────────────────
# get_current_mac  (mocked subprocess)
# ─────────────────────────────────────────────────────────────────────────────

class TestGetCurrentMAC:
    def test_parses_ip_link_output(self):
        from netrecon.modules.mac_spoofer import get_current_mac

        fake_output = (
            "2: wlan0: <BROADCAST,MULTICAST> mtu 1500\n"
            "    link/ether a4:c3:f0:1a:2b:3c brd ff:ff:ff:ff:ff:ff\n"
        )
        mock_result = MagicMock()
        mock_result.stdout = fake_output

        with patch("subprocess.run", return_value=mock_result):
            mac = get_current_mac("wlan0")
        assert mac == "A4:C3:F0:1A:2B:3C"

    def test_returns_none_on_failure(self):
        from netrecon.modules.mac_spoofer import get_current_mac
        with patch("subprocess.run", side_effect=FileNotFoundError):
            mac = get_current_mac("wlan0")
        assert mac is None


# ─────────────────────────────────────────────────────────────────────────────
# MACSpoofer._apply_mac  (mocked subprocess)
# ─────────────────────────────────────────────────────────────────────────────

class TestMACSpooferApply:
    def _make_spoofer(self, tmp_path):
        from netrecon.modules.mac_spoofer import MACSpoofer
        return MACSpoofer("wlan0", session_dir=str(tmp_path))

    def test_apply_calls_correct_ip_commands(self, tmp_path):
        spoofer = self._make_spoofer(tmp_path)
        target = "A4:C3:F0:1A:2B:3C"

        # get_current_mac returns target after change (verification passes)
        with patch("subprocess.run") as mock_run, \
             patch("netrecon.modules.mac_spoofer.get_current_mac", return_value=target):
            mock_run.return_value = MagicMock(returncode=0)
            result = spoofer._apply_mac(target)

        assert result is True
        calls = mock_run.call_args_list
        commands = [c.args[0] for c in calls]
        assert ["ip", "link", "set", "wlan0", "down"] in commands
        assert ["ip", "link", "set", "wlan0", "address", target] in commands
        assert ["ip", "link", "set", "wlan0", "up"] in commands

    def test_apply_returns_false_on_verification_fail(self, tmp_path):
        spoofer = self._make_spoofer(tmp_path)
        with patch("subprocess.run") as mock_run, \
             patch("netrecon.modules.mac_spoofer.get_current_mac", return_value="FF:FF:FF:FF:FF:FF"):
            mock_run.return_value = MagicMock(returncode=0)
            result = spoofer._apply_mac("A4:C3:F0:1A:2B:3C")
        assert result is False


# ─────────────────────────────────────────────────────────────────────────────
# MACSpoofer.spoof_address  (invalid input)
# ─────────────────────────────────────────────────────────────────────────────

class TestMACSpooferAPI:
    def _make_spoofer(self, tmp_path):
        from netrecon.modules.mac_spoofer import MACSpoofer
        return MACSpoofer("wlan0", session_dir=str(tmp_path))

    def test_spoof_address_rejects_bad_format(self, tmp_path):
        spoofer = self._make_spoofer(tmp_path)
        with pytest.raises(ValueError, match="Invalid MAC format"):
            spoofer.spoof_address("not-a-mac")

    def test_spoof_vendor_rejects_unknown(self, tmp_path):
        spoofer = self._make_spoofer(tmp_path)
        with pytest.raises(ValueError, match="not found"):
            spoofer.spoof_vendor("VendorThatDoesNotExistXYZ")

    def test_start_cycling_rejects_low_interval(self, tmp_path):
        spoofer = self._make_spoofer(tmp_path)
        with pytest.raises(ValueError, match="at least 5"):
            spoofer.start_cycling(interval=2)


# ─────────────────────────────────────────────────────────────────────────────
# MACSpoofer original-MAC persistence (disk)
# ─────────────────────────────────────────────────────────────────────────────

class TestOriginalMACPersistence:
    def test_saves_and_loads_original(self, tmp_path):
        from netrecon.modules.mac_spoofer import MACSpoofer

        original = "74:DA:38:AA:BB:CC"
        new_mac   = "A4:C3:F0:1A:2B:3C"

        with patch("netrecon.modules.mac_spoofer.get_current_mac", return_value=original), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)

            spoofer = MACSpoofer("wlan0", session_dir=str(tmp_path))
            spoofer._ensure_original_saved()

        # Should persist to disk
        record = tmp_path / "original_wlan0.txt"
        assert record.exists()
        assert record.read_text().strip() == original

        # A fresh spoofer should load it back
        spoofer2 = MACSpoofer("wlan0", session_dir=str(tmp_path))
        loaded = spoofer2._load_saved_original()
        assert loaded == original
