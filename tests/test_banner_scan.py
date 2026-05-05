from unittest.mock import patch

from netrecon.core.scanner import banner_grab


class _FakeSocket:
    def __init__(self, payload: bytes):
        self.payload = payload
        self.sent = b""

    def settimeout(self, timeout):
        return None

    def sendall(self, data: bytes):
        self.sent += data

    def recv(self, size: int):
        return self.payload

    def close(self):
        return None


def test_banner_grab_collects_tcp_banner():
    with patch("socket.create_connection", return_value=_FakeSocket(b"SSH-2.0-OpenSSH_9.0\r\n")):
        results = banner_grab("192.168.1.10", [22], timeout=1.0)
    assert results[0]["service"] == "SSH"
    assert "OpenSSH" in results[0]["banner"]
