"""
NetRecon — Traffic Redirector
iptables PREROUTING rules for transparent HTTP/HTTPS interception.
"""

from __future__ import annotations
from netrecon.engines.netfilter import add_iptables_redirect, flush_iptables_nat, get_nat_rules


class TrafficRedirector:
    """Manage iptables PREROUTING redirects for MITM proxying.

    Usage::

        redirector = TrafficRedirector()
        redirector.enable_http()    # 80  → 8080
        redirector.enable_https()   # 443 → 8443
        # ... run mitmproxy ...
        redirector.cleanup()        # remove all added rules
    """

    HTTP_PORT  = 80
    HTTPS_PORT = 443
    PROXY_HTTP  = 8080
    PROXY_HTTPS = 8443

    def __init__(self):
        self._http_active  = False
        self._https_active = False

    def enable_http(self, proxy_port: int = PROXY_HTTP) -> bool:
        """Redirect port 80 traffic to mitmproxy HTTP port."""
        ok = add_iptables_redirect(self.HTTP_PORT, proxy_port)
        if ok:
            self._http_active = True
        return ok

    def enable_https(self, proxy_port: int = PROXY_HTTPS) -> bool:
        """Redirect port 443 traffic to mitmproxy HTTPS port."""
        ok = add_iptables_redirect(self.HTTPS_PORT, proxy_port)
        if ok:
            self._https_active = True
        return ok

    def cleanup(self) -> None:
        """Remove all PREROUTING redirects added by this session."""
        flush_iptables_nat()
        self._http_active  = False
        self._https_active = False

    def status(self) -> dict:
        return {
            "http_redirect":  self._http_active,
            "https_redirect": self._https_active,
            "rules":          get_nat_rules(),
        }
