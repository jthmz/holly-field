"""Holly Field — field reconnaissance and authorized network assessment console.

Holly orchestrates the standard discovery and enumeration tools your distribution
already ships (nmap, arp-scan, masscan, avahi, whatweb, nuclei, ...) and falls back
to pure-Python probes where they are absent, fanning the work across every core.

It runs only against targets you have explicitly marked in scope and authorized.
It identifies and reports; it does not flood, stress or deny service to a network.
"""

from .version import VERSION, CODENAME

__all__ = ["VERSION", "CODENAME"]
