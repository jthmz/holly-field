"""Authorization and scope: the gate every active probe must pass.

Holly refuses to touch an address that is not inside a confirmed, authorized
scope. Public (internet-routable) ranges and the aggressive modules
(credential checks, packet capture) require explicit, separate acknowledgement.
This is both the safety contract and the professional-engagement contract.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from .model import utc_now

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address

# A single run never silently expands past this without --allow-large.
DEFAULT_HOST_CAP = 4096
HARD_HOST_CAP = 262144

# Modules that reach beyond read-only observation. Off unless opted in.
GATED_MODULES = {"credentials", "capture"}
ALL_MODULES = ("discover", "enumerate", "fingerprint", "assess", "credentials", "capture")
DEFAULT_MODULES = ("discover", "enumerate", "fingerprint", "assess")


class ScopeError(ValueError):
    """Raised when a scope cannot be built safely."""


def _is_reserved(net: IPNet) -> bool:
    return net.is_multicast or net.is_reserved or net.is_unspecified


def _is_private(net: IPNet) -> bool:
    # Treat CGNAT (100.64/10) and link-local as "local field" ranges too.
    if net.is_private or net.is_link_local or net.is_loopback:
        return True
    if net.version == 4:
        return net.subnet_of(ipaddress.ip_network("100.64.0.0/10"))
    return False


def parse_targets(tokens: Iterable[str], local_nets: Iterable[str] = ()) -> list[IPNet]:
    """Turn user target tokens into networks.

    Supports CIDRs (``10.0.0.0/24``), single IPs, dashed ranges
    (``10.0.0.5-10.0.0.40`` or ``10.0.0.5-40``), and the keywords ``auto`` /
    ``localnet`` which expand to the detected local subnets.
    """
    out: list[IPNet] = []
    local = [ipaddress.ip_network(n, strict=False) for n in local_nets]
    for raw in tokens:
        tok = raw.strip()
        if not tok:
            continue
        low = tok.lower()
        if low in ("auto", "localnet", "local"):
            if not local:
                raise ScopeError(
                    "No local subnet detected for 'auto'. Pass an explicit CIDR, "
                    "e.g. 192.168.1.0/24.")
            out.extend(local)
            continue
        if "-" in tok and "/" not in tok:
            out.extend(_parse_range(tok))
            continue
        try:
            out.append(ipaddress.ip_network(tok, strict=False))
        except ValueError as exc:
            raise ScopeError(f"Cannot parse target {tok!r}: {exc}") from exc
    # De-duplicate while preserving order.
    seen: set[str] = set()
    uniq: list[IPNet] = []
    for net in out:
        if str(net) not in seen:
            seen.add(str(net))
            uniq.append(net)
    return uniq


def _parse_range(tok: str) -> list[IPNet]:
    lo_s, hi_s = tok.split("-", 1)
    lo_s = lo_s.strip()
    hi_s = hi_s.strip()
    try:
        lo = ipaddress.ip_address(lo_s)
    except ValueError as exc:
        raise ScopeError(f"Bad range start {lo_s!r}: {exc}") from exc
    if "." not in hi_s and ":" not in hi_s:
        # Shorthand last octet, e.g. 10.0.0.5-40
        prefix = lo_s.rsplit(".", 1)[0]
        hi_s = f"{prefix}.{hi_s}"
    try:
        hi = ipaddress.ip_address(hi_s)
    except ValueError as exc:
        raise ScopeError(f"Bad range end {hi_s!r}: {exc}") from exc
    if hi < lo:
        raise ScopeError(f"Range {tok!r} ends before it starts.")
    return list(ipaddress.summarize_address_range(lo, hi))


@dataclass
class Scope:
    """A validated, authorized set of targets plus the engagement metadata."""

    networks: list[IPNet]
    excludes: list[IPNet] = field(default_factory=list)
    operator: str = ""
    reference: str = ""
    authorized: bool = False
    allow_public: bool = False
    allow_large: bool = False
    modules: tuple[str, ...] = DEFAULT_MODULES
    note: str = ""
    created: str = field(default_factory=utc_now)
    _warnings: list[str] = field(default_factory=list, repr=False)

    # -- construction / validation --
    @classmethod
    def build(cls, targets: Iterable[str], *, operator: str = "", reference: str = "",
              authorized: bool = False, allow_public: bool = False,
              allow_large: bool = False, excludes: Iterable[str] = (),
              modules: Iterable[str] = DEFAULT_MODULES, local_nets: Iterable[str] = (),
              note: str = "") -> "Scope":
        nets = parse_targets(targets, local_nets=local_nets)
        if not nets:
            raise ScopeError("No targets supplied. Nothing to do.")
        ex = parse_targets(excludes, local_nets=local_nets) if excludes else []
        mods = cls._validate_modules(modules)
        scope = cls(networks=nets, excludes=ex, operator=operator.strip(),
                    reference=reference.strip(), authorized=bool(authorized),
                    allow_public=bool(allow_public), allow_large=bool(allow_large),
                    modules=mods, note=note.strip())
        scope._validate()
        return scope

    @staticmethod
    def _validate_modules(modules: Iterable[str]) -> tuple[str, ...]:
        chosen = []
        for m in modules:
            m = m.strip().lower()
            if not m:
                continue
            if m == "all":
                return tuple(ALL_MODULES)
            if m not in ALL_MODULES:
                raise ScopeError(f"Unknown module {m!r}. Known: {', '.join(ALL_MODULES)}.")
            chosen.append(m)
        # Discovery is always implied; without it there is nothing to enumerate.
        if "discover" not in chosen:
            chosen.insert(0, "discover")
        return tuple(dict.fromkeys(chosen))

    def _validate(self) -> None:
        if not self.authorized:
            raise ScopeError(
                "Scope is not authorized. Holly will not probe a network without an "
                "explicit authorization acknowledgement (operator + reference + consent).")
        if not self.operator or not self.reference:
            raise ScopeError(
                "Authorization requires an operator name and an engagement/authorization "
                "reference so the audit trail is attributable.")
        public = [str(n) for n in self.networks if not _is_private(n)]
        reserved = [str(n) for n in self.networks if _is_reserved(n)]
        if reserved:
            raise ScopeError(
                "Multicast/reserved ranges are never valid targets: " + ", ".join(reserved))
        if public and not self.allow_public:
            raise ScopeError(
                "Public, internet-routable ranges are in scope: " + ", ".join(public) +
                ". Refusing by default. If you are genuinely authorized to test these, "
                "set allow_public (and be certain the authorization is in writing).")
        if public:
            self._warnings.append(
                "Public ranges authorized: " + ", ".join(public) +
                ". Confirm written authorization covers every one.")
        size = self.size()
        if size > HARD_HOST_CAP:
            raise ScopeError(
                f"Scope expands to {size:,} hosts, above the hard ceiling of "
                f"{HARD_HOST_CAP:,}. Narrow the scope.")
        if size > DEFAULT_HOST_CAP and not self.allow_large:
            raise ScopeError(
                f"Scope expands to {size:,} hosts, above the default cap of "
                f"{DEFAULT_HOST_CAP:,}. Set allow_large to proceed deliberately.")
        for gated in GATED_MODULES & set(self.modules):
            self._warnings.append(
                f"Active module '{gated}' is enabled. It will only run against in-scope, "
                "authorized hosts, and every attempt is written to the audit log.")

    # -- queries --
    def size(self) -> int:
        total = 0
        for net in self.networks:
            total += net.num_addresses
        return total

    def contains(self, ip: str | IPAddr) -> bool:
        """Authoritative in-scope test. Every active probe calls this first."""
        try:
            addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
        except ValueError:
            return False
        if any(addr in net for net in self.excludes):
            return False
        return any(addr in net for net in self.networks)

    def wants(self, module: str) -> bool:
        return module in self.modules

    def iter_hosts(self, cap: int | None = None) -> Iterator[str]:
        """Yield every in-scope host address, honoring exclusions and caps.

        Network and broadcast addresses of IPv4 subnets wider than /31 are
        skipped, matching how a scanner enumerates usable hosts.
        """
        limit = cap if cap is not None else (
            HARD_HOST_CAP if self.allow_large else DEFAULT_HOST_CAP)
        count = 0
        emitted: set[str] = set()
        for net in self.networks:
            if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 31 and net.num_addresses > 2:
                pool = net.hosts()
            elif net.num_addresses == 1:
                pool = iter((net.network_address,))
            else:
                pool = net.hosts()
            for addr in pool:
                s = str(addr)
                if s in emitted:
                    continue
                if any(addr in ex for ex in self.excludes):
                    continue
                emitted.add(s)
                count += 1
                if count > limit:
                    return
                yield s

    @property
    def warnings(self) -> list[str]:
        return list(self._warnings)

    # -- serialization / audit --
    def to_dict(self) -> dict:
        return {
            "networks": [str(n) for n in self.networks],
            "excludes": [str(n) for n in self.excludes],
            "operator": self.operator,
            "reference": self.reference,
            "authorized": self.authorized,
            "allow_public": self.allow_public,
            "allow_large": self.allow_large,
            "modules": list(self.modules),
            "size": self.size(),
            "note": self.note,
            "created": self.created,
            "warnings": self.warnings,
        }

    def audit_header(self) -> list[str]:
        lines = [
            f"Scope authorized by operator {self.operator!r} under reference {self.reference!r}.",
            f"Targets: {', '.join(str(n) for n in self.networks)} ({self.size():,} addresses).",
            f"Modules: {', '.join(self.modules)}.",
        ]
        if self.excludes:
            lines.append(f"Exclusions: {', '.join(str(n) for n in self.excludes)}.")
        lines.extend(self.warnings)
        return lines
