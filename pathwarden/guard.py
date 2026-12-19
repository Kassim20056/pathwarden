"""The scope guard: the one gate every target passes through.

Nothing in Pathwarden opens a socket or accepts scanner data without asking the
guard first, and every answer (yes or no) is written to the audit log.

Two details matter in practice:

* Hostnames are resolved once, every resolved address must be in scope, and the
  scanner then connects to those pinned addresses. A DNS answer that changes
  later (DNS rebinding, a typo-squatted record) cannot move the scan elsewhere.
* Refusals are cheap and loud. A refused target never reaches the network.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from pathwarden.audit import AuditLog
from pathwarden.scope import Scope

Resolver = Callable[[str], list[str]]


def system_resolver(name: str) -> list[str]:
    infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


@dataclass
class Decision:
    target: str
    allowed: bool
    reason: str
    addresses: list[str] = field(default_factory=list)
    port: int | None = None
    activity: str = ""


class ScopeViolation(PermissionError):
    def __init__(self, decision: Decision):
        super().__init__(f"refused {decision.target}: {decision.reason}")
        self.decision = decision


class ScopeGuard:
    def __init__(
        self,
        scope: Scope,
        audit: AuditLog,
        resolver: Resolver = system_resolver,
        clock: Callable[[], datetime] | None = None,
    ):
        self.scope = scope
        self.audit = audit
        self.resolver = resolver
        self.clock = clock or (lambda: datetime.now(UTC))
        self.refusals = 0

    # ------------------------------------------------------------------
    def check(self, target: str, activity: str, port: int | None = None, live: bool = True) -> Decision:
        """Decide whether ``activity`` against ``target`` (and ``port``) is authorised.

        ``live`` activities (anything that sends packets) must also fall inside the
        engagement window. Offline imports are checked against scope but not the clock.
        """
        decision = self._decide(target.strip(), activity, port, live)
        if not decision.allowed:
            self.refusals += 1
        self.audit.append(
            "scope.decision",
            target=decision.target,
            activity=activity,
            port=port,
            allowed=decision.allowed,
            reason=decision.reason,
            addresses=decision.addresses,
        )
        return decision

    def require(self, target: str, activity: str, port: int | None = None, live: bool = True) -> Decision:
        decision = self.check(target, activity, port, live)
        if not decision.allowed:
            raise ScopeViolation(decision)
        return decision

    def _decide(self, target: str, activity: str, port: int | None, live: bool) -> Decision:
        scope = self.scope
        d = Decision(target=target, allowed=False, reason="", port=port, activity=activity)
        if activity not in scope.activities:
            d.reason = f"activity {activity!r} is not authorised by the scope"
            return d
        if live and not scope.in_window(self.clock()):
            d.reason = (
                f"outside the engagement window {scope.start.isoformat()} to {scope.end.isoformat()}"
            )
            return d
        if port is not None and not scope.port_allowed(port):
            d.reason = f"port {port} is not in the authorised port list"
            return d
        if not target:
            d.reason = "empty target"
            return d
        if "/" in target:
            d.reason = "give single hosts, not networks; expand ranges with `pathwarden scope expand`"
            return d
        if _is_ip(target):
            ok, why = scope.ip_in_scope(target)
            d.allowed, d.reason = ok, why
            d.addresses = [str(ipaddress.ip_address(target))] if ok else []
            return d
        ok, why = scope.domain_in_scope(target)
        if not ok:
            d.reason = why
            return d
        try:
            addresses = self.resolver(target)
        except OSError as exc:
            d.reason = f"{target} matches scope but did not resolve ({exc})"
            return d
        if not addresses:
            d.reason = f"{target} matches scope but did not resolve"
            return d
        bad = [(a, r) for a, (ok_ip, r) in ((a, scope.ip_in_scope(a)) for a in addresses) if not ok_ip]
        if bad:
            addr, why = bad[0]
            d.reason = f"{target} resolves to {addr}, which is out of scope ({why}); refusing the whole name"
            return d
        d.allowed = True
        d.addresses = list(addresses)
        d.reason = f"{why}; pinned to {', '.join(addresses)}"
        return d

    def expand(self, network: str, limit: int = 4096) -> list[str]:
        """Expand a CIDR into individual in-scope host addresses."""
        net = ipaddress.ip_network(network, strict=False)
        if net.num_addresses > limit:
            raise ValueError(f"{net} has {net.num_addresses} addresses; the limit is {limit}")
        hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
        return [h for h in hosts if self.scope.ip_in_scope(h)[0]]


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False
