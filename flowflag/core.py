"""Pure, GUI-independent core logic for FlowFlag.

Everything in this module is free of any UI / packet-capture dependency so it
can be unit tested in isolation and reused by alternative front-ends.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

# Offset between an ASCII uppercase letter and its Regional Indicator Symbol,
# which terminals/OSes render as a flag emoji.
_REGIONAL_INDICATOR_OFFSET = 127397

WHITE_FLAG = "\N{WAVING WHITE FLAG}"
HOME_FLAG = "\N{HOUSE BUILDING}"
UNKNOWN_FLAG = "\N{BLACK QUESTION MARK ORNAMENT}"

GeoLookup = Callable[[str], Tuple[str, str]]


def is_private_ip(ip: str) -> bool:
    """Return True for addresses that are not globally routable.

    Covers RFC 1918 private ranges, loopback, link-local (including
    169.254.0.0/16), CGNAT (100.64.0.0/10) and the IPv6 equivalents. Uses the
    stdlib ``ipaddress`` module so the edge cases are handled correctly rather
    than via brittle string prefix matching.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    )


def country_code_to_flag(cc: Optional[str]) -> str:
    """Convert a 2-letter ISO country code into a flag emoji.

    Returns a neutral white flag for missing/invalid codes instead of raising.
    """
    if not cc:
        return WHITE_FLAG
    cc = cc.strip().upper()
    if len(cc) != 2 or not cc.isalpha() or cc == "XX":
        return WHITE_FLAG
    return "".join(chr(ord(c) + _REGIONAL_INDICATOR_OFFSET) for c in cc)


def make_flow_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: str
) -> str:
    """Build a direction-independent key so both halves of a conversation map
    to the same flow."""
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a > b:
        a, b = b, a
    return f"{proto}:{a[0]}:{a[1]}-{b[0]}:{b[1]}"


@dataclass
class Flow:
    first_seen: float
    last_seen: float
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    packets: int = 0
    bytes: int = 0


@dataclass
class Endpoint:
    country: str
    flag: str
    packets: int = 0
    bytes: int = 0
    flows: Set[str] = field(default_factory=set)


def _default_geo_lookup(ip: str) -> Tuple[str, str]:
    return ("Unknown", UNKNOWN_FLAG)


class FlowTracker:
    """Thread-safe accumulator of flow and endpoint statistics.

    The tracker is deliberately decoupled from packet capture and the GUI: feed
    it parsed packet tuples via :meth:`record` and read consistent snapshots via
    :meth:`snapshot_flows` / :meth:`snapshot_endpoints`.

    To keep memory bounded during long captures, idle flows are expired after
    ``flow_ttl`` seconds and the total number of tracked flows/endpoints is
    capped at ``max_flows`` / ``max_endpoints`` (least-recently-seen evicted).
    """

    def __init__(
        self,
        geo_lookup: Optional[GeoLookup] = None,
        max_flows: int = 5000,
        max_endpoints: int = 5000,
        flow_ttl: float = 300.0,
    ) -> None:
        self.geo_lookup: GeoLookup = geo_lookup or _default_geo_lookup
        self.max_flows = max_flows
        self.max_endpoints = max_endpoints
        self.flow_ttl = flow_ttl
        self.flows: Dict[str, Flow] = {}
        self.endpoints: Dict[str, Endpoint] = {}
        self._lock = threading.Lock()

    def record(
        self,
        src_ip: str,
        sport: int,
        dst_ip: str,
        dport: int,
        proto: str,
        length: int,
        now: Optional[float] = None,
    ) -> str:
        """Record a single packet and return its flow key."""
        if now is None:
            now = time.time()
        key = make_flow_key(src_ip, sport, dst_ip, dport, proto)

        with self._lock:
            flow = self.flows.get(key)
            if flow is None:
                flow = Flow(
                    first_seen=now,
                    last_seen=now,
                    proto=proto,
                    src=src_ip,
                    sport=sport,
                    dst=dst_ip,
                    dport=dport,
                )
                self.flows[key] = flow
            flow.packets += 1
            flow.bytes += length
            flow.last_seen = now

            for ip in (src_ip, dst_ip):
                endpoint = self.endpoints.get(ip)
                if endpoint is None:
                    country, flag = self.geo_lookup(ip)
                    endpoint = Endpoint(country=country, flag=flag)
                    self.endpoints[ip] = endpoint
                endpoint.packets += 1
                endpoint.bytes += length
                endpoint.flows.add(key)

            self._enforce_limits(now)
        return key

    def _enforce_limits(self, now: float) -> None:
        """Expire idle flows and cap collection sizes. Caller holds the lock."""
        if self.flow_ttl > 0:
            expired = [
                key
                for key, flow in self.flows.items()
                if now - flow.last_seen > self.flow_ttl
            ]
            for key in expired:
                self._remove_flow(key)

        if len(self.flows) > self.max_flows:
            ordered = sorted(self.flows.items(), key=lambda kv: kv[1].last_seen)
            for key, _ in ordered[: len(self.flows) - self.max_flows]:
                self._remove_flow(key)

        if len(self.endpoints) > self.max_endpoints:
            # Drop endpoints with no remaining active flows first, oldest data last.
            ordered = sorted(self.endpoints.items(), key=lambda kv: kv[1].bytes)
            for ip, _ in ordered[: len(self.endpoints) - self.max_endpoints]:
                self.endpoints.pop(ip, None)

    def _remove_flow(self, key: str) -> None:
        """Remove a flow and detach it from its endpoints. Caller holds lock."""
        flow = self.flows.pop(key, None)
        if flow is None:
            return
        for ip in (flow.src, flow.dst):
            endpoint = self.endpoints.get(ip)
            if endpoint is not None:
                endpoint.flows.discard(key)

    def snapshot_flows(self) -> List[Flow]:
        with self._lock:
            return list(self.flows.values())

    def snapshot_endpoints(self) -> List[Tuple[str, Endpoint]]:
        with self._lock:
            return list(self.endpoints.items())

    def clear(self) -> None:
        with self._lock:
            self.flows.clear()
            self.endpoints.clear()

    @property
    def total_packets(self) -> int:
        with self._lock:
            return sum(f.packets for f in self.flows.values())

    @property
    def total_bytes(self) -> int:
        with self._lock:
            return sum(f.bytes for f in self.flows.values())
