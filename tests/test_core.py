"""Unit tests for flowflag.core (no GUI / capture dependencies required)."""

import pytest

from flowflag.core import (
    HOME_FLAG,
    UNKNOWN_FLAG,
    WHITE_FLAG,
    FlowTracker,
    country_code_to_flag,
    is_private_ip,
    make_flow_key,
)


@pytest.mark.parametrize("ip", [
    "10.0.0.1", "192.168.1.1", "172.16.5.4", "172.31.255.255",
    "127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "fe80::1", "fc00::1",
])
def test_is_private_ip_true(ip):
    assert is_private_ip(ip) is True


@pytest.mark.parametrize("ip", [
    "8.8.8.8", "1.1.1.1", "172.32.0.1", "172.15.0.1", "104.16.0.1",
    "2606:4700:4700::1111",
])
def test_is_private_ip_false(ip):
    assert is_private_ip(ip) is False


@pytest.mark.parametrize("garbage", ["", "not-an-ip", "999.999.999.999", "1.2.3"])
def test_is_private_ip_invalid_is_not_private(garbage):
    assert is_private_ip(garbage) is False


def test_country_code_to_flag_valid():
    # US -> Regional Indicator Symbols U + S
    assert country_code_to_flag("US") == "\U0001F1FA\U0001F1F8"
    assert country_code_to_flag("us") == country_code_to_flag("US")


@pytest.mark.parametrize("cc", [None, "", "X", "XXX", "XX", "1A", "U2"])
def test_country_code_to_flag_invalid_returns_white(cc):
    assert country_code_to_flag(cc) == WHITE_FLAG


def test_make_flow_key_is_bidirectional():
    a = make_flow_key("1.1.1.1", 1000, "2.2.2.2", 80, "TCP")
    b = make_flow_key("2.2.2.2", 80, "1.1.1.1", 1000, "TCP")
    assert a == b


def test_make_flow_key_separates_protocols():
    tcp = make_flow_key("1.1.1.1", 1000, "2.2.2.2", 80, "TCP")
    udp = make_flow_key("1.1.1.1", 1000, "2.2.2.2", 80, "UDP")
    assert tcp != udp


def test_tracker_records_and_aggregates():
    tracker = FlowTracker()
    tracker.record("1.1.1.1", 1000, "2.2.2.2", 80, "TCP", 100, now=1.0)
    tracker.record("2.2.2.2", 80, "1.1.1.1", 1000, "TCP", 200, now=2.0)

    flows = tracker.snapshot_flows()
    assert len(flows) == 1
    flow = flows[0]
    assert flow.packets == 2
    assert flow.bytes == 300
    assert flow.first_seen == 1.0
    assert flow.last_seen == 2.0

    endpoints = dict(tracker.snapshot_endpoints())
    assert set(endpoints) == {"1.1.1.1", "2.2.2.2"}
    assert endpoints["1.1.1.1"].bytes == 300
    assert tracker.total_packets == 2
    assert tracker.total_bytes == 300


def test_tracker_uses_geo_lookup():
    tracker = FlowTracker(geo_lookup=lambda ip: ("Testland", "TL"))
    tracker.record("8.8.8.8", 1000, "9.9.9.9", 53, "UDP", 50, now=1.0)
    endpoints = dict(tracker.snapshot_endpoints())
    assert endpoints["8.8.8.8"].country == "Testland"
    assert endpoints["8.8.8.8"].flag == "TL"


def test_tracker_default_lookup_is_unknown():
    tracker = FlowTracker()
    tracker.record("8.8.8.8", 1000, "9.9.9.9", 53, "UDP", 50, now=1.0)
    endpoints = dict(tracker.snapshot_endpoints())
    assert endpoints["8.8.8.8"].country == "Unknown"
    assert endpoints["8.8.8.8"].flag == UNKNOWN_FLAG


def test_tracker_clear():
    tracker = FlowTracker()
    tracker.record("1.1.1.1", 1, "2.2.2.2", 2, "TCP", 10, now=1.0)
    tracker.clear()
    assert tracker.snapshot_flows() == []
    assert tracker.snapshot_endpoints() == []


def test_tracker_expires_idle_flows():
    tracker = FlowTracker(flow_ttl=10.0)
    tracker.record("1.1.1.1", 1, "2.2.2.2", 2, "TCP", 10, now=0.0)
    # A much later packet on a different flow triggers expiry of the idle one.
    tracker.record("3.3.3.3", 3, "4.4.4.4", 4, "TCP", 10, now=100.0)
    flows = tracker.snapshot_flows()
    assert len(flows) == 1
    assert flows[0].src == "3.3.3.3"
    # Endpoints from the expired flow should be detached from it.
    endpoints = dict(tracker.snapshot_endpoints())
    if "1.1.1.1" in endpoints:
        assert endpoints["1.1.1.1"].flows == set()


def test_tracker_caps_flow_count():
    tracker = FlowTracker(max_flows=5, flow_ttl=0)
    for i in range(20):
        tracker.record(f"10.0.0.{i}", 1, "2.2.2.2", 80, "TCP", 10, now=float(i))
    assert len(tracker.snapshot_flows()) <= 5


def test_unique_flag_constants_are_distinct():
    assert len({WHITE_FLAG, HOME_FLAG, UNKNOWN_FLAG}) == 3
