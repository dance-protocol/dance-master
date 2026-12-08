"""EV-6: the egress guard refuses non-public addresses, resolves once, pins the address."""

from __future__ import annotations

import pytest

from dance_master.egress import EgressRefused, address_allowed, check_host, fetch


@pytest.mark.parametrize(
    "addr",
    [
        "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254",
        "100.100.100.100", "100.64.12.34",       # tailnet / CGNAT
        "::1", "fe80::1", "fc00::1", "fd12::1",
        "::ffff:127.0.0.1",                       # IPv4-mapped
        "64:ff9b::7f00:1",                        # NAT64 of 127.0.0.1
        "2002:7f00:1::1",                         # 6to4 of 127.0.0.1
        "224.0.0.1", "0.0.0.0", "198.18.0.1",
    ],
)
def test_non_public_addresses_refused(addr):
    assert not address_allowed(addr)


@pytest.mark.parametrize("addr", ["93.184.215.14", "2606:4700::6810:84e5", "8.8.8.8"])
def test_public_addresses_allowed(addr):
    assert address_allowed(addr)


@pytest.mark.parametrize("host", ["localhost", "localhost.", "printer.local", "x.internal", "laptop.tail1234.ts.net", ""])
def test_blocked_hostnames(host):
    with pytest.raises(EgressRefused):
        check_host(host)


def test_only_https():
    with pytest.raises(EgressRefused):
        fetch("http://example.com/", resolver=lambda h, p: ["93.184.215.14"])


def test_any_private_answer_refuses_the_whole_fetch():
    with pytest.raises(EgressRefused):
        fetch("https://example.com/", resolver=lambda h, p: ["93.184.215.14", "127.0.0.1"])


def test_name_resolving_to_loopback_refused_and_resolved_once():
    calls = []

    def resolver(host, port):
        calls.append(host)
        return ["127.0.0.1"]

    with pytest.raises(EgressRefused):
        fetch("https://rebind.example/health", resolver=resolver)
    assert calls == ["rebind.example"]
