"""Addresses the SSRF guard must never treat as public."""

import pytest


@pytest.mark.parametrize("addr", ["fec0::1", "fec0::ffff:8.8.8.8", "feff:ffff::1", "fed0::1"])
def test_site_local_ipv6_is_not_public(addr):
    from vouch.net.ssrf import _ip_is_public

    assert _ip_is_public(addr) is False


def test_global_addresses_stay_public():
    from vouch.net.ssrf import _ip_is_public

    assert _ip_is_public("2001:4860:4860::8888") is True
    assert _ip_is_public("8.8.8.8") is True
