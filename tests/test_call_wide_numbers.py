"""agent.call refuses an argument JSON cannot send as it is signed: a whole
number outside the 64-bit range, as an int or as a float of any size, as
TypeScript and the core refuse it (test-vectors/mcp-call holds the same
cases for every language)."""

from __future__ import annotations

import pytest

from vouch._mcp_call import _as_sent
from vouch.exceptions import CallNotSent

NOT_SENT = "read was not sent"
WIDE = (
    "read was not sent: an argument holds a whole number outside the 64-bit range, "
    "which has no exact JSON reading: write it as text"
)


@pytest.mark.parametrize(
    "value",
    [
        2**64,
        -(2**63) - 1,
        1e20,
        1e21,
        1e300,
        -1e19,
        # Whole floats inside the range whose shortest digits are not their
        # value: Python writes them with an exponent, but RFC 8785, JavaScript
        # and Go write those digits out (2.0**63 as 9223372036854776000), which
        # read back as a different whole number.
        1.2345678901234567e19,
        2.0**63,
        -(2.0**63),
    ],
)
def test_a_wide_whole_number_is_refused_at_any_depth(value):
    for given in ({"id": value}, {"id": [{"n": value}]}):
        with pytest.raises(CallNotSent) as caught:
            _as_sent(given, NOT_SENT)
        assert str(caught.value) == WIDE


@pytest.mark.parametrize(
    "value",
    [2**64 - 1, -(2**63), 2.0**52, 9007199254740993, 1.5e-7, 0.1, -0.0, 123.456, 1.5],
)
def test_a_number_with_an_exact_reading_is_sent(value):
    assert _as_sent({"id": value}, NOT_SENT) == {"id": value}
