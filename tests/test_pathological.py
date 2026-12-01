"""Guard against catastrophic / quadratic regex backtracking on adversarial input."""

from __future__ import annotations

import time

import pytest

from pii_scrub import Scrubber

CASES = {
    "digits": "1 " * 50_000,
    "dashes": "12-" * 35_000,
    "ats": "a@" * 50_000,
    "colons": "a:" * 50_000,
    "dots": "1." * 50_000,
    "plus": "+1 " * 35_000,
    "base64ish": "aZ9+" * 25_000,
    "secret_keys": "password." * 10_000,
    "email_local": "a." * 50_000 + "@",
    "upi_local": "a-" * 50_000 + "@ybl",
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_adversarial_input_is_fast(name: str) -> None:
    scrubber = Scrubber()
    t0 = time.perf_counter()
    scrubber.scrub(CASES[name])
    # ~100 KB each; measured well under 0.5 s locally. Generous bound for slow CI runners.
    assert time.perf_counter() - t0 < 10.0
