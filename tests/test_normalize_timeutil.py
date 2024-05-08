from __future__ import annotations

from datetime import date

import pytest

from provenclean.normalize import ip_key, normalize_hostname, normalize_mac, subnet24
from provenclean.timeutil import DAY, Window, iso, parse_timestamp


@pytest.mark.parametrize(
    "raw",
    [
        "AA-BB-CC-DD-EE-FF",
        "aa:bb:cc:dd:ee:ff",
        "aabb.ccdd.eeff",
        "AABBCCDDEEFF",
        " Aa:bB:cC:dD:eE:fF ",
    ],
)
def test_mac_forms_normalise_to_one_form(raw: str) -> None:
    assert normalize_mac(raw) == "aa:bb:cc:dd:ee:ff"


def test_blank_mac_stays_blank_and_garbage_is_rejected() -> None:
    assert normalize_mac("  ") == ""
    with pytest.raises(ValueError, match="not a MAC"):
        normalize_mac("aa:bb:cc")


def test_hostname_drops_domain_and_case() -> None:
    assert normalize_hostname("LAB1-PC-007.campus.example.edu") == "lab1-pc-007"


def test_ip_key_sorts_numerically() -> None:
    ips = ["10.0.0.100", "10.0.0.20", "10.0.0.3", "not-an-ip"]
    assert sorted(ips, key=ip_key) == ["10.0.0.3", "10.0.0.20", "10.0.0.100", "not-an-ip"]
    assert subnet24("10.20.3.77") == "10.20.3"


def test_timestamps_are_utc_whatever_the_offset() -> None:
    assert parse_timestamp("2026-11-20T00:00:00Z") == parse_timestamp("2026-11-20T02:00:00+02:00")
    assert parse_timestamp("2026-11-20 00:00:00") == parse_timestamp("2026-11-20T00:00:00Z")
    assert iso(parse_timestamp("2026-11-20T09:30:15Z")) == "2026-11-20T09:30:15Z"


def test_window_covers_whole_as_of_day() -> None:
    window = Window.from_as_of(date(2026, 11, 20), 30)
    assert window.end == parse_timestamp("2026-11-21T00:00:00Z")
    assert window.start == window.end - 30 * DAY
    assert window.lookback_start == window.end - 90 * DAY
    with pytest.raises(ValueError):
        Window.from_as_of(date(2026, 11, 20), 0)
