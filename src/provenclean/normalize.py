"""Canonical forms for MAC addresses, hostnames and IPv4 sort keys."""

from __future__ import annotations

import ipaddress
import re

_SEPARATORS = re.compile(r"[-:.\s]")
_HEX12 = re.compile(r"^[0-9a-f]{12}$")


def normalize_mac(value: str) -> str:
    """Return `aa:bb:cc:dd:ee:ff` from colon, hyphen, dotted or bare forms. Blank stays blank."""
    cleaned = _SEPARATORS.sub("", value.strip().lower())
    if not cleaned:
        return ""
    if not _HEX12.match(cleaned):
        raise ValueError(f"not a MAC address: {value!r}")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def normalize_hostname(value: str) -> str:
    """Lower-case host label without the domain."""
    return value.strip().lower().split(".", 1)[0]


def ip_key(value: str) -> tuple[int, str]:
    """Sort key putting IPv4 addresses in numeric order; anything else sorts after them."""
    try:
        return (int(ipaddress.IPv4Address(value)), value)
    except ValueError:
        return (2**32, value)


def subnet24(value: str) -> str:
    return value.rsplit(".", 1)[0]
