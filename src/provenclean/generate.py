"""Seeded generator for a synthetic campus, with the ground truth the analysis must recover.

The campus has 1,200 CMDB assets in four departments, 45 days of 24-hour DHCP leases ending on
2026-11-20, weekly scans per subnet, and EDR agents on 70% of non-lab hosts. The generator knows
which device held every address at every moment and writes that knowledge to `truth.json`.

Injected on purpose: a lab subnet whose scan credential expired 35 days before the as-of date,
40 stale CMDB entries, 25 shadow devices, 6 scans that straddle a lease change, 3 scanner-MAC
conflicts, 2 overlapping lease records, 8 static servers replaced in place, and DHCP address
churn that makes a naive current-IP join land findings on the wrong machine.
"""

from __future__ import annotations

import bisect
import csv
import json
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .timeutil import DAY, iso

AS_OF = "2026-11-20"
WINDOW_DAYS = 30


def _ts(year: int, month: int, day: int, hour: int = 0) -> int:
    return int(datetime(year, month, day, hour, tzinfo=UTC).timestamp())


START = _ts(2026, 10, 7)
END = _ts(2026, 11, 21)  # exclusive end of the as-of day
DAYS = (END - START) // DAY
WINDOW_START = END - WINDOW_DAYS * DAY
CRED_EXPIRY = _ts(2026, 10, 16)  # 35 days before the as-of date
STATIC_FROM = _ts(2024, 3, 1)
EXPIRED_POOL = "lab3"
OVERLAP_EXTENSION = 6 * 3600
DEPARTMENTS = ("Administration", "Computer Labs", "Engineering", "Library")


@dataclass(frozen=True)
class Pool:
    name: str
    prefix: str
    department: str
    kind: str
    churn: float
    weekday: int  # 0 = Monday
    instrumented: bool  # the scanner shares the subnet and records the answering MAC
    hosts: int
    shadows: int


POOLS = (
    Pool("lab1", "10.20.1", "Computer Labs", "lab", 0.30, 0, True, 100, 4),
    Pool("lab2", "10.20.2", "Computer Labs", "lab", 0.30, 1, True, 100, 3),
    Pool("lab3", "10.20.3", "Computer Labs", "lab", 0.30, 2, False, 100, 0),
    Pool("lab4", "10.20.4", "Computer Labs", "lab", 0.30, 3, False, 100, 3),
    Pool("eng", "10.30.1", "Engineering", "office", 0.05, 4, False, 190, 5),
    Pool("adm", "10.30.2", "Administration", "office", 0.05, 5, False, 230, 5),
    Pool("lib", "10.30.3", "Library", "office", 0.05, 6, False, 140, 5),
)
SERVER_POOL = Pool("servers", "10.10.0", "", "server", 0.0, 1, True, 120, 0)
SCAN_POOLS = {p.name: p for p in (*POOLS, SERVER_POOL)}
OFFICE_POOLS = ("eng", "adm", "lib")
SERVERS = 120
REPLACED_SERVERS = 8
STALE = 40
RETIRED = 72
CLEAN_SHARE = {"lab": 0.35, "office": 0.25, "server": 0.20}


@dataclass
class Device:
    kind: str  # lab | office | server | shadow | stale | retired
    department: str
    hostname: str
    mac: str
    cmdb: bool
    pool: str = ""  # DHCP pool; empty for static and for CMDB-only records
    scan_pool: str = ""  # which scan schedule reaches the device
    status: str = "active"
    retired_date: str = ""
    asset_id: str = ""
    slot: int = 0
    reach: float = 0.0  # chance that a given weekly scan reaches the device
    auth_mode: str = "normal"  # normal | failed | none
    vuln: tuple[int, int, int, int] = (0, 0, 0, 0)
    edr_seen: int | None = None
    static_ip: str = ""
    active_from: int = START
    active_to: int = END
    timeline: list[tuple[str, int, int]] = field(default_factory=list)  # true (ip, start, end)
    rows: list[list[Any]] = field(default_factory=list)  # logged [mac, ip, start, end]


def _mac(rng: random.Random, used: set[str]) -> str:
    while True:
        octets = [rng.choice((0x00, 0x3C, 0xAC, 0xD8))] + [rng.randrange(256) for _ in range(5)]
        mac = ":".join(f"{o:02x}" for o in octets)
        if mac not in used:
            used.add(mac)
            return mac


def _vuln(rng: random.Random, kind: str, *, dirty: bool = False) -> tuple[int, int, int, int]:
    if not dirty and rng.random() < CLEAN_SHARE.get(kind, 0.0):
        return (0, 0, 0, 0)
    critical = rng.choices((0, 1, 2), weights=(70, 20, 10))[0]
    if kind == "lab" and rng.random() < 0.8:
        critical = 0
    return (critical, rng.randrange(0, 5), rng.randrange(1, 9), rng.randrange(0, 11))


def _build_devices(rng: random.Random) -> list[Device]:
    used: set[str] = set()
    devices: list[Device] = []
    names = {"lab": "pc", "office": "ws"}

    for pool in POOLS:
        for number in range(1, pool.hosts + 1):
            lab3 = pool.name == EXPIRED_POOL
            unreachable = not lab3 and rng.random() < 0.04
            no_creds = not lab3 and rng.random() < 0.03
            devices.append(
                Device(
                    kind=pool.kind,
                    department=pool.department,
                    hostname=f"{pool.name}-{names[pool.kind]}-{number:03d}",
                    mac=_mac(rng, used),
                    cmdb=True,
                    pool=pool.name,
                    scan_pool=pool.name,
                    slot=rng.randrange(6, 21),
                    reach=0.0 if unreachable else (1.0 if lab3 else 0.92),
                    auth_mode="none" if no_creds else "normal",
                    vuln=_vuln(rng, pool.kind),
                    edr_seen=None,
                )
            )
        for number in range(pool.shadows):
            mode = ("failed", "failed", "none", "none", "normal")[number % 5]
            devices.append(
                Device(
                    kind="shadow",
                    department=pool.department,
                    hostname=f"desktop-{rng.getrandbits(24):06x}",
                    mac=_mac(rng, used),
                    cmdb=False,
                    pool=pool.name,
                    scan_pool=pool.name,
                    slot=rng.randrange(6, 21),
                    reach=0.9,
                    auth_mode=mode,
                    vuln=_vuln(rng, "office", dirty=mode == "normal"),
                )
            )

    replaced = sorted(rng.sample(range(SERVERS), REPLACED_SERVERS))
    for number in range(SERVERS):
        department = DEPARTMENTS[number % 4]
        hostname = f"srv-{department[:3].lower()}-{number + 1:03d}"
        ip = f"{SERVER_POOL.prefix}.{10 + number}"
        server = Device(
            kind="server",
            department=department,
            hostname=hostname,
            mac=_mac(rng, used),
            cmdb=True,
            scan_pool="servers",
            reach=1.0,
            vuln=_vuln(rng, "server"),
            static_ip=ip,
        )
        devices.append(server)
        if number in replaced:
            swap = _ts(2026, 10, 24, 12) + rng.randrange(0, 15) * DAY
            swap_date = datetime.fromtimestamp(swap, UTC).strftime("%Y-%m-%d")
            server.active_from = swap
            devices.append(
                Device(
                    kind="retired",
                    department=department,
                    hostname=f"{hostname}-old",
                    mac=_mac(rng, used),
                    cmdb=True,
                    scan_pool="servers",
                    status="retired",
                    retired_date=swap_date,
                    reach=1.0,
                    vuln=_vuln(rng, "server"),
                    static_ip=ip,
                    active_to=swap,
                )
            )

    for number in range(STALE):
        department = ("Engineering", "Administration", "Library")[number % 3]
        prefix = {"Engineering": "eng-ws", "Administration": "adm-ws", "Library": "lib-ws"}
        devices.append(
            Device(
                kind="stale",
                department=department,
                hostname=f"{prefix[department]}-{900 + number}",
                mac=_mac(rng, used),
                cmdb=True,
            )
        )
    for number in range(RETIRED):
        year = 2025 + rng.randrange(0, 2)
        devices.append(
            Device(
                kind="retired",
                department=DEPARTMENTS[number % 4],
                hostname=f"old-pc-{number + 1:03d}",
                mac=_mac(rng, used),
                cmdb=True,
                status="retired",
                retired_date=f"{year}-{rng.randrange(1, 9):02d}-{rng.randrange(1, 28):02d}",
                edr_seen=_ts(2026, 5, 1) + rng.randrange(0, 100 * DAY)
                if rng.random() < 0.3
                else None,
            )
        )

    number = 0
    for device in devices:
        if device.cmdb:
            number += 1
            device.asset_id = f"A{number:04d}"
        if device.kind in ("office", "server") and device.status == "active":
            if rng.random() < 0.7:
                device.edr_seen = _edr_seen(rng)
        elif device.kind == "shadow":
            device.edr_seen = _edr_seen(rng)
    return devices


def _edr_seen(rng: random.Random) -> int:
    if rng.random() < 0.06:  # a broken agent: the host is alive but the agent is not reporting
        return START + rng.randrange(0, 14 * DAY)
    return END - DAY + rng.randrange(0, DAY)


def _simulate_pool(pool: Pool, members: list[Device], rng: random.Random) -> None:
    """Hand out addresses day by day; every renewal may move the device to a different IP."""
    ips = [f"{pool.prefix}.{n}" for n in range(2, 255)]
    held: dict[str, int] = {}
    free_since = dict.fromkeys(ips, START - 10 * DAY)
    current: dict[int, str] = {}
    lease_start = dict.fromkeys(range(len(members)), START)
    for position, ip in enumerate(rng.sample(ips, len(members))):
        current[position] = ip
        held[ip] = position
    events = sorted(
        (START + day * DAY + members[position].slot * 3600, position)
        for day in range(DAYS)
        for position in range(len(members))
    )
    for when, position in events:
        old = current[position]
        members[position].timeline.append((old, lease_start[position], when))
        lease_start[position] = when
        if rng.random() >= pool.churn:
            continue
        candidates = [ip for ip in ips if ip not in held]
        if not candidates:
            continue
        just_freed = [ip for ip in candidates if free_since[ip] == when]
        if just_freed and rng.random() < 0.6:
            new = rng.choice(just_freed)
        else:
            candidates.sort(key=lambda ip: (-free_since[ip], ip))
            new = rng.choice(candidates[:8])
        del held[old]
        free_since[old] = when
        held[new] = position
        current[position] = new
    for position, device in enumerate(members):
        device.timeline.append((current[position], lease_start[position], END))
        device.rows = [[device.mac, ip, start, end] for ip, start, end in device.timeline]


def _ip_at(device: Device, when: int) -> str:
    starts = [start for _, start, _ in device.timeline]
    return device.timeline[bisect.bisect_right(starts, when) - 1][0]


def _counts(rng: random.Random, device: Device) -> list[int]:
    if not any(device.vuln):
        return [0, 0, 0, 0]
    counts = [max(0, v + rng.randint(-1, 1)) if v else 0 for v in device.vuln]
    if not any(counts):
        counts[3] = 1
    return counts


def _reported_hostname(rng: random.Random, hostname: str) -> str:
    draw = rng.random()
    if draw < 0.02:
        return f"win-{rng.getrandbits(32):08x}"
    if draw < 0.40:
        return f"{hostname.upper()}.campus.example.edu"
    return hostname


def _scan(
    rng: random.Random, device: Device, ip: str, start: int, end: int, status: str = "attributed"
) -> dict[str, Any]:
    pool = SCAN_POOLS[device.scan_pool]
    if device.auth_mode == "none":
        auth = "not-attempted"
    elif device.auth_mode == "failed" or (pool.name == EXPIRED_POOL and start >= CRED_EXPIRY):
        auth = "failed"
    else:
        auth = "failed" if rng.random() < 0.03 else "success"
    counts = _counts(rng, device) if auth == "success" else [0, 0, 0, 0]
    return {
        "start": start,
        "end": end,
        "ip": ip,
        "observed": device.mac if pool.instrumented else "",
        "host": _reported_hostname(rng, device.hostname),
        "auth": auth,
        "counts": counts,
        "mac": device.mac,
        "status": status,
        "pool": device.scan_pool,
        "dev": device,
    }


def _weekly_scans(devices: list[Device], rng: random.Random) -> list[dict[str, Any]]:
    scans = []
    for device in devices:
        if not device.scan_pool or device.reach <= 0:
            continue
        pool = SCAN_POOLS[device.scan_pool]
        for day in range(DAYS):
            midnight = START + day * DAY
            if datetime.fromtimestamp(midnight, UTC).weekday() != pool.weekday:
                continue
            if rng.random() >= device.reach:
                continue
            start = midnight + 3600 + rng.randrange(0, 3 * 3600 + 1800)
            end = start + 240 + rng.randrange(0, 600)
            if device.static_ip:
                if not device.active_from <= start < device.active_to:
                    continue
                ip = device.static_ip
            else:
                ip = _ip_at(device, start)
            scans.append(_scan(rng, device, ip, start, end))
    return scans


def _handoffs(devices: list[Device], pool: str) -> list[tuple[str, int, Device, Device, list[Any]]]:
    """Moments when one device's logged lease ends and another device's starts on the same IP."""
    by_ip: dict[str, list[tuple[int, int, Device, list[Any]]]] = {}
    for device in devices:
        if device.pool == pool:
            for row in device.rows:
                by_ip.setdefault(row[1], []).append((row[2], row[3], device, row))
    found = []
    for ip in sorted(by_ip):
        rows = sorted(by_ip[ip], key=lambda r: (r[0], r[1]))
        for first, second in zip(rows, rows[1:], strict=False):
            if first[1] == second[0] and first[2] is not second[2]:
                found.append((ip, second[0], first[2], second[2], first[3]))
    return found


def _pick(rng: random.Random, options: list[Any], count: int, used_ips: set[str]) -> list[Any]:
    chosen: list[Any] = []
    for option in rng.sample(options, len(options)):
        if option[0] not in used_ips:
            used_ips.add(option[0])
            chosen.append(option)
        if len(chosen) == count:
            return chosen
    raise RuntimeError("not enough lease handoffs to plant the requested defects")


def _plant_defects(
    devices: list[Device], scans: list[dict[str, Any]], rng: random.Random
) -> dict[str, Any]:
    used_ips: set[str] = set()
    low, high = WINDOW_START + DAY, END - 3 * DAY
    straddles = []
    for pool in OFFICE_POOLS:
        options = [h for h in _handoffs(devices, pool) if low <= h[1] <= high]
        for ip, when, earlier, _later, _row in _pick(rng, options, 2, used_ips):
            scan = _scan(rng, earlier, ip, when - 180, when + 300, "ambiguous")
            scan["mac"] = ""
            scans.append(scan)
            straddles.append(scan)
    overlaps = []
    options = [h for h in _handoffs(devices, "eng") if START + DAY <= h[1] <= high]
    for ip, when, _earlier, _later, row in _pick(rng, options, 2, used_ips):
        row[3] += OVERLAP_EXTENSION
        overlaps.append({"ip": ip, "at": iso(when)})
    conflicts = []
    candidates = sorted(
        (
            s
            for s in scans
            if s["pool"] in ("lab1", "lab2") and s["start"] >= WINDOW_START and s["dev"].cmdb
        ),
        key=lambda s: (s["start"], s["ip"]),
    )
    for scan in rng.sample(candidates, 3):
        victim = scan["dev"]
        row = next(r for r in victim.rows if r[1] == scan["ip"] and r[2] <= scan["start"] < r[3])
        peers = [d for d in devices if d.pool == victim.pool and d.cmdb and d.mac != victim.mac]
        row[0] = rng.choice(peers).mac
        scan["status"] = "mac-conflict"
        conflicts.append(scan)
    return {"straddles": straddles, "overlaps": overlaps, "conflicts": conflicts}


def _pct(part: int, whole: int) -> float:
    return round(100 * part / whole, 1) if whole else 0.0


def _truth(
    seed: int,
    devices: list[Device],
    scans: list[dict[str, Any]],
    static_rows: list[list[Any]],
    planted: dict[str, Any],
) -> dict[str, Any]:
    in_window = [s for s in scans if WINDOW_START <= s["start"] < END]
    stats: dict[str, dict[str, int]] = {}
    for s in in_window:
        if s["status"] != "ambiguous":
            entry = stats.setdefault(s["mac"], {"scans": 0, "successes": 0, "findings": 0})
            entry["scans"] += 1
            entry["successes"] += s["auth"] == "success"
            entry["findings"] += sum(s["counts"])

    keys = (
        "assets",
        "authenticated",
        "unauthenticated_only",
        "unscanned",
        "verified_clean",
        "unknown",
        "shadow",
        "stale_cmdb",
        "retired",
    )
    coverage = {d: dict.fromkeys(keys, 0) for d in DEPARTMENTS}
    for device in devices:
        row = coverage[device.department]
        if device.status == "retired":
            row["retired"] += 1
            continue
        if device.kind == "stale":
            row["stale_cmdb"] += 1
            continue
        entry = stats.get(device.mac)
        if entry and entry["successes"]:
            state = "authenticated"
        elif entry:
            state = "unauthenticated_only"
        else:
            state = "unscanned"
        row["assets"] += 1
        row[state] += 1
        row["shadow"] += device.kind == "shadow"
        if not (entry and entry["findings"]):
            row["verified_clean" if state == "authenticated" else "unknown"] += 1
    for row in coverage.values():
        row["authenticated_pct"] = _pct(row["authenticated"], row["assets"])

    # The naive view: the latest-starting logged record for an IP names its holder.
    latest: dict[str, tuple[int, int, str]] = {}
    for device in devices:
        for mac, ip, start, end in device.rows:
            if ip not in latest or (start, end, mac) > latest[ip]:
                latest[ip] = (start, end, mac)
    for mac, ip, start, end in static_rows:
        if ip not in latest or (start, end, mac) > latest[ip]:
            latest[ip] = (start, end, mac)
    cmdb = {d.mac: d for d in devices if d.cmdb}
    findings = dict.fromkeys(
        (
            "scans",
            "findings",
            "attributed_findings",
            "misattributed_findings",
            "moved_to_other_asset",
            "dropped_from_naive_report",
            "set_aside_findings",
            "set_aside_credited_by_naive",
        ),
        0,
    )
    naive_scans: dict[str, int] = {}
    naive_findings: dict[str, int] = {}
    for s in in_window:
        total = sum(s["counts"])
        naive_dev = cmdb.get(latest[s["ip"]][2])
        findings["scans"] += 1
        findings["findings"] += total
        if naive_dev is not None:
            naive_scans[naive_dev.asset_id] = naive_scans.get(naive_dev.asset_id, 0) + 1
            naive_findings[naive_dev.asset_id] = naive_findings.get(naive_dev.asset_id, 0) + total
        if s["status"] == "ambiguous":
            findings["set_aside_findings"] += total
            if naive_dev is not None:
                findings["set_aside_credited_by_naive"] += total
            continue
        findings["attributed_findings"] += total
        if latest[s["ip"]][2] != s["mac"]:
            findings["misattributed_findings"] += total
            if naive_dev is not None:
                findings["moved_to_other_asset"] += total
            else:
                findings["dropped_from_naive_report"] += total
    naive = {
        d: {"denominator": 0, "scanned": 0, "clean": 0, "same_scanned": 0, "same_clean": 0}
        for d in DEPARTMENTS
    }
    for device in devices:
        if device.cmdb and device.status == "active":
            row = naive[device.department]
            row["denominator"] += 1
            if naive_scans.get(device.asset_id):
                row["scanned"] += 1
                clean = naive_findings[device.asset_id] == 0
                row["clean"] += clean
                if device.kind != "stale":
                    row["same_scanned"] += 1
                    row["same_clean"] += clean
    compare_departments = {}
    for name, row in naive.items():
        cover = coverage[name]
        scanned_pct = _pct(row["scanned"], row["denominator"])
        same_scanned_pct = _pct(row["same_scanned"], cover["assets"])
        same_clean_pct = _pct(row["same_clean"], cover["assets"])
        compare_departments[name] = {
            "naive_denominator": row["denominator"],
            "naive_scanned": row["scanned"],
            "naive_clean": row["clean"],
            "naive_scanned_pct": scanned_pct,
            "naive_clean_pct": _pct(row["clean"], row["denominator"]),
            "verified_clean_pct": _pct(cover["verified_clean"], cover["assets"]),
            "naive_scanned_same_denominator_pct": same_scanned_pct,
            "naive_clean_same_denominator_pct": same_clean_pct,
            "coverage_change_pct": round(cover["authenticated_pct"] - same_scanned_pct, 1),
            "naive_minus_verified_clean_pts": round(
                same_clean_pct - _pct(cover["verified_clean"], cover["assets"]), 1
            ),
        }

    shadows = {}
    for device in devices:
        if device.kind == "shadow":
            ips = sorted(
                {r[1] for r in device.rows if r[2] < END and r[3] > WINDOW_START},
                key=lambda ip: tuple(int(p) for p in ip.split(".")),
            )
            shadows[device.mac] = {"department": device.department, "ips": ips}
    expired = [d.asset_id for d in devices if d.pool == EXPIRED_POOL]
    return {
        "seed": seed,
        "as_of": AS_OF,
        "window_days": WINDOW_DAYS,
        "scans": {
            s["id"]: {"mac": s["mac"], "status": s["status"]}
            for s in sorted(scans, key=lambda s: s["id"])
        },
        "coverage": coverage,
        "shadow": shadows,
        "compare": {"findings": findings, "departments": compare_departments},
        "planted": {
            "straddle_scan_ids": sorted(s["id"] for s in planted["straddles"]),
            "conflict_scan_ids": sorted(s["id"] for s in planted["conflicts"]),
            "overlapping_leases": sorted(planted["overlaps"], key=lambda o: o["ip"]),
            "stale_asset_ids": sorted(d.asset_id for d in devices if d.kind == "stale"),
            "shadow_macs": sorted(shadows),
            "expired_credential_subnet": f"{SCAN_POOLS[EXPIRED_POOL].prefix}.0/24",
            "expired_credential_asset_ids": sorted(expired),
            "credential_expired_at": iso(CRED_EXPIRY),
        },
    }


def _dhcp_mac(mac: str) -> str:
    return mac.upper().replace(":", "-")


def _edr_mac(mac: str) -> str:
    bare = mac.replace(":", "")
    return f"{bare[0:4]}.{bare[4:8]}.{bare[8:12]}"


def _write(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def generate_dataset(seed: int, out: Path) -> dict[str, int]:
    """Write the five CSVs and truth.json into `out`; return row counts."""
    rng = random.Random(seed)
    devices = _build_devices(rng)
    for pool in POOLS:
        _simulate_pool(pool, [d for d in devices if d.pool == pool.name], rng)
    scans = _weekly_scans(devices, rng)
    planted = _plant_defects(devices, scans, rng)

    scans.sort(key=lambda s: (s["start"], s["ip"], s["mac"], s["status"]))
    for number, scan in enumerate(scans, start=1):
        scan["id"] = f"SC{number:06d}"

    static_rows: list[list[Any]] = []
    for device in devices:
        if device.static_ip and device.cmdb:
            end = device.active_to if device.active_to < END else None
            start = device.active_from if device.active_from > START else STATIC_FROM
            static_rows.append([device.mac, device.static_ip, start, end])
    static_rows.sort(key=lambda r: (r[1], r[2]))

    out.mkdir(parents=True, exist_ok=True)
    cmdb_rows = [
        [d.asset_id, d.hostname, d.mac, d.department, d.status, d.retired_date]
        for d in devices
        if d.cmdb
    ]
    _write(
        out / "cmdb.csv",
        ["asset_id", "hostname", "mac", "department", "status", "retired_date"],
        sorted(cmdb_rows),
    )
    lease_rows = sorted(
        (iso(start), iso(end), ip, mac) for d in devices for mac, ip, start, end in d.rows
    )
    _write(
        out / "dhcp_leases.csv",
        ["mac", "ip", "lease_start", "lease_end"],
        [[_dhcp_mac(mac), ip, start, end] for start, end, ip, mac in lease_rows],
    )
    _write(
        out / "static_assignments.csv",
        ["ip", "mac", "assigned_from", "assigned_to"],
        [[ip, mac, iso(start), iso(end) if end else ""] for mac, ip, start, end in static_rows],
    )
    _write(
        out / "scans.csv",
        [
            "scan_id",
            "target_ip",
            "scan_start",
            "scan_end",
            "observed_mac",
            "reported_hostname",
            "auth_status",
            "critical",
            "high",
            "medium",
            "low",
        ],
        [
            [s["id"], s["ip"], iso(s["start"]), iso(s["end"]), s["observed"], s["host"], s["auth"]]
            + s["counts"]
            for s in scans
        ],
    )
    edr_rows = []
    for device in devices:
        if device.edr_seen is not None:
            agent = f"agt-{rng.getrandbits(40):010x}"
            host = device.hostname.upper() if rng.random() < 0.5 else device.hostname
            edr_rows.append([agent, host, _edr_mac(device.mac), iso(device.edr_seen)])
    _write(
        out / "edr_agents.csv",
        ["agent_id", "hostname", "mac", "last_seen"],
        sorted(edr_rows),
    )

    truth = _truth(seed, devices, scans, static_rows, planted)
    (out / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n")
    return {
        "cmdb assets": len(cmdb_rows),
        "dhcp leases": len(lease_rows),
        "static assignments": len(static_rows),
        "scans": len(scans),
        "edr agents": len(edr_rows),
    }
