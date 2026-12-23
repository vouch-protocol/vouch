#!/usr/bin/env python3
"""
Write the engagement grant's time vectors, test-vectors/engagement-grant/time/.

    python -I scripts/gen_engagement_time_vectors.py

Every expected value is computed here by a second implementation, CPython's
`zoneinfo`, reading the very TZif bytes the core's pinned `jiff-tzdb` crate
bundles (found in the cargo registry, or given with --jiff-tzdb). It never
reads the host's zone data. The core reads the same bytes with `jiff`, so a
vector passes only when two independent readers of one release agree.

Expected outcomes (allow, or a reason; accepted, or a code) are written by
hand in this file, from the design (docs/engagement/adr/001-engagement-grant.md
and the round 5 fixes). The generator checks its own computation agrees with
each one before writing, so the vectors encode intent, not just output.

The openings (round 8 X5) are computed by walking one second at a time
from the target's time, local time read through the window's recorded
offsets, and their schedules are checked to be the same in 2025b.

Two vectors need an older release on purpose: a grant built on 2025b for
America/Vancouver and America/Havana, which the 2026f core must refuse. Their
recorded schedules come from the `tzdata` Python package at release 2025b,
read as bytes, never through the host's zone path.

The generator refuses to run when the bundled release or its data file differ
from versions.json (written by scripts/gen_engagement_zone_names.py). A rerun
gives no diff. Standard library, plus the `tzdata` package for 2025b.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import io
import json
import math
import os
import re
import struct
import sys
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test-vectors" / "engagement-grant" / "time"
NS = 1_000_000_000
MIN_S = -62_135_596_800  # 0001-01-01T00:00:00Z
MAX_S = 253_402_300_799  # 9999-12-31T23:59:59Z
MIN_NS = MIN_S * NS
MAX_NS = MAX_S * NS + 999_999_999
EARLY_S = -30_610_224_000  # 1000-01-01T00:00:00Z
ZONE_DATA_MAX_S = 253_402_207_200  # jiff's last second, 9999-12-30T22:00:00Z
WEEK = 7 * 1440
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def fail(msg: str) -> None:
    sys.stderr.write(f"gen_engagement_time_vectors: {msg}\n")
    sys.exit(1)


# ---------------------------------------------------------------- zone data


class Data:
    """The release bundled by jiff-tzdb, read with zoneinfo."""

    def __init__(self, crate: Path):
        text = (crate / "tzname.rs").read_text(encoding="utf-8")
        m = re.search(r'VERSION: &str = "([0-9]{4}[a-z])";', text)
        if not m:
            fail("tzname.rs: no VERSION")
        self.release = m.group(1)
        self.index = {
            n: (int(a), int(b)) for n, a, b in re.findall(r'\(r"([^"]+)", (\d+)\.\.(\d+)\)', text)
        }
        self.blob = (crate / "concatenated-zoneinfo.dat").read_bytes()
        self.blob_sha = hashlib.sha256(self.blob).hexdigest()
        self.cache: Dict[str, Optional[ZoneInfo]] = {}

    def zone(self, name: str) -> Optional[ZoneInfo]:
        """None for UTC."""
        if name == "UTC":
            return None
        if name not in self.cache:
            a, b = self.index[name]
            self.cache[name] = ZoneInfo.from_file(io.BytesIO(self.blob[a:b]), key=name)
        return self.cache[name]


def zone_2025b(name: str) -> ZoneInfo:
    import importlib.resources

    import tzdata  # the 2025b release, read as bytes only

    if tzdata.IANA_VERSION != "2025b":
        fail(f"the tzdata package is {tzdata.IANA_VERSION}; these vectors need 2025b")
    data = importlib.resources.files("tzdata").joinpath("zoneinfo/" + name).read_bytes()
    return ZoneInfo.from_file(io.BytesIO(data), key=name)


def offset_at(z: Optional[ZoneInfo], s: int) -> int:
    if z is None:
        return 0
    # The zone database has no change before the year 1000, and datetime
    # cannot hold a local time before the year 1.
    s = max(s, EARLY_S)
    off = (EPOCH + timedelta(seconds=s)).astimezone(z).utcoffset()
    assert off is not None
    return int(off.total_seconds())


def abbr_at(z: Optional[ZoneInfo], s: int) -> str:
    if z is None:
        return "UTC"
    name = (EPOCH + timedelta(seconds=max(s, EARLY_S))).astimezone(z).tzname()
    assert name is not None
    return name


def fmt_offset(o: int) -> str:
    sign = "-" if o < 0 else "+"
    m = abs(o) // 60
    return f"{sign}{m // 60:02d}:{m % 60:02d}"


def iso(s: int) -> str:
    d = EPOCH + timedelta(seconds=s)
    return f"{d.year:04d}-{d.month:02d}-{d.day:02d}T{d.hour:02d}:{d.minute:02d}:{d.second:02d}Z"


def secs(text: str) -> int:
    """Whole seconds of a time written with Z or an offset."""
    d = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return int((d - EPOCH).total_seconds())


def fmt_reading_offset(o: int) -> str:
    """A local reading's offset: +HH:MM, or +HH:MM:SS when it is not whole
    minutes (local mean time before a zone's first rule, round 8 X19)."""
    if o % 60 == 0:
        return fmt_offset(o)
    sign = "-" if o < 0 else "+"
    a = abs(o)
    return f"{sign}{a // 3600:02d}:{(a % 3600) // 60:02d}:{a % 60:02d}"


def local_reading(name: str, z: Optional[ZoneInfo], s: int) -> str:
    off = offset_at(z, s)
    d = EPOCH + timedelta(seconds=s + off)
    wd = WEEKDAYS[d.weekday()]
    return f"{wd} {d.year:04d}-{d.month:02d}-{d.day:02d} {d.hour:02d}:{d.minute:02d}:{d.second:02d} {fmt_reading_offset(off)} ({abbr_at(z, s)}, {name})"


def local_or_none(name: str, z: Optional[ZoneInfo], s: int) -> Optional[str]:
    """The reading, or None where the core has none: past the zone data's
    range, or a local time outside 0001 to 9999."""
    if z is not None and s > ZONE_DATA_MAX_S:
        return None
    if not MIN_S <= s + offset_at(z, s) <= MAX_S:
        return None
    return local_reading(name, z, s)


def schedule(z: Optional[ZoneInfo], start: int, end: int) -> List[Tuple[int, int]]:
    """Offset changes over [start, end), found by sampling every 15 minutes
    and bisecting to the second. Empty for UTC."""
    if z is None:
        return []
    out = [(start, offset_at(z, start))]
    step = 900
    a = start
    while a < end:
        b = min(a + step, end - 1) if a + step >= end else a + step
        if b <= a:
            break
        if offset_at(z, b) != offset_at(z, a):
            lo, hi = a, b  # offset(lo) != offset(hi): find the first second at hi's side
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if offset_at(z, mid) == offset_at(z, lo):
                    lo = mid
                else:
                    hi = mid
            if hi < end and offset_at(z, hi) != out[-1][1]:
                out.append((hi, offset_at(z, hi)))
        a = b
    return out


def schedule_json(sch: List[Tuple[int, int]]) -> List[Dict[str, str]]:
    return [{"from": iso(f), "offset": fmt_offset(o)} for f, o in sch]


# ------------------------------------------------------------ weekly hours


def day_minute(text: str, until: bool) -> int:
    day, hm = text.split(" ")
    d = DAYS.index(day)
    h, m = int(hm[:2]), int(hm[3:])
    if until and d == 6 and (h, m) == (24, 0):
        return WEEK
    return d * 1440 + h * 60 + m


def weekly_set(value: Any) -> Set[int]:
    """The minutes an accepted weekly list covers, marked one by one. Each
    item is an arc or a shorthand object."""
    out: Set[int] = set()
    for arc in value:
        if "days" in arc:
            s = int(arc["start"][:2]) * 60 + int(arc["start"][3:])
            e = int(arc["end"][:2]) * 60 + int(arc["end"][3:])
            for day in arc["days"]:
                d = DAYS.index(day)
                until = d * 1440 + e if e > s else (d + 1) * 1440 + e
                for m in range(d * 1440 + s, until):
                    out.add(m % WEEK)
            continue
        f, u = day_minute(arc["from"], False), day_minute(arc["until"], True)
        if u > f:
            out.update(range(f, u))
        else:
            out.update(range(f, WEEK))
            out.update(range(0, u))
    return out


def fmt_minute(m: int) -> str:
    if m >= WEEK:
        return "sun 24:00"
    return f"{DAYS[m // 1440]} {(m % 1440) // 60:02d}:{m % 60:02d}"


def weekly_canonical(minutes: Set[int]) -> Optional[List[Dict[str, str]]]:
    if len(minutes) == WEEK:
        return None
    arcs = []
    m = 0
    while m < WEEK:
        if m in minutes:
            f = m
            while m < WEEK and m in minutes:
                m += 1
            arcs.append({"from": fmt_minute(f), "until": fmt_minute(m)})
        else:
            m += 1
    return arcs


# ----------------------------------------------------- the decision, again


class Grant:
    """One grant's time members, for the reference decision."""

    def __init__(self, data: Data, valid_from: str, valid_until: str, window: Dict[str, Any]):
        self.vf, self.vu = secs(valid_from), secs(valid_until)
        self.zname = window["timeZone"]
        self.z = data.zone(self.zname)
        self.ws, self.we = secs(window["start"]), secs(window["end"])
        self.weekly = weekly_set(window["weekly"]) if "weekly" in window else None
        self.pauses = [(secs(p["start"]), secs(p["end"])) for p in window.get("pauses", [])]
        self.max_run = window.get("maxRunMinutes")
        self.min_skew = window.get("minClockSkewSeconds")

    def local_minute(self, x: int) -> Optional[int]:
        s = x // NS
        local = x + offset_at(self.z, s) * NS
        if not MIN_NS <= local <= MAX_NS:
            return None
        return (local // (60 * NS) + 3 * 1440) % WEEK

    def check(self, t: int, skew: int, run: Optional[int]) -> Dict[str, Any]:
        needs = run is None and (
            bool(self.pauses) or self.max_run is not None or self.weekly is not None
        )

        def out(reason: Optional[str]) -> Dict[str, Any]:
            return {"reason": reason, "needsRunStart": needs}

        lo, hi = t - skew * NS, t + skew * NS
        if lo < MIN_NS or hi > MAX_NS:
            return out("time_invalid")
        # Brute force: both ends and every whole second between. Every bound
        # is a whole second, so nothing changes inside a second.
        pts = [lo, hi] + [k * NS for k in range(-((-lo) // NS), hi // NS + 1)]
        if any(not (self.vf * NS <= x < self.vu * NS) for x in pts):
            return out("outside_validity")
        if any(not (self.ws * NS <= x < self.we * NS) for x in pts):
            return out("outside_window")
        if self.weekly is not None:
            for x in pts:
                m = self.local_minute(x)
                if m is None:
                    return out("time_invalid")
                if m not in self.weekly:
                    return out("outside_weekly_hours")
        if any(ps * NS <= x < pe * NS for x in pts for ps, pe in self.pauses):
            return out("in_pause")
        if run is None:
            return out(None)
        if run > t or run < max(self.vf, self.ws) * NS:
            return out("run_start_invalid")
        if any(run < pe * NS <= hi for _, pe in self.pauses):
            return out("run_spans_pause")
        if self.weekly is not None:
            # Every instant from the run's start to t + skew: both ends,
            # every whole minute between, and each instant the offset changes.
            xs = [run, hi]
            k = run // (60 * NS) + 1
            while k * 60 * NS <= hi:
                xs.append(k * 60 * NS)
                k += 1
            prev = None
            for x in sorted(xs):
                o = offset_at(self.z, x // NS)
                if prev is not None and o != prev[1]:
                    a, b = prev[0] // NS, x // NS
                    while b - a > 1:
                        mid = (a + b) // 2
                        if offset_at(self.z, mid) == prev[1]:
                            a = mid
                        else:
                            b = mid
                    xs.append(b * NS)
                prev = (x, o)
            for x in xs:
                m = self.local_minute(x)
                if m is None:
                    return out("time_invalid")
                if m not in self.weekly:
                    return out("run_spans_pause")
        if self.max_run is not None and hi - run >= self.max_run * 60 * NS:
            return out("run_too_long")
        return out(None)


def status_edge(
    created: str,
    max_age: int,
    valid_until: Optional[str] = None,
    verification_skew: int = 0,
) -> int:
    """The status edge v of one status list (design section 6, round 17
    F17-1): the first instant at which verification would refuse it. That is
    one nanosecond after its newest proof's created plus the chain's smallest
    statusMaxAgeSeconds (status_stale), and one nanosecond after its
    validUntil plus verificationSkewSeconds, whichever is earlier."""
    edges = [(secs(created) + max_age) * NS + 1]
    if valid_until is not None:
        edges.append((secs(valid_until) + verification_skew) * NS + 1)
    return min(edges)


def check_with_status(
    g: "Grant", t: int, skew: int, run: Optional[int], v: Optional[int]
) -> Dict[str, Any]:
    """The time step with the grant's status edge (round 17 F17-1): the
    time step, then status_near_stale when t + skew is at or after v. Only
    the later end of the scan is checked, and the reason is last in step 3's
    list."""
    got = g.check(t, skew, run)
    if got["reason"] is None and v is not None and t + skew * NS >= v:
        got["reason"] = "status_near_stale"
    return got


def status_list_json(status: Dict[str, Any]) -> Dict[str, Any]:
    """The status list a group's status edge comes from, for people: the
    newest proof's created, the chain's smallest statusMaxAgeSeconds, and
    the list's validUntil with verificationSkewSeconds when given."""
    out: Dict[str, Any] = {
        "created": status["created"],
        "statusMaxAgeSeconds": status["max_age"],
    }
    if status.get("valid_until") is not None:
        out["validUntil"] = status["valid_until"]
        out["verificationSkewSeconds"] = status.get("verification_skew", 0)
    return out


def ns_of(text: str) -> int:
    """Exact nanoseconds of a target time (fraction and offset allowed)."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", text)
    if not m:
        fail(f"bad target time {text}")
    whole = secs(m.group(1) + m.group(3))
    frac = int((m.group(2) or "0").ljust(9, "0"))
    return whole * NS + frac


def swift_next_down(bound: str) -> Tuple[str, str]:
    """A Swift Date one Double step below a whole-second bound (round 15
    canon L1): the target time of its exact binary value floored to the
    nanosecond, as 3.8 asks, and the one the timeIntervalSince1970 path
    gives, whose addition of 978307200.0 rounds. Python's float is the same
    IEEE 754 binary64 as Swift's Double."""
    reference = secs("2001-01-01T00:00:00Z")
    below = math.nextafter(float(secs(bound) - reference), -math.inf)
    exact = (Fraction(below) + reference) * NS
    via_1970 = Fraction(below + float(reference)) * NS
    floored, rounded = math.floor(exact), math.floor(via_1970)
    if rounded != secs(bound) * NS or not 0 < secs(bound) * NS - floored < 1000:
        fail(f"swift_next_down({bound}): {floored} and {rounded}")
    return format_target(floored), format_target(rounded)


def float_bits(member: str, x: float) -> str:
    """The hex bits instantText takes for a binary64 or binary32 value."""
    return struct.pack(">d" if member == "binary64" else ">f", x).hex()


def float_of(member: str, bits: str) -> float:
    """The binary64 or binary32 value of hex bits, as a Python float, which
    holds every binary32 value exactly."""
    return struct.unpack(">d" if member == "binary64" else ">f", bytes.fromhex(bits))[0]


def round_binary32(x: float) -> float:
    """x rounded once to the nearest binary32, ties to even."""
    return struct.unpack(">f", struct.pack(">f", x))[0]


def cpp_double_minutes_gaps() -> Tuple[int, Fraction, int]:
    """Round 17 F17-10 (canon L4): how far before the window bound the C++
    double minutes value lies. Its exact value is the whole nanoseconds and
    the fraction of one returned first and second, and the floored answer,
    instantText's, the whole nanoseconds returned last."""
    d = 30155460.016666666
    bound = secs("2027-05-03T07:00:01Z") * NS
    gap = bound - Fraction(d) * 60 * NS
    whole = math.floor(gap)
    return whole, gap - whole, bound - math.floor(Fraction(d) * 60 * NS)


def cpp_double_minutes() -> Tuple[str, str]:
    """Round 16 canon M3 (F16-4): a C++ sys_time<duration<double,
    ratio<60>>> holding 30155460.016666666. Its exact value floored to the
    nanosecond, as instantText computes it, and what std::chrono::floor to
    nanoseconds gives: duration_cast multiplies by 6e10 in double, and that
    product is exactly the window's first second."""
    d = 30155460.016666666
    if float_bits("binary64", d) != "417cc22c40444444":
        fail(f"cpp_double_minutes: bits {float_bits('binary64', d)}")
    exact = Fraction(d) * 60 * NS
    floored = math.floor(exact)
    if exact - floored != Fraction(12955, 32768) or floored != 1809327600999999940:
        fail(f"cpp_double_minutes: exact value {exact}")
    product = d * 6e10
    if product != 1.809327601e18 or Fraction(product) != secs("2027-05-03T07:00:01Z") * NS:
        fail(f"cpp_double_minutes: double product {product!r}")
    return format_target(floored), format_target(int(product))


def cpp_float_seconds() -> Tuple[str, str]:
    """Round 16 canon M3 (F16-4): a C++ sys_time<duration<float>> holding
    1809332352 (bits 4ed7b071), exact as instantText reads it, and the
    nanoseconds a float multiply by 1e9 gives. Both factors are binary32
    values, so their product is exact in binary64 and rounds once to
    binary32."""
    f = float_of("binary32", "4ed7b071")
    if f != 1809332352.0 or round_binary32(1e9) != 1e9:
        fail(f"cpp_float_seconds: {f!r}")
    product = round_binary32(f * 1e9)
    if int(product) != 1809332420290281472:
        fail(f"cpp_float_seconds: float product {product!r}")
    return format_target(int(Fraction(f) * NS)), format_target(int(product))


# ------------------------------------------------------------------ cases


def window(
    zone: str,
    start: str,
    end: str,
    data: Data,
    weekly: Optional[Any] = None,
    pauses: Optional[List[Dict[str, str]]] = None,
    max_run: Optional[int] = None,
    min_skew: Optional[int] = None,
) -> Dict[str, Any]:
    """A canonical grant window, its schedule computed with zoneinfo."""
    w: Dict[str, Any] = {"timeZone": zone, "start": start, "end": end}
    if zone != "UTC":
        w["offsets"] = schedule_json(schedule(data.zone(zone), secs(start), secs(end)))
    if weekly is not None:
        canon = weekly_canonical(weekly_set(weekly))
        assert canon is not None
        w["weekly"] = canon
    if pauses:
        w["pauses"] = pauses
    if max_run is not None:
        w["maxRunMinutes"] = max_run
    if min_skew is not None:
        w["minClockSkewSeconds"] = min_skew
    return w


def utc(text: str) -> str:
    """A time written with an offset, as a grant time with Z."""
    return iso(secs(text))


def merged_pauses(spans: Sequence[Tuple[str, str]]) -> List[Dict[str, str]]:
    """Pauses in canonical form, from times written with any offset: in UTC
    with Z, sorted, and any two that overlap or touch merged into one."""
    out: List[Tuple[int, int]] = []
    for a, b in sorted((secs(a), secs(b)) for a, b in spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return [{"start": iso(a), "end": iso(b)} for a, b in out]


MON_FRI_9_17 = {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}


def decisions(data: Data) -> Dict[str, Any]:
    groups: List[Dict[str, Any]] = []

    def group(
        name: str,
        note: str,
        vf: str,
        vu: str,
        w: Dict[str, Any],
        checks: List[Tuple[str, Dict[str, Any], Optional[str]]],
        status: Optional[Dict[str, Any]] = None,
    ) -> None:
        g = Grant(data, vf, vu, w)
        v = None if status is None else status_edge(**status)
        out_checks = []
        for cname, target, intent in checks:
            t = ns_of(target["time"])
            tskew = target.get("clockSkewSeconds", 0)
            skew = max([tskew] + ([g.min_skew] if g.min_skew else []))
            run = ns_of(target["runStartedAt"]) if "runStartedAt" in target else None
            got = check_with_status(g, t, skew, run, v)
            if got["reason"] != intent:
                fail(
                    f"{name}/{cname}: the reference says {got['reason']}, the design says {intent}"
                )
            local = local_or_none(g.zname, g.z, t // NS)
            out_checks.append(
                {
                    "name": cname,
                    "target": target,
                    "local": local,
                    "expected": got,
                    "validAtTime": g.vf * NS <= t < g.vu * NS,
                }
            )
        out_group: Dict[str, Any] = {
            "name": name,
            "note": note,
            "validFrom": vf,
            "validUntil": vu,
            "window": w,
        }
        if status is not None and v is not None:
            out_group["statusList"] = status_list_json(status)
            out_group["statusEdge"] = format_target(v)
        out_group["checks"] = out_checks
        groups.append(out_group)

    ny = window(
        "America/New_York",
        "2026-03-02T05:00:00Z",
        "2026-03-14T05:00:00Z",
        data,
        weekly=[MON_FRI_9_17],
    )
    group(
        "e7_new_york_weekdays",
        "Section 6 table: Mon to Fri 09:00 to 17:00 across the 2026-03-08 change. A fixed -05:00 reading gets the Monday answers wrong.",
        "2026-03-01T00:00:00Z",
        "2026-03-31T00:00:00Z",
        ny,
        [
            ("fri_0930_est", {"time": "2026-03-06T14:30:00Z"}, None),
            ("mon_0930_edt", {"time": "2026-03-09T13:30:00Z"}, None),
            ("mon_1730_edt", {"time": "2026-03-09T21:30:00Z"}, "outside_weekly_hours"),
            ("mon_0859_edt", {"time": "2026-03-09T12:59:00Z"}, "outside_weekly_hours"),
            ("mon_1659_59_edt", {"time": "2026-03-09T20:59:59Z"}, None),
            ("mon_1700_edt", {"time": "2026-03-09T21:00:00Z"}, "outside_weekly_hours"),
            ("sat_1000", {"time": "2026-03-07T15:00:00Z"}, "outside_weekly_hours"),
            ("fraction_inside", {"time": "2026-03-09T20:59:59.999999999Z"}, None),
            ("offset_written_target", {"time": "2026-03-09T09:30:00-04:00"}, None),
            (
                "skew_reaches_1700",
                {"time": "2026-03-09T20:59:00Z", "clockSkewSeconds": 60},
                "outside_weekly_hours",
            ),
            ("skew_just_inside", {"time": "2026-03-09T20:58:59Z", "clockSkewSeconds": 60}, None),
            (
                "skew_reaches_0900_from_before",
                {"time": "2026-03-09T12:59:30Z", "clockSkewSeconds": 30},
                "outside_weekly_hours",
            ),
            ("skew_at_0900_edge", {"time": "2026-03-09T13:00:30Z", "clockSkewSeconds": 30}, None),
            ("before_window", {"time": "2026-03-02T04:59:59Z"}, "outside_window"),
            ("window_end_excluded", {"time": "2026-03-14T05:00:00Z"}, "outside_window"),
            ("before_validity", {"time": "2026-02-28T23:59:59Z"}, "outside_validity"),
            ("valid_until_excluded", {"time": "2026-03-31T00:00:00Z"}, "outside_validity"),
            ("needs_run_start_for_weekly", {"time": "2026-03-09T13:30:00Z"}, None),
        ],
    )

    lon_a = window(
        "Europe/London",
        "2026-03-22T00:00:00Z",
        "2026-11-01T00:00:00Z",
        data,
        weekly=[{"from": "sun 01:00", "until": "sun 02:00"}],
    )
    group(
        "e7_london_sunday_0100",
        "Section 6 table: Sun 01:00 to 02:00. On 2026-03-29 that hour is skipped; on 2026-10-25 it happens twice, and both are inside.",
        "2026-03-01T00:00:00Z",
        "2026-12-01T00:00:00Z",
        lon_a,
        [
            ("before_skip", {"time": "2026-03-29T00:59:59Z"}, "outside_weekly_hours"),
            ("skipped_hour", {"time": "2026-03-29T01:00:00Z"}, "outside_weekly_hours"),
            ("first_0130_bst", {"time": "2026-10-25T00:30:00Z"}, None),
            ("second_0130_gmt", {"time": "2026-10-25T01:30:00Z"}, None),
            ("0200_gmt", {"time": "2026-10-25T02:00:00Z"}, "outside_weekly_hours"),
            (
                "skew_across_skip",
                {"time": "2026-03-29T00:59:30Z", "clockSkewSeconds": 60},
                "outside_weekly_hours",
            ),
        ],
    )
    lon_b = window(
        "Europe/London",
        "2026-10-01T00:00:00Z",
        "2026-11-01T00:00:00Z",
        data,
        weekly=[{"from": "sun 00:00", "until": "sun 01:30"}],
    )
    group(
        "e7_london_sunday_0000_0130",
        "Section 6 table: Sun 00:00 to 01:30 on the day the 01:00 hour repeats.",
        "2026-10-01T00:00:00Z",
        "2026-11-01T00:00:00Z",
        lon_b,
        [
            ("first_0145_bst", {"time": "2026-10-25T00:45:00Z"}, "outside_weekly_hours"),
            ("second_0115_gmt", {"time": "2026-10-25T01:15:00Z"}, None),
            ("first_0100_bst", {"time": "2026-10-25T00:00:00Z"}, None),
        ],
    )

    for zone, start, end, checks, note in [
        (
            "Australia/Lord_Howe",
            "2026-09-01T00:00:00Z",
            "2026-11-01T00:00:00Z",
            [
                ("before_change_0930", {"time": "2026-10-02T23:00:00Z"}, None),
                ("before_change_0915", {"time": "2026-10-02T22:45:00Z"}, "outside_weekly_hours"),
                ("change_day_1000", {"time": "2026-10-03T23:00:00Z"}, None),
                ("after_change_0930", {"time": "2026-10-04T22:30:00Z"}, None),
                (
                    "after_change_0900_fixed_reading",
                    {"time": "2026-10-04T22:00:00Z"},
                    "outside_weekly_hours",
                ),
            ],
            "A 30-minute daylight saving change (+10:30 to +11:00).",
        ),
        (
            "Pacific/Chatham",
            "2026-09-01T00:00:00Z",
            "2026-11-01T00:00:00Z",
            [
                ("standard_1000", {"time": "2026-09-14T21:15:00Z"}, None),
                ("daylight_1000", {"time": "2026-09-28T20:15:00Z"}, None),
                (
                    "daylight_0900_by_old_offset",
                    {"time": "2026-09-28T19:15:00Z"},
                    "outside_weekly_hours",
                ),
            ],
            "A 45-minute offset (+12:45, then +13:45).",
        ),
        (
            "Pacific/Kiritimati",
            "2026-09-01T00:00:00Z",
            "2026-11-01T00:00:00Z",
            [
                ("mon_0930", {"time": "2026-09-06T19:30:00Z"}, None),
                (
                    "sun_1930_utc_is_mon_local",
                    {"time": "2026-09-06T19:30:00Z", "clockSkewSeconds": 5},
                    None,
                ),
                ("mon_0830", {"time": "2026-09-06T18:30:00Z"}, "outside_weekly_hours"),
            ],
            "UTC+14:00: a Sunday in UTC is Monday locally.",
        ),
        (
            "Asia/Kathmandu",
            "2026-09-01T00:00:00Z",
            "2026-11-01T00:00:00Z",
            [
                ("mon_0900", {"time": "2026-09-07T03:15:00Z"}, None),
                ("mon_0859", {"time": "2026-09-07T03:14:00Z"}, "outside_weekly_hours"),
            ],
            "A 45-minute offset (+05:45) with no changes.",
        ),
        (
            "Asia/Kolkata",
            "2026-09-01T00:00:00Z",
            "2026-11-01T00:00:00Z",
            [
                ("mon_0900", {"time": "2026-09-07T03:30:00Z"}, None),
                ("mon_1700", {"time": "2026-09-07T11:30:00Z"}, "outside_weekly_hours"),
            ],
            "A 30-minute offset (+05:30) with no changes.",
        ),
        (
            "America/Vancouver",
            "2026-10-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            [
                ("mon_0900_before", {"time": "2026-10-26T16:00:00Z"}, None),
                ("mon_0900_after_no_fallback", {"time": "2026-11-02T16:00:00Z"}, None),
                ("mon_1000_after", {"time": "2026-11-02T17:00:00Z"}, None),
                ("mon_0800_after", {"time": "2026-11-02T15:00:00Z"}, "outside_weekly_hours"),
            ],
            "A zone with a recent rule change: release 2026f keeps -07:00 after 2026-11-01.",
        ),
        (
            "America/Havana",
            "2026-10-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            [
                ("mon_0900_after_no_fallback", {"time": "2026-11-02T13:00:00Z"}, None),
                ("mon_0800_after", {"time": "2026-11-02T12:00:00Z"}, "outside_weekly_hours"),
            ],
            "A zone with a recent rule change: release 2026f keeps Cuba on -04:00 through 2027-11-07.",
        ),
    ]:
        w = window(
            zone,
            start,
            end,
            data,
            weekly=[MON_FRI_9_17]
            if zone != "Australia/Lord_Howe"
            else [
                {
                    "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                    "start": "09:30",
                    "end": "17:00",
                }
            ],
        )
        if zone in ("Pacific/Chatham",):
            w = window(
                zone,
                start,
                end,
                data,
                weekly=[
                    {
                        "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                        "start": "10:00",
                        "end": "17:00",
                    }
                ],
            )
        group(f"e7_{zone.lower().replace('/', '_')}", note, start, end, w, checks)

    # Skew across a daylight saving change, and the grant's minimum skew.
    ny_all = window(
        "America/New_York",
        "2026-03-01T05:00:00Z",
        "2026-03-31T04:00:00Z",
        data,
        weekly=[{"from": "sun 00:00", "until": "sun 03:00"}],
        min_skew=30,
    )
    group(
        "skew_across_change_with_grant_minimum",
        "Sun 00:00 to 03:00 local on 2026-03-08, when 02:00 EST jumps to 03:00 EDT; the grant asks for at least 30 seconds of skew.",
        "2026-03-01T00:00:00Z",
        "2026-03-31T04:00:00Z",
        ny_all,
        [
            (
                "just_before_jump_grant_skew",
                {"time": "2026-03-08T06:59:40Z"},
                "outside_weekly_hours",
            ),
            ("well_before_jump", {"time": "2026-03-08T06:59:00Z"}, None),
            ("after_jump", {"time": "2026-03-08T07:00:30Z"}, "outside_weekly_hours"),
            (
                "target_skew_larger",
                {"time": "2026-03-08T06:58:30Z", "clockSkewSeconds": 120},
                "outside_weekly_hours",
            ),
            ("window_start_edge_with_skew", {"time": "2026-03-01T05:00:10Z"}, "outside_window"),
            ("window_start_plus_skew", {"time": "2026-03-01T05:00:30Z"}, None),
        ],
    )

    # Runs, pauses, Y4 and Y5.
    utc_runs = window(
        "UTC",
        "2026-04-18T00:00:00Z",
        "2026-04-20T00:00:00Z",
        data,
        pauses=[{"start": "2026-04-18T12:00:00Z", "end": "2026-04-18T13:00:00Z"}],
        max_run=120,
    )
    group(
        "runs_pause_and_limit",
        "A pause ends every run that began before it; a run is shorter than maxRunMinutes (half-open).",
        "2026-04-18T00:00:00Z",
        "2026-04-20T00:00:00Z",
        utc_runs,
        [
            ("no_run_start", {"time": "2026-04-18T11:00:00Z"}, None),
            (
                "in_pause",
                {"time": "2026-04-18T12:30:00Z", "runStartedAt": "2026-04-18T11:00:00Z"},
                "in_pause",
            ),
            (
                "run_across_pause",
                {"time": "2026-04-18T13:30:00Z", "runStartedAt": "2026-04-18T11:30:00Z"},
                "run_spans_pause",
            ),
            (
                "new_run_after_pause",
                {"time": "2026-04-18T13:30:00Z", "runStartedAt": "2026-04-18T13:00:00Z"},
                None,
            ),
            (
                "pause_end_reached_by_skew",
                {
                    "time": "2026-04-18T11:59:30Z",
                    "runStartedAt": "2026-04-18T11:00:00Z",
                    "clockSkewSeconds": 30,
                },
                "in_pause",
            ),
            (
                "run_starts_inside_pause",
                {"time": "2026-04-18T13:10:00Z", "runStartedAt": "2026-04-18T12:30:00Z"},
                "run_spans_pause",
            ),
            (
                "exactly_max_run",
                {"time": "2026-04-18T16:00:00Z", "runStartedAt": "2026-04-18T14:00:00Z"},
                "run_too_long",
            ),
            (
                "just_under_max_run",
                {"time": "2026-04-18T15:59:59.999999999Z", "runStartedAt": "2026-04-18T14:00:00Z"},
                None,
            ),
            (
                "max_run_reached_by_skew",
                {
                    "time": "2026-04-18T15:59:30Z",
                    "runStartedAt": "2026-04-18T14:00:00Z",
                    "clockSkewSeconds": 30,
                },
                "run_too_long",
            ),
            (
                "run_starts_after_time",
                {"time": "2026-04-18T14:00:00Z", "runStartedAt": "2026-04-18T14:00:00.000000001Z"},
                "run_start_invalid",
            ),
            (
                "run_starts_before_window",
                {"time": "2026-04-18T01:00:00Z", "runStartedAt": "2026-04-17T23:59:59Z"},
                "run_start_invalid",
            ),
            (
                "run_starts_at_window_start",
                {"time": "2026-04-18T01:00:00Z", "runStartedAt": "2026-04-18T00:00:00Z"},
                None,
            ),
        ],
    )

    parent = window(
        "UTC",
        "2026-04-18T00:00:00Z",
        "2026-04-20T00:00:00Z",
        data,
        pauses=[{"start": "2026-04-18T12:00:00Z", "end": "2026-04-18T13:00:00Z"}],
    )
    child = window("UTC", "2026-04-18T14:00:00Z", "2026-04-20T00:00:00Z", data)
    run_target = {"time": "2026-04-18T15:00:00Z", "runStartedAt": "2026-04-18T11:00:00Z"}
    group(
        "e5_run_before_child_window_parent",
        "Round 5 Y4 (E5): the parent alone ends the run at its pause.",
        "2026-04-18T00:00:00Z",
        "2026-04-20T00:00:00Z",
        parent,
        [("run_under_parent", run_target, "run_spans_pause")],
    )
    group(
        "e5_run_before_child_window_child",
        "Round 5 Y4 (E5): the child's window starts after that pause, so the child carries no copy of it; the run began before the child's window, so the child refuses it on its own.",
        "2026-04-18T00:00:00Z",
        "2026-04-20T00:00:00Z",
        child,
        [
            ("run_under_parent", run_target, "run_start_invalid"),
            (
                "new_run_in_child",
                {"time": "2026-04-18T15:00:00Z", "runStartedAt": "2026-04-18T14:30:00Z"},
                None,
            ),
        ],
    )

    u1 = window(
        "America/New_York",
        "2027-03-08T14:00:00Z",
        "2027-03-19T21:00:00Z",
        data,
        weekly=[MON_FRI_9_17],
    )
    group(
        "u1_weekly_closure_ends_run",
        "Round 5 Y5 on U1's window: a run from Monday into Tuesday crosses the night's closure; a new run on Tuesday is in time.",
        "2027-03-08T14:00:00Z",
        "2027-03-19T21:00:00Z",
        u1,
        [
            (
                "tue_1000_edt",
                {"time": "2027-03-16T14:00:00Z", "runStartedAt": "2027-03-16T13:30:00Z"},
                None,
            ),
            (
                "run_mon_into_tue",
                {"time": "2027-03-16T13:30:00Z", "runStartedAt": "2027-03-15T13:00:00Z"},
                "run_spans_pause",
            ),
            (
                "new_run_tue",
                {"time": "2027-03-16T13:30:00Z", "runStartedAt": "2027-03-16T13:00:00Z"},
                None,
            ),
            (
                "run_across_dst_change_weekend",
                {"time": "2027-03-15T13:30:00Z", "runStartedAt": "2027-03-12T14:00:00Z"},
                "run_spans_pause",
            ),
            ("fri_1730_est", {"time": "2027-03-12T22:30:00Z"}, "outside_weekly_hours"),
            # Round 10 R10-17 (E7 across the March change): U1's end, 17:00
            # EDT on Friday 2027-03-19, is 21:00Z. U1's validUntil is the
            # same instant and validity is checked first, so here 21:00Z is
            # outside_validity; the next group shows outside_window.
            ("fri_165959_edt_last_second", {"time": "2027-03-19T20:59:59Z"}, None),
            ("fri_1700_edt_at_valid_until", {"time": "2027-03-19T21:00:00Z"}, "outside_validity"),
        ],
    )
    group(
        "r10_17_u1_window_end",
        "Round 10 R10-17 (E7): U1's window, with validity running past its end so the window's own bound decides. The end is 17:00 EDT on Friday 2027-03-19, which is 21:00Z after the March change (it would be 22:00Z at winter's -05:00). 20:59:59Z (16:59:59 EDT) is inside; 21:00:00Z is outside_window, and so is 20:59:59Z with one second of skew.",
        "2027-03-08T14:00:00Z",
        "2027-03-20T21:00:00Z",
        u1,
        [
            ("fri_165959_edt", {"time": "2027-03-19T20:59:59Z"}, None),
            ("fri_1700_edt", {"time": "2027-03-19T21:00:00Z"}, "outside_window"),
            (
                "fri_165959_edt_skew_1",
                {"time": "2027-03-19T20:59:59Z", "clockSkewSeconds": 1},
                "outside_window",
            ),
            ("fri_1800_edt", {"time": "2027-03-19T22:00:00Z"}, "outside_window"),
        ],
    )
    if secs(u1["end"]) != secs("2027-03-19T17:00:00-04:00") or secs(u1["end"]) == secs(
        "2027-03-19T17:00:00-05:00"
    ):
        fail("R10-17: U1's end is not 17:00 EDT")

    wrap = window(
        "UTC",
        "2026-04-01T00:00:00Z",
        "2026-05-01T00:00:00Z",
        data,
        weekly=[{"from": "sun 22:00", "until": "mon 06:00"}],
    )
    group(
        "y5_monday_split_is_no_closure",
        "Round 5 Y5: Sun 22:00 to Mon 06:00 is stored as two arcs split at Monday 00:00; a run across midnight continues.",
        "2026-04-01T00:00:00Z",
        "2026-05-01T00:00:00Z",
        wrap,
        [
            (
                "run_across_monday_split",
                {"time": "2026-04-06T01:00:00Z", "runStartedAt": "2026-04-05T22:30:00Z"},
                None,
            ),
            (
                "run_from_last_week",
                {"time": "2026-04-06T01:00:00Z", "runStartedAt": "2026-03-30T05:00:00Z"},
                "run_start_invalid",
            ),
            (
                "run_across_closure",
                {"time": "2026-04-12T23:00:00Z", "runStartedAt": "2026-04-06T05:00:00Z"},
                "run_spans_pause",
            ),
        ],
    )

    many = window(
        "UTC",
        "2026-04-18T00:00:00Z",
        "2026-04-19T00:00:00Z",
        data,
        pauses=[{"start": "2026-04-18T12:00:00Z", "end": "2026-04-18T12:00:30Z"}],
    )
    group(
        "z10_first_reason_in_list_order",
        "Round 5 Z10: when the scan fails at several instants, the reason is the first in step 3's list.",
        "2026-04-18T00:00:00Z",
        "2026-04-19T00:00:00Z",
        many,
        [
            (
                "pause_and_window_end",
                {"time": "2026-04-18T23:59:00Z", "clockSkewSeconds": 120},
                "outside_validity",
            ),
            (
                "pause_inside_scan",
                {"time": "2026-04-18T12:01:00Z", "clockSkewSeconds": 60},
                "in_pause",
            ),
            ("pause_just_ended", {"time": "2026-04-18T12:01:31Z", "clockSkewSeconds": 60}, None),
        ],
    )

    mixed = window(
        "UTC", "2026-04-13T00:00:00Z", "2026-04-20T09:01:00Z", data, weekly=[MON_FRI_9_17]
    )
    group(
        "z10_weekly_at_low_end_window_at_high_end",
        "Round 5 Z10: the skew scan fails the weekly hours at t - skew and the window at t + skew; the reason is outside_window, the earlier one in step 3's list.",
        "2026-04-01T00:00:00Z",
        "2026-05-01T00:00:00Z",
        mixed,
        [
            (
                "both_fail",
                {"time": "2026-04-20T09:00:30Z", "clockSkewSeconds": 60},
                "outside_window",
            ),
            (
                "both_fail_by_one_second",
                {"time": "2026-04-20T09:00:30Z", "clockSkewSeconds": 31},
                "outside_window",
            ),
            (
                "only_weekly_fails",
                {"time": "2026-04-20T09:00:10Z", "clockSkewSeconds": 30},
                "outside_weekly_hours",
            ),
            ("neither_fails", {"time": "2026-04-20T09:00:30Z", "clockSkewSeconds": 20}, None),
        ],
    )

    # Round 15 canon L1 (F15-4): a Swift Date one Double step below
    # 2027-05-03T07:00:00Z. Floored from its exact binary value, as a wrapper
    # must, it is 120 ns before the window's start; through
    # timeIntervalSince1970, whose addition rounds, it is the start itself.
    # The wrappers.json case that sends the Date waits for the wrappers; this
    # group pins the core's answer for each instant.
    swift_exact, swift_1970 = swift_next_down("2027-05-03T07:00:00Z")
    swift = window("UTC", "2027-05-03T07:00:00Z", "2027-05-10T07:00:00Z", data)
    group(
        "r15_swift_one_step_before_window_start",
        "Round 15 canon L1: Date(timeIntervalSinceReferenceDate: 831020400.0.nextDown) floored to the "
        "nanosecond is runStartedAt one step before window.start (run_start_invalid); the same Date "
        "through timeIntervalSince1970 rounds to window.start itself, which is allowed.",
        "2027-05-03T07:00:00Z",
        "2027-05-10T07:00:00Z",
        swift,
        [
            (
                "floored_from_reference_date",
                {"time": "2027-05-03T08:00:00Z", "runStartedAt": swift_exact},
                "run_start_invalid",
            ),
            (
                "through_time_interval_since_1970",
                {"time": "2027-05-03T08:00:00Z", "runStartedAt": swift_1970},
                None,
            ),
        ],
    )

    # Round 16 canon M3 (F16-4): C++ floating time points. Each runStartedAt
    # is what instantText gives for the native value, then what the obvious
    # std::chrono arithmetic gives. The wrappers.json cases that send the
    # sys_time wait for the wrappers; these groups pin the core's answer for
    # each instant.
    cpp_exact, cpp_chrono = cpp_double_minutes()
    cpp = window("UTC", "2027-05-03T07:00:01Z", "2027-05-10T07:00:00Z", data)
    group(
        "r16_cpp_double_minutes_before_window_start",
        "Round 16 canon M3: a C++ sys_time<duration<double, ratio<60>>> holding 30155460.016666666 "
        "(binary64 417cc22c40444444). Floored exactly through instantText it is runStartedAt 60 ns "
        "before window.start (run_start_invalid); std::chrono::floor to nanoseconds gives "
        "window.start itself, which is allowed.",
        "2027-05-03T07:00:01Z",
        "2027-05-10T07:00:00Z",
        cpp,
        [
            (
                "through_instant_text",
                {"time": "2027-05-03T07:05:00Z", "runStartedAt": cpp_exact},
                "run_start_invalid",
            ),
            (
                "through_chrono_floor",
                {"time": "2027-05-03T07:05:00Z", "runStartedAt": cpp_chrono},
                None,
            ),
        ],
    )
    float_exact, float_product = cpp_float_seconds()
    paused = window(
        "UTC",
        "2027-05-03T07:00:00Z",
        "2027-05-10T07:00:00Z",
        data,
        pauses=[{"start": "2027-05-03T08:00:00Z", "end": "2027-05-03T08:20:00Z"}],
    )
    group(
        "r16_cpp_float_seconds_across_a_pause",
        "Round 16 canon M3: a C++ sys_time<duration<float>> holding 1809332352 (binary32 "
        "4ed7b071). Exact through instantText it is runStartedAt inside the pause, so the run "
        "spans the pause's end (run_spans_pause); a float multiply by 1e9 gives an instant 68 s "
        "later, after the pause, which is allowed.",
        "2027-05-03T07:00:00Z",
        "2027-05-10T07:00:00Z",
        paused,
        [
            (
                "through_instant_text",
                {"time": "2027-05-03T08:25:00Z", "runStartedAt": float_exact},
                "run_spans_pause",
            ),
            (
                "through_float_multiply",
                {"time": "2027-05-03T08:25:00Z", "runStartedAt": float_product},
                None,
            ),
        ],
    )

    # Round 17 F17-1 (bypass M1): the status edge joins the skew scan at its
    # later end. A list created 12:00:00Z with statusMaxAgeSeconds 3600 is
    # stale from 13:00:00.000000001Z; with skew S the time step waits from S
    # seconds before that.
    day = window("UTC", "2027-03-16T00:00:00Z", "2027-03-17T00:00:00Z", data)
    aged = {"created": "2027-03-16T12:00:00Z", "max_age": 3600}
    group(
        "r17_1_status_near_stale",
        "Round 17 F17-1 (bypass M1): a status list whose newest proof was created at "
        "2027-03-16T12:00:00Z, under statusMaxAgeSeconds 3600, so verification refuses it from "
        "2027-03-16T13:00:00.000000001Z, the status edge. With skew S the time step denies "
        "status_near_stale from the edge minus S, where t + S reaches it; so a gateway clock up to "
        "S slow never tests on the list past its age limit. Only the later end of the scan is "
        "checked. statusEdge is an input here; verifyChain computes it from statusList.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        day,
        [
            (
                "skew_120_last_allowed",
                {"time": "2027-03-16T12:58:00Z", "clockSkewSeconds": 120},
                None,
            ),
            (
                "skew_120_one_nanosecond_later",
                {"time": "2027-03-16T12:58:00.000000001Z", "clockSkewSeconds": 120},
                "status_near_stale",
            ),
            (
                "skew_120_gateway_reads_1259_59",
                {"time": "2027-03-16T12:59:59Z", "clockSkewSeconds": 120},
                "status_near_stale",
            ),
            ("no_skew_last_allowed", {"time": "2027-03-16T13:00:00Z"}, None),
            ("no_skew_list_fresh", {"time": "2027-03-16T12:05:00Z"}, None),
            (
                "skew_1_at_the_edge_minus_one_second",
                {"time": "2027-03-16T12:59:59.000000001Z", "clockSkewSeconds": 1},
                "status_near_stale",
            ),
        ],
        status=aged,
    )
    group(
        "r17_1_status_near_stale_min_skew",
        "Round 17 F17-1: the same list under a grant with minClockSkewSeconds 120 and no target "
        "skew: the grant's own skew moves the wait 120 seconds earlier.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        window("UTC", "2027-03-16T00:00:00Z", "2027-03-17T00:00:00Z", data, min_skew=120),
        [
            ("last_allowed", {"time": "2027-03-16T12:58:00Z"}, None),
            ("near_stale", {"time": "2027-03-16T12:58:00.000000001Z"}, "status_near_stale"),
        ],
        status=aged,
    )
    group(
        "r17_1_status_list_valid_until",
        "Round 17 F17-1: a list with validUntil 2027-03-16T12:30:00Z under "
        "verificationSkewSeconds 60, so its status edge is 2027-03-16T12:31:00.000000001Z, "
        "earlier than its age limit. With target skew 120 the wait starts at "
        "2027-03-16T12:29:00.000000001Z.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        day,
        [
            (
                "skew_120_last_allowed",
                {"time": "2027-03-16T12:29:00Z", "clockSkewSeconds": 120},
                None,
            ),
            (
                "skew_120_near_stale",
                {"time": "2027-03-16T12:29:00.000000001Z", "clockSkewSeconds": 120},
                "status_near_stale",
            ),
            ("no_skew_last_allowed", {"time": "2027-03-16T12:31:00Z"}, None),
        ],
        status=dict(aged, valid_until="2027-03-16T12:30:00Z", verification_skew=60),
    )
    paused_day = window(
        "UTC",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        data,
        pauses=[{"start": "2027-03-16T13:00:01Z", "end": "2027-03-16T13:30:00Z"}],
        max_run=600,
    )
    group(
        "r17_1_status_near_stale_is_last",
        "Round 17 F17-1: status_near_stale is last in step 3's list, so every other time reason "
        "comes first. The same list (status edge 13:00:00.000000001Z), a pause from 13:00:01Z "
        "and a run limit of 600 minutes; every case but the last two is near stale too.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        paused_day,
        [
            (
                "pause_first",
                {
                    "time": "2027-03-16T12:59:30Z",
                    "clockSkewSeconds": 60,
                    "runStartedAt": "2027-03-16T12:00:00Z",
                },
                "in_pause",
            ),
            (
                "run_limit_first",
                {
                    "time": "2027-03-16T12:59:00.5Z",
                    "clockSkewSeconds": 60,
                    "runStartedAt": "2027-03-16T02:59:00Z",
                },
                "run_too_long",
            ),
            (
                "then_the_status_edge",
                {
                    "time": "2027-03-16T12:59:00.5Z",
                    "clockSkewSeconds": 60,
                    "runStartedAt": "2027-03-16T03:01:00Z",
                },
                "status_near_stale",
            ),
            (
                "allowed_before_the_edge",
                {
                    "time": "2027-03-16T12:58:00Z",
                    "clockSkewSeconds": 60,
                    "runStartedAt": "2027-03-16T03:01:00Z",
                },
                None,
            ),
            (
                "run_start_still_needed",
                {"time": "2027-03-16T12:58:00Z", "clockSkewSeconds": 60},
                None,
            ),
        ],
        status=aged,
    )

    edge = window("UTC", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", data)
    group(
        "range_edges",
        "An instant whose skew scan leaves the representable range is time_invalid.",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
        edge,
        [
            ("first_instant", {"time": "0001-01-01T00:00:00Z"}, None),
            (
                "first_instant_with_skew",
                {"time": "0001-01-01T00:00:00Z", "clockSkewSeconds": 1},
                "time_invalid",
            ),
            (
                "last_second_with_skew",
                {"time": "9999-12-31T23:59:58Z", "clockSkewSeconds": 2},
                "time_invalid",
            ),
            ("at_valid_until", {"time": "9999-12-31T23:59:59Z"}, "outside_validity"),
        ],
    )
    return {
        "description": "The time step of a decision for one grant (design 3.8 step 3, section 6, round 5 Y4, Y5, Z10), E7. Each group is one grant's validity and canonical window; each check is a target's time members and the expected reason (null is allow). The skew used is the larger of the target's clockSkewSeconds and the window's minClockSkewSeconds. A group with statusEdge is a grant with credentialStatus: statusEdge is the first instant at which verification would refuse its status list (section 6's v, from statusList, which is for people), and the step denies status_near_stale, last in its list, when time plus the skew is at or after it (round 17 F17-1). local is the target time read in the zone, for people. validAtTime is time in [validFrom, validUntil) with no skew.",
        "groups": groups,
    }


# ------------------------------------------------------------ openings


def format_target(x: int) -> str:
    """A target time in UTC: a fraction only when the instant has one,
    without trailing zeros."""
    s, frac = divmod(x, NS)
    if frac == 0:
        return iso(s)
    return iso(s)[:-1] + "." + f"{frac:09d}".rstrip("0") + "Z"


def ref_opening(
    g: Grant,
    window: Dict[str, Any],
    t: int,
    run: Optional[int],
    skew: int = 0,
    v: Optional[int] = None,
) -> Optional[Tuple[int, int]]:
    """Round 8 X5, by brute force: the longest [from, until) holding t in
    which the time step, with no skew and no run rules, allows every
    instant. Local time is read through the window's own recorded offsets.
    Every bound is a whole second, and every recorded offset whole minutes,
    so nothing changes inside a second: walk one second at a time. Round 9
    R9-1: until is then moved skew seconds earlier, from stays, and there is
    no opening when that leaves until at or before t. Round 10 R10-8: with a
    run start, there is no opening unless from <= run <= t. Round 17 F17-1:
    with a status edge v, until is the earlier of the span's end and v
    before the skew moves it."""
    sch = [
        (
            secs(e["from"]),
            int(e["offset"][0] + "1") * (int(e["offset"][1:3]) * 3600 + int(e["offset"][4:6]) * 60),
        )
        for e in window.get("offsets", [])
    ]

    def offset(x: int) -> int:
        o = sch[0][1] if sch else 0
        for f, off in sch:
            if f * NS <= x:
                o = off
        return o

    def allowed(x: int) -> bool:
        if not MIN_NS <= x <= MAX_NS:
            return False
        if not (g.vf * NS <= x < g.vu * NS and g.ws * NS <= x < g.we * NS):
            return False
        if g.weekly is not None:
            local = x + offset(x) * NS
            if (
                not MIN_NS <= local <= MAX_NS
                or (local // (60 * NS) + 3 * 1440) % WEEK not in g.weekly
            ):
                return False
        return not any(ps * NS <= x < pe * NS for ps, pe in g.pauses)

    if not allowed(t):
        return None
    k = t // NS
    lo = k
    while allowed((lo - 1) * NS):
        lo -= 1
    hi = k + 1
    while allowed(hi * NS):
        hi += 1
    frm, until = lo * NS, hi * NS
    if run is not None and not frm <= run <= t:
        return None
    if run is not None and g.max_run is not None:
        until = min(until, run + g.max_run * 60 * NS)
    if v is not None:
        until = min(until, v)
    until -= skew * NS
    return (frm, until) if t < until else None


def openings(data: Data) -> Dict[str, Any]:
    groups: List[Dict[str, Any]] = []

    def group(
        name: str,
        note: str,
        vf: str,
        vu: str,
        w: Dict[str, Any],
        checks: List[Tuple[str, Dict[str, str], Optional[Tuple[str, str]]]],
        status: Optional[Dict[str, Any]] = None,
    ) -> None:
        g = Grant(data, vf, vu, w)
        v = None if status is None else status_edge(**status)
        if g.z is not None:
            # These instants must not depend on the release: the host's
            # tzdata 2025b and the pinned 2026f give one schedule here.
            older = schedule(zone_2025b(g.zname), g.ws, g.we)
            if schedule_json(older) != w["offsets"]:
                fail(f"opening {name}: 2025b and {data.release} disagree on the schedule")
        out = []
        for cname, target, intent in checks:
            t = ns_of(target["time"])
            run = ns_of(target["runStartedAt"]) if "runStartedAt" in target else None
            # S as a decision takes it (round 9 R9-1).
            skew = max([target.get("clockSkewSeconds", 0)] + ([g.min_skew] if g.min_skew else []))
            got = ref_opening(g, w, t, run, skew, v)
            got_text = None if got is None else (format_target(got[0]), format_target(got[1]))
            if got_text != intent:
                fail(
                    f"opening {name}/{cname}: the reference says {got_text}, the design says {intent}"
                )
            # With no run and no skew, no opening exactly when the time step
            # refuses t with no skew; a run start and the skew only cut until.
            free = ref_opening(g, w, t, None)
            step = g.check(t, 0, None)["reason"]
            if (free is None) != (step is not None):
                fail(f"opening {name}/{cname}: the time step says {step}")
            if got is not None and (free is None or got[0] != free[0] or got[1] > free[1]):
                fail(f"opening {name}/{cname}: the run or the skew moved more than until")
            # Round 10 R10-8: with no skew, an opening exactly when the time
            # step with the same run start allows t.
            if (
                skew == 0
                and run is not None
                and (got is None) != (check_with_status(g, t, 0, run, v)["reason"] is not None)
            ):
                fail(
                    f"opening {name}/{cname}: the time step with the run start says {check_with_status(g, t, 0, run, v)['reason']}"
                )
            if got is not None:
                # The time step, with the same skew, run start and status
                # edge, refuses at until, and allows the second before it
                # when that second's skew scan starts at or after from.
                if check_with_status(g, got[1], skew, run, v)["reason"] is None:
                    fail(f"opening {name}/{cname}: the time step allows at until")
                last = got[1] - NS
                if (
                    last >= got[0] + skew * NS
                    and check_with_status(g, last, skew, run, v)["reason"] is not None
                ):
                    fail(f"opening {name}/{cname}: the time step refuses the second before until")
            opening = None if got_text is None else {"from": got_text[0], "until": got_text[1]}
            out.append(
                {
                    "name": cname,
                    "target": target,
                    "local": local_or_none(g.zname, g.z, t // NS),
                    "expected": {"opening": opening},
                }
            )
        out_group: Dict[str, Any] = {
            "name": name,
            "note": note,
            "validFrom": vf,
            "validUntil": vu,
            "window": w,
        }
        if status is not None and v is not None:
            out_group["statusList"] = status_list_json(status)
            out_group["statusEdge"] = format_target(v)
        out_group["checks"] = out
        groups.append(out_group)

    london = window(
        "Europe/London",
        "2027-10-17T00:00:00Z",
        "2027-11-14T00:00:00Z",
        data,
        weekly=[{"from": "sun 01:30", "until": "sun 02:00"}],
    )
    group(
        "london_fall_back_two_openings",
        "Round 8 X5 (canon M1): Sun 01:30 to 02:00 in London on 2027-10-31, when 01:00 to 02:00 happens twice. Read through the schedule, 00:30Z to 01:00Z is 01:30 to 01:59 BST (inside), 01:00Z to 01:30Z is 01:00 to 01:29 GMT (outside), and 01:30Z to 02:00Z is 01:30 to 01:59 GMT (inside again).",
        "2027-10-01T00:00:00Z",
        "2027-12-01T00:00:00Z",
        london,
        [
            (
                "first_opening",
                {"time": "2027-10-31T00:45:00Z"},
                ("2027-10-31T00:30:00Z", "2027-10-31T01:00:00Z"),
            ),
            (
                "first_opening_first_instant",
                {"time": "2027-10-31T00:30:00Z"},
                ("2027-10-31T00:30:00Z", "2027-10-31T01:00:00Z"),
            ),
            (
                "first_opening_last_instant",
                {"time": "2027-10-31T00:59:59.999999999Z"},
                ("2027-10-31T00:30:00Z", "2027-10-31T01:00:00Z"),
            ),
            ("closure_at_the_change", {"time": "2027-10-31T01:00:00Z"}, None),
            ("between_the_openings", {"time": "2027-10-31T01:15:00Z"}, None),
            (
                "second_opening",
                {"time": "2027-10-31T01:45:00Z"},
                ("2027-10-31T01:30:00Z", "2027-10-31T02:00:00Z"),
            ),
            ("after_the_arc", {"time": "2027-10-31T02:00:00Z"}, None),
            (
                "week_before_in_bst",
                {"time": "2027-10-24T00:45:00Z"},
                ("2027-10-24T00:30:00Z", "2027-10-24T01:00:00Z"),
            ),
            (
                "week_after_in_gmt",
                {"time": "2027-11-07T01:45:00Z"},
                ("2027-11-07T01:30:00Z", "2027-11-07T02:00:00Z"),
            ),
        ],
    )
    whole_hour = window(
        "Europe/London",
        "2027-10-17T00:00:00Z",
        "2027-11-14T00:00:00Z",
        data,
        weekly=[{"from": "sun 01:00", "until": "sun 02:00"}],
    )
    group(
        "london_repeated_hour_inside",
        "Round 8 X5: the hour London repeats on 2027-10-31 lies wholly inside Sun 01:00 to 02:00, so both readings make one opening across the change.",
        "2027-10-01T00:00:00Z",
        "2027-12-01T00:00:00Z",
        whole_hour,
        [
            (
                "in_bst",
                {"time": "2027-10-31T00:10:00Z"},
                ("2027-10-31T00:00:00Z", "2027-10-31T02:00:00Z"),
            ),
            (
                "in_gmt",
                {"time": "2027-10-31T01:50:00Z"},
                ("2027-10-31T00:00:00Z", "2027-10-31T02:00:00Z"),
            ),
        ],
    )
    spring = window(
        "Europe/London",
        "2027-03-20T00:00:00Z",
        "2027-04-10T00:00:00Z",
        data,
        weekly=[
            {"from": "sun 00:00", "until": "sun 01:00"},
            {"from": "sun 02:00", "until": "sun 03:00"},
        ],
    )
    group(
        "london_spring_forward_one_opening",
        "Round 8 X5: on 2027-03-28 London skips 01:00 to 02:00, so Sun 00:00 to 01:00 GMT and Sun 02:00 to 03:00 BST touch: one opening across the change.",
        "2027-03-01T00:00:00Z",
        "2027-05-01T00:00:00Z",
        spring,
        [
            (
                "before_the_change",
                {"time": "2027-03-28T00:30:00Z"},
                ("2027-03-28T00:00:00Z", "2027-03-28T02:00:00Z"),
            ),
            (
                "after_the_change",
                {"time": "2027-03-28T01:30:00Z"},
                ("2027-03-28T00:00:00Z", "2027-03-28T02:00:00Z"),
            ),
            (
                "a_week_before",
                {"time": "2027-03-21T00:30:00Z"},
                ("2027-03-21T00:00:00Z", "2027-03-21T01:00:00Z"),
            ),
        ],
    )
    split = window(
        "America/New_York",
        "2027-04-01T04:00:00Z",
        "2027-05-01T04:00:00Z",
        data,
        weekly=[
            {"from": "sun 22:00", "until": "sun 24:00"},
            {"from": "mon 00:00", "until": "mon 02:00"},
        ],
        max_run=90,
    )
    group(
        "monday_split_is_no_edge",
        "Round 8 X5: Sun 22:00 to Mon 02:00 in New York is stored as two arcs split at Monday 00:00. Asked on Sunday 2027-04-11 at 23:00 local, the opening runs from Sunday 22:00 to Monday 02:00 (02:00Z to 06:00Z). maxRunMinutes is 90, so a run from Sunday 22:00 is cut at 23:30, and Monday 00:00 is no new opening.",
        "2027-04-01T00:00:00Z",
        "2027-05-01T12:00:00Z",
        split,
        [
            (
                "sunday_2300",
                {"time": "2027-04-12T03:00:00Z"},
                ("2027-04-12T02:00:00Z", "2027-04-12T06:00:00Z"),
            ),
            (
                "monday_0000",
                {"time": "2027-04-12T04:00:00Z"},
                ("2027-04-12T02:00:00Z", "2027-04-12T06:00:00Z"),
            ),
            (
                "monday_0130",
                {"time": "2027-04-12T05:30:00Z"},
                ("2027-04-12T02:00:00Z", "2027-04-12T06:00:00Z"),
            ),
            ("monday_0200", {"time": "2027-04-12T06:00:00Z"}, None),
            (
                "run_cut_at_max_run",
                {"time": "2027-04-12T03:00:00Z", "runStartedAt": "2027-04-12T02:00:00Z"},
                ("2027-04-12T02:00:00Z", "2027-04-12T03:30:00Z"),
            ),
            (
                "run_at_its_limit",
                {"time": "2027-04-12T03:30:00Z", "runStartedAt": "2027-04-12T02:00:00Z"},
                None,
            ),
            (
                "run_start_with_fraction",
                {"time": "2027-04-12T03:00:00Z", "runStartedAt": "2027-04-12T02:00:00.25Z"},
                ("2027-04-12T02:00:00Z", "2027-04-12T03:30:00.25Z"),
            ),
            (
                "run_from_monday_0000",
                {"time": "2027-04-12T05:00:00Z", "runStartedAt": "2027-04-12T04:00:00Z"},
                ("2027-04-12T02:00:00Z", "2027-04-12T05:30:00Z"),
            ),
        ],
    )
    edges = window(
        "America/New_York",
        "2027-03-15T16:00:00Z",
        "2027-03-20T04:00:00Z",
        data,
        weekly=[MON_FRI_9_17],
        pauses=[{"start": "2027-03-16T15:00:00Z", "end": "2027-03-16T16:00:00Z"}],
    )
    group(
        "window_start_and_pause_end_as_from",
        "Round 8 X5: a (child) window that starts at 12:00 local, inside the Monday arc, opens at its start; a pause's end opens the rest of the arc.",
        "2027-03-01T00:00:00Z",
        "2027-04-01T00:00:00Z",
        edges,
        [
            (
                "monday_1300",
                {"time": "2027-03-15T17:00:00Z"},
                ("2027-03-15T16:00:00Z", "2027-03-15T21:00:00Z"),
            ),
            ("before_the_window", {"time": "2027-03-15T15:59:59Z"}, None),
            (
                "tuesday_1000_before_pause",
                {"time": "2027-03-16T14:00:00Z"},
                ("2027-03-16T13:00:00Z", "2027-03-16T15:00:00Z"),
            ),
            ("tuesday_1130_in_pause", {"time": "2027-03-16T15:30:00Z"}, None),
            (
                "tuesday_1200_pause_end",
                {"time": "2027-03-16T16:00:00Z"},
                ("2027-03-16T16:00:00Z", "2027-03-16T21:00:00Z"),
            ),
            (
                "friday_1600",
                {"time": "2027-03-19T20:00:00Z"},
                ("2027-03-19T13:00:00Z", "2027-03-19T21:00:00Z"),
            ),
            ("friday_2200_after_hours", {"time": "2027-03-20T02:00:00Z"}, None),
        ],
    )
    plain = window(
        "UTC",
        "2027-03-08T12:00:00Z",
        "2027-03-10T00:00:00Z",
        data,
        pauses=[{"start": "2027-03-08T14:00:00Z", "end": "2027-03-08T15:00:00Z"}],
    )
    group(
        "no_weekly_hours",
        "Round 8 X5: with no weekly hours, the window's bounds and the pauses are the only edges.",
        "2027-03-08T00:00:00Z",
        "2027-03-10T00:00:00Z",
        plain,
        [
            (
                "before_the_pause",
                {"time": "2027-03-08T13:00:00Z"},
                ("2027-03-08T12:00:00Z", "2027-03-08T14:00:00Z"),
            ),
            (
                "after_the_pause",
                {"time": "2027-03-09T12:00:00Z"},
                ("2027-03-08T15:00:00Z", "2027-03-10T00:00:00Z"),
            ),
            ("window_end", {"time": "2027-03-10T00:00:00Z"}, None),
        ],
    )
    # Round 9 R9-1 (bypass M1, canon M1): until moves S seconds earlier, so
    # the cut falls where the decisions stop; from does not move.
    bypass = window(
        "UTC",
        "2027-04-18T02:00:00Z",
        "2027-04-18T06:00:00Z",
        data,
        pauses=[{"start": "2027-04-18T03:00:00Z", "end": "2027-04-18T03:30:00Z"}],
        max_run=90,
        min_skew=120,
    )
    group(
        "skew_cuts_until",
        "Round 9 R9-1 (bypass M1): window 02:00Z to 06:00Z, pause 03:00Z to 03:30Z, maxRunMinutes 90, minClockSkewSeconds 120. until is the edge minus 120 seconds at a window end, a pause start and the run cap, where inScope with the same skew and run start first refuses; from is unchanged, even where inScope still refuses (02:00:30Z).",
        "2027-04-18T00:00:00Z",
        "2027-04-19T00:00:00Z",
        bypass,
        [
            (
                "window_end",
                {"time": "2027-04-18T05:57:00Z", "runStartedAt": "2027-04-18T05:00:00Z"},
                ("2027-04-18T03:30:00Z", "2027-04-18T05:58:00Z"),
            ),
            (
                "pause_start",
                {"time": "2027-04-18T02:57:00Z", "runStartedAt": "2027-04-18T02:00:00Z"},
                ("2027-04-18T02:00:00Z", "2027-04-18T02:58:00Z"),
            ),
            (
                "run_cap",
                {"time": "2027-04-18T05:27:00Z", "runStartedAt": "2027-04-18T04:00:00Z"},
                ("2027-04-18T03:30:00Z", "2027-04-18T05:28:00Z"),
            ),
            (
                "at_the_cut",
                {"time": "2027-04-18T05:58:00Z", "runStartedAt": "2027-04-18T05:00:00Z"},
                None,
            ),
            (
                "from_unchanged",
                {"time": "2027-04-18T02:00:30Z"},
                ("2027-04-18T02:00:00Z", "2027-04-18T02:58:00Z"),
            ),
            (
                "pause_end_as_from",
                {"time": "2027-04-18T03:45:00Z"},
                ("2027-04-18T03:30:00Z", "2027-04-18T05:58:00Z"),
            ),
        ],
    )
    # Round 10 R10-8 (canon L4): no opening for a run that inScope refuses.
    # Each null case gave an opening before round 10; the generator checks
    # that inScope with the same run start refuses each one.
    run_rules = window(
        "UTC",
        "2027-04-19T12:00:00Z",
        "2027-04-19T22:00:00Z",
        data,
        pauses=[{"start": "2027-04-19T15:00:00Z", "end": "2027-04-19T15:30:00Z"}],
        max_run=240,
    )
    group(
        "r10_8_run_start_outside_the_opening",
        "Round 10 R10-8 (canon L4): window 12:00Z to 22:00Z, pause 15:00Z to 15:30Z, maxRunMinutes 240. With runStartedAt there is no opening unless from <= runStartedAt <= time. A run from 14:30Z asked at 16:00Z spans the pause (it gave 15:30Z to 18:30Z before round 10); a run from before the window, or one after the time, gives null too. A run that starts exactly at from keeps its opening, cut at the run cap.",
        "2027-04-19T00:00:00Z",
        "2027-04-20T00:00:00Z",
        run_rules,
        [
            (
                "run_across_the_pause",
                {"time": "2027-04-19T16:00:00Z", "runStartedAt": "2027-04-19T14:30:00Z"},
                None,
            ),
            (
                "run_before_the_window",
                {"time": "2027-04-19T13:00:00Z", "runStartedAt": "2027-04-19T11:00:00Z"},
                None,
            ),
            (
                "run_after_the_time",
                {"time": "2027-04-19T13:00:00Z", "runStartedAt": "2027-04-19T13:30:00Z"},
                None,
            ),
            (
                "run_at_from",
                {"time": "2027-04-19T16:00:00Z", "runStartedAt": "2027-04-19T15:30:00Z"},
                ("2027-04-19T15:30:00Z", "2027-04-19T19:30:00Z"),
            ),
            (
                "run_at_the_time",
                {"time": "2027-04-19T16:00:00Z", "runStartedAt": "2027-04-19T16:00:00Z"},
                ("2027-04-19T15:30:00Z", "2027-04-19T20:00:00Z"),
            ),
            (
                "run_at_window_start",
                {"time": "2027-04-19T13:00:00Z", "runStartedAt": "2027-04-19T12:00:00Z"},
                ("2027-04-19T12:00:00Z", "2027-04-19T15:00:00Z"),
            ),
        ],
    )
    group(
        "r10_8_run_across_a_weekly_closure",
        "Round 10 R10-8: the New York grant above (Mon to Fri 09:00 to 17:00). A run from Monday 13:00 EDT asked on Tuesday 10:00 EDT crosses the night's closure, so there is no opening (it gave Tuesday 09:00 to 11:00 EDT before round 10). A new run on Tuesday keeps it.",
        "2027-03-01T00:00:00Z",
        "2027-04-01T00:00:00Z",
        edges,
        [
            (
                "run_from_monday",
                {"time": "2027-03-16T14:00:00Z", "runStartedAt": "2027-03-15T17:00:00Z"},
                None,
            ),
            (
                "run_from_tuesday_0900",
                {"time": "2027-03-16T14:00:00Z", "runStartedAt": "2027-03-16T13:00:00Z"},
                ("2027-03-16T13:00:00Z", "2027-03-16T15:00:00Z"),
            ),
            (
                "run_from_tuesday_0859",
                {"time": "2027-03-16T14:00:00Z", "runStartedAt": "2027-03-16T12:59:59Z"},
                None,
            ),
        ],
    )
    utc_day = window("UTC", "2027-03-19T09:00:00Z", "2027-03-19T17:00:00Z", data, min_skew=120)
    group(
        "utc_end_skew_120",
        "Round 9 R9-1 (canon M1): a UTC window ending 17:00Z with minClockSkewSeconds 120. inScope allows at 16:57:59Z and refuses from 16:58:00Z, where until falls.",
        "2027-03-19T00:00:00Z",
        "2027-03-20T00:00:00Z",
        utc_day,
        [
            (
                "last_second",
                {"time": "2027-03-19T16:57:59Z"},
                ("2027-03-19T09:00:00Z", "2027-03-19T16:58:00Z"),
            ),
            ("at_the_cut", {"time": "2027-03-19T16:58:00Z"}, None),
        ],
    )
    group(
        "target_skew_only",
        "Round 9 R9-1: the same grant without minClockSkewSeconds; the target's clockSkewSeconds 5 moves until 5 seconds earlier.",
        "2027-03-19T00:00:00Z",
        "2027-03-20T00:00:00Z",
        window("UTC", "2027-03-19T09:00:00Z", "2027-03-19T17:00:00Z", data),
        [
            (
                "skew_5",
                {"time": "2027-03-19T16:59:00Z", "clockSkewSeconds": 5},
                ("2027-03-19T09:00:00Z", "2027-03-19T16:59:55Z"),
            ),
        ],
    )
    # Round 17 F17-1 (bypass M1): until is the earlier of b and the status
    # edge v, minus S. Section 10's verify.json grant: a window of one whole
    # day, no weekly, a list created 12:00:00Z under statusMaxAgeSeconds 3600.
    day = window("UTC", "2027-03-16T00:00:00Z", "2027-03-17T00:00:00Z", data)
    aged = {"created": "2027-03-16T12:00:00Z", "max_age": 3600}
    run_1205 = {"time": "2027-03-16T12:05:00Z", "runStartedAt": "2027-03-16T12:05:00Z"}
    group(
        "r17_1_status_edge",
        "Round 17 F17-1 (bypass M1): the list's status edge is 2027-03-16T13:00:00.000000001Z. "
        "With no skew the opening ends there; with S 120 it ends 120 seconds earlier, at "
        "12:58:00.000000001Z, where the time step first denies status_near_stale. Round 16 gave the "
        "same until at S 120, and a gateway clock 120 s slow then tested on the list for up to "
        "120 s past its age limit. statusEdge is an input here; verifyChain computes it from "
        "statusList.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        day,
        [
            (
                "no_skew",
                run_1205,
                ("2027-03-16T00:00:00Z", "2027-03-16T13:00:00.000000001Z"),
            ),
            (
                "skew_120",
                dict(run_1205, clockSkewSeconds=120),
                ("2027-03-16T00:00:00Z", "2027-03-16T12:58:00.000000001Z"),
            ),
            (
                "skew_120_last_instant",
                {"time": "2027-03-16T12:58:00Z", "clockSkewSeconds": 120},
                ("2027-03-16T00:00:00Z", "2027-03-16T12:58:00.000000001Z"),
            ),
            (
                "skew_120_at_until",
                {"time": "2027-03-16T12:58:00.000000001Z", "clockSkewSeconds": 120},
                None,
            ),
            (
                "no_skew_at_the_edge",
                {"time": "2027-03-16T13:00:00.000000001Z"},
                None,
            ),
        ],
        status=aged,
    )
    group(
        "r17_1_status_edge_min_skew",
        "Round 17 F17-1 (the attacker's case): the same list under a grant with "
        "minClockSkewSeconds 120 and no target skew, asked at 12:10:00Z.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        window("UTC", "2027-03-16T00:00:00Z", "2027-03-17T00:00:00Z", data, min_skew=120),
        [
            (
                "asked_at_1210",
                {"time": "2027-03-16T12:10:00Z", "runStartedAt": "2027-03-16T12:10:00Z"},
                ("2027-03-16T00:00:00Z", "2027-03-16T12:58:00.000000001Z"),
            ),
        ],
        status=aged,
    )
    group(
        "r17_1_status_edge_valid_until",
        "Round 17 F17-1: a list with validUntil 2027-03-16T12:30:00Z under "
        "verificationSkewSeconds 60; its status edge is 12:31:00.000000001Z, before its age limit.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        day,
        [
            (
                "no_skew",
                run_1205,
                ("2027-03-16T00:00:00Z", "2027-03-16T12:31:00.000000001Z"),
            ),
            (
                "skew_120",
                dict(run_1205, clockSkewSeconds=120),
                ("2027-03-16T00:00:00Z", "2027-03-16T12:29:00.000000001Z"),
            ),
        ],
        status=dict(aged, valid_until="2027-03-16T12:30:00Z", verification_skew=60),
    )
    group(
        "r17_1_window_end_before_the_status_edge",
        "Round 17 F17-1: a window ending at 12:45:00Z, before the status edge: until is the window "
        "end minus S, as before round 17.",
        "2027-03-16T00:00:00Z",
        "2027-03-17T00:00:00Z",
        window("UTC", "2027-03-16T00:00:00Z", "2027-03-16T12:45:00Z", data),
        [
            (
                "skew_120",
                dict(run_1205, clockSkewSeconds=120),
                ("2027-03-16T00:00:00Z", "2027-03-16T12:43:00Z"),
            ),
        ],
        status=aged,
    )
    return {
        "description": "The current opening of one grant (round 8 X5, round 9 R9-1): the longest half-open span [from, until) holding the target's time in which the grant allows action, found with no skew and without the run rules: inside validity and the window, inside the weekly hours read through the window's recorded offsets, outside every pause. With runStartedAt, the opening is null unless from <= runStartedAt <= time (round 10 R10-8), so a run that inScope refuses has no opening; with maxRunMinutes too, the span ends no later than the run start plus maxRunMinutes. A group with statusEdge is a grant with credentialStatus, statusEdge the first instant at which verification would refuse its status list (section 6's v, from statusList, which is for people): until is then no later than statusEdge (round 17 F17-1). Then until is moved S seconds earlier, S the larger of the target's clockSkewSeconds and the window's minClockSkewSeconds; from does not move. null when the time step without skew and without the run rules refuses the time, or when until is then at or before the time. from and until are target times in UTC, with a fraction only when the instant has one (no trailing zeros). The canonical split at Monday 00:00 is never an edge. A chain's opening is the intersection of its grants' openings. Each group is one grant's validity and canonical window; local is the target time read in the zone, for people. The schedules here are the same in the host's tzdata 2025b and the pinned release.",
        "groups": groups,
    }


# ------------------------------------------------------ cutting pauses


class ChainRef:
    """A chain's time members, root first, for the reference timeEdges
    (round 17 F17-2). Local time is read through each grant's own recorded
    offsets, by brute force."""

    def __init__(self, data: Data, grants: List[Dict[str, Any]]):
        self.grants = [Grant(data, g["validFrom"], g["validUntil"], g["window"]) for g in grants]
        self.schedules = [
            [
                (
                    secs(e["from"]),
                    int(e["offset"][0] + "1")
                    * (int(e["offset"][1:3]) * 3600 + int(e["offset"][4:6]) * 60),
                )
                for e in g["window"].get("offsets", [])
            ]
            for g in grants
        ]

    def in_hours(self, x: int) -> bool:
        """x lies in the chain's hours: inside every grant's validity,
        window and weekly hours, with pauses ignored."""
        for g, sch in zip(self.grants, self.schedules):
            if not (g.vf * NS <= x < g.vu * NS and g.ws * NS <= x < g.we * NS):
                return False
            if g.weekly is not None:
                o = sch[0][1] if sch else 0
                for f, off in sch:
                    if f * NS <= x:
                        o = off
                local = x + o * NS
                if not MIN_NS <= local <= MAX_NS:
                    return False
                if (local // (60 * NS) + 3 * 1440) % WEEK not in g.weekly:
                    return False
        return True

    def allowed(self, x: int) -> bool:
        if not MIN_NS <= x <= MAX_NS or not self.in_hours(x):
            return False
        return not any(ps * NS <= x < pe * NS for g in self.grants for ps, pe in g.pauses)

    def opening(
        self, t: int, run: Optional[int], skew: int, v: Optional[int]
    ) -> Optional[Tuple[int, int]]:
        """The chain's opening, walking one second at a time: the longest
        [a, b) around t that every grant allows, with no opening unless
        a <= run <= t, b cut at the run start plus the smallest
        maxRunMinutes and at v, then moved S seconds earlier."""
        if not self.allowed(t):
            return None
        k = t // NS
        lo = k
        while self.allowed((lo - 1) * NS):
            lo -= 1
        hi = k + 1
        while self.allowed(hi * NS):
            hi += 1
        frm, until = lo * NS, hi * NS
        if run is not None and not frm <= run <= t:
            return None
        caps = [g.max_run for g in self.grants if g.max_run is not None]
        if run is not None and caps:
            until = min(until, run + min(caps) * 60 * NS)
        if v is not None:
            until = min(until, v)
        until -= skew * NS
        return (frm, until) if t < until else None

    def cutting(self) -> Dict[Tuple[int, int], bool]:
        """Every pause of every grant, and whether it shares an instant with
        the chain's hours: every whole second of the pause is looked at
        (every bound is a whole second, every offset whole minutes)."""
        out: Dict[Tuple[int, int], bool] = {}
        for g in self.grants:
            for ps, pe in g.pauses:
                if (ps, pe) not in out:
                    out[(ps, pe)] = any(self.in_hours(x * NS) for x in range(ps, pe))
        return out


CutCheck = Tuple[str, Dict[str, Any], Optional[Tuple[str, str]], Optional[str]]


def cutting_pauses(data: Data) -> Dict[str, Any]:
    chains: List[Dict[str, Any]] = []

    def chain(
        name: str,
        note: str,
        grants: List[Dict[str, Any]],
        checks: List[CutCheck],
        status: Optional[Dict[str, Any]] = None,
    ) -> None:
        ref = ChainRef(data, grants)
        for g, raw in zip(ref.grants, grants):
            if g.z is not None:
                older = schedule(zone_2025b(g.zname), g.ws, g.we)
                if schedule_json(older) != raw["window"]["offsets"]:
                    fail(f"cutting {name}: 2025b and {data.release} disagree on the schedule")
        cuts = ref.cutting()
        v = None if status is None else status_edge(**status)
        out = []
        for cname, target, intent_opening, intent_cut in checks:
            t = ns_of(target["time"])
            run = ns_of(target["runStartedAt"]) if "runStartedAt" in target else None
            skew = max(
                [target.get("clockSkewSeconds", 0)]
                + [g.min_skew for g in ref.grants if g.min_skew is not None]
            )
            got = ref.opening(t, run, skew, v)
            got_text = None if got is None else (format_target(got[0]), format_target(got[1]))
            if got_text != intent_opening:
                fail(
                    f"cutting {name}/{cname}: the reference opening is {got_text}, "
                    f"the design says {intent_opening}"
                )
            # A chain's opening is the intersection of its grants' own.
            parts = [
                ref_opening(g, raw["window"], t, run, skew, v) for g, raw in zip(ref.grants, grants)
            ]
            meet = None
            whole = [o for o in parts if o is not None]
            if len(whole) == len(parts):
                frm = max(o[0] for o in whole)
                until = min(o[1] for o in whole)
                meet = (frm, until) if frm <= t < until else None
            if meet != got:
                fail(f"cutting {name}/{cname}: the intersection of the openings is {meet}")
            starts = [ps for (ps, _), cut in cuts.items() if cut and ps * NS <= t]
            got_cut = iso(max(starts)) if starts else None
            if got_cut != intent_cut:
                fail(
                    f"cutting {name}/{cname}: the reference says {got_cut}, "
                    f"the design says {intent_cut}"
                )
            first = ref.grants[0]
            opening = None if got_text is None else {"from": got_text[0], "until": got_text[1]}
            out.append(
                {
                    "name": cname,
                    "target": target,
                    "local": local_or_none(first.zname, first.z, t // NS),
                    "expected": {"opening": opening, "lastCuttingPauseStart": got_cut},
                }
            )
        doc: Dict[str, Any] = {"name": name, "note": note, "grants": grants}
        if status is not None and v is not None:
            doc["statusList"] = status_list_json(status)
            doc["statusEdge"] = format_target(v)
        doc["checks"] = out
        chains.append(doc)

    def grant(vf: str, vu: str, w: Dict[str, Any]) -> Dict[str, Any]:
        return {"validFrom": vf, "validUntil": vu, "window": w}

    # A14-1's Singapore test: the window 2027-05-03 to 2027-05-31 local, Mon
    # to Fri 18:00 to 23:00, a pause every night 01:00 to 03:00, and the
    # client's freeze on Wednesday 2027-05-05 from 00:00 to 24:00 local. The
    # canonical pauses merge Wednesday's nightly pause into the freeze.
    sg = "Asia/Singapore"
    sg_start, sg_end = utc("2027-05-03T00:00:00+08:00"), utc("2027-05-31T00:00:00+08:00")
    freeze = ("2027-05-05T00:00:00+08:00", "2027-05-06T00:00:00+08:00")

    def nightly(extra: Sequence[Tuple[str, str]] = ()) -> List[Dict[str, str]]:
        spans = [
            (f"2027-05-{d:02d}T01:00:00+08:00", f"2027-05-{d:02d}T03:00:00+08:00")
            for d in range(3, 31)
        ]
        return merged_pauses(spans + [freeze] + list(extra))

    def weekdays(start: str) -> List[Dict[str, Any]]:
        return [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": start, "end": "23:00"}]

    vf, vu = "2027-05-01T00:00:00Z", "2027-06-01T00:00:00Z"

    def singapore(start: str, pauses: List[Dict[str, str]]) -> Dict[str, Any]:
        return grant(
            vf, vu, window(sg, sg_start, sg_end, data, weekly=weekdays(start), pauses=pauses)
        )

    root = singapore("18:00", nightly())
    chain(
        "a14_1_singapore",
        "A14-1's test (round 17 F17-2, bypass M2): Asia/Singapore, Mon to Fri 18:00 to 23:00, a "
        "pause every night 01:00 to 03:00, and a freeze on Wednesday 2027-05-05 from 00:00 to "
        "24:00 local. The nightly pauses lie wholly inside the weekly closure, so none cuts the "
        "hours; the freeze holds Wednesday's 18:00 to 23:00, so it does. Monday's standing "
        "approval (given at 2027-05-03T09:00:00Z, Monday 17:00) covers Tuesday's run, and "
        "Thursday's run waits for a fresh one, because the freeze started after the approval.",
        [root],
        [
            (
                "tuesday_1800",
                {"time": "2027-05-04T10:00:00Z"},
                ("2027-05-04T10:00:00Z", "2027-05-04T15:00:00Z"),
                None,
            ),
            ("one_second_before_the_freeze", {"time": "2027-05-04T15:59:59Z"}, None, None),
            ("freeze_start", {"time": "2027-05-04T16:00:00Z"}, None, "2027-05-04T16:00:00Z"),
            (
                "wednesday_1200_in_the_freeze",
                {"time": "2027-05-05T04:00:00Z"},
                None,
                "2027-05-04T16:00:00Z",
            ),
            (
                "thursday_1800",
                {"time": "2027-05-06T10:00:00Z"},
                ("2027-05-06T10:00:00Z", "2027-05-06T15:00:00Z"),
                "2027-05-04T16:00:00Z",
            ),
        ],
    )
    thursday = [("2027-05-06T18:00:00+08:00", "2027-05-06T19:00:00+08:00")]
    root_thu = singapore("18:00", nightly(thursday))
    child = singapore("20:00", nightly(thursday))
    chain(
        "a14_1_singapore_root_with_a_thursday_pause",
        "Round 17 F17-2: the Singapore root with one more pause, Thursday 18:00 to 19:00 local "
        "(2027-05-06T10:00:00Z to 11:00:00Z). Alone, the root's hours hold that hour, so at "
        "Thursday 20:00 the latest cutting pause is the Thursday one.",
        [root_thu],
        [
            (
                "thursday_2000",
                {"time": "2027-05-06T12:00:00Z"},
                ("2027-05-06T11:00:00Z", "2027-05-06T15:00:00Z"),
                "2027-05-06T10:00:00Z",
            ),
        ],
    )
    chain(
        "a14_1_singapore_chain",
        "Round 17 F17-2: the chain [R, G1], R the root with the Thursday pause and G1 with weekly "
        "hours Mon to Fri 20:00 to 23:00, carrying every root pause. The chain's hours are 20:00 "
        "to 23:00, so the Thursday 18:00 to 19:00 pause starts later than the freeze but cuts "
        "nothing: at Thursday 20:00 the latest cutting pause is still the freeze.",
        [root_thu, child],
        [
            (
                "thursday_2000",
                {"time": "2027-05-06T12:00:00Z"},
                ("2027-05-06T12:00:00Z", "2027-05-06T15:00:00Z"),
                "2027-05-04T16:00:00Z",
            ),
            (
                "thursday_1830_in_the_pause",
                {"time": "2027-05-06T10:30:00Z"},
                None,
                "2027-05-04T16:00:00Z",
            ),
        ],
    )
    chain(
        "pause_ending_where_the_hours_start",
        "Round 17 F17-2: a pause from 01:00 to 18:00 local on Friday 2027-05-07 ends exactly "
        "where the hours start, so it shares no instant with them and does not count. The "
        "opening starts at its end.",
        [
            singapore(
                "18:00", merged_pauses([("2027-05-07T01:00:00+08:00", "2027-05-07T18:00:00+08:00")])
            )
        ],
        [
            (
                "friday_1800",
                {"time": "2027-05-07T10:00:00Z"},
                ("2027-05-07T10:00:00Z", "2027-05-07T15:00:00Z"),
                None,
            ),
        ],
    )
    chain(
        "pause_ending_one_minute_into_the_hours",
        "Round 17 F17-2: the same pause ending at 18:01 local shares 18:00 to 18:01, so it counts.",
        [
            singapore(
                "18:00", merged_pauses([("2027-05-07T01:00:00+08:00", "2027-05-07T18:01:00+08:00")])
            )
        ],
        [
            (
                "friday_1801",
                {"time": "2027-05-07T10:01:00Z"},
                ("2027-05-07T10:01:00Z", "2027-05-07T15:00:00Z"),
                "2027-05-06T17:00:00Z",
            ),
        ],
    )
    no_weekly = grant(
        "2027-03-01T00:00:00Z",
        "2027-04-01T00:00:00Z",
        window(
            "UTC",
            "2027-03-08T00:00:00Z",
            "2027-03-13T00:00:00Z",
            data,
            pauses=[
                {"start": "2027-03-09T02:00:00Z", "end": "2027-03-09T03:00:00Z"},
                {"start": "2027-03-10T02:00:00Z", "end": "2027-03-10T03:00:00Z"},
            ],
        ),
    )
    chain(
        "no_weekly_hours",
        "Round 17 F17-2: a grant with no weekly hours: its hours are its validity and window, so "
        "every pause counts once it has started.",
        [no_weekly],
        [
            (
                "before_any_pause",
                {"time": "2027-03-09T01:59:59Z"},
                ("2027-03-08T00:00:00Z", "2027-03-09T02:00:00Z"),
                None,
            ),
            ("in_the_first", {"time": "2027-03-09T02:30:00Z"}, None, "2027-03-09T02:00:00Z"),
            (
                "between",
                {"time": "2027-03-09T12:00:00Z"},
                ("2027-03-09T03:00:00Z", "2027-03-10T02:00:00Z"),
                "2027-03-09T02:00:00Z",
            ),
            (
                "after_both",
                {"time": "2027-03-11T12:00:00Z"},
                ("2027-03-10T03:00:00Z", "2027-03-13T00:00:00Z"),
                "2027-03-10T02:00:00Z",
            ),
        ],
    )
    late_child = grant(
        "2027-03-01T00:00:00Z",
        "2027-04-01T00:00:00Z",
        window(
            "UTC",
            "2027-03-09T12:00:00Z",
            "2027-03-13T00:00:00Z",
            data,
            pauses=[{"start": "2027-03-10T02:00:00Z", "end": "2027-03-10T03:00:00Z"}],
        ),
    )
    chain(
        "pause_outside_a_grant_window",
        "Round 17 F17-2: the grant above with a sub-grant whose window starts at "
        "2027-03-09T12:00:00Z. The root's first pause lies outside the sub-grant's window, so it "
        "cuts nothing in the chain, and before the second starts there is no cutting pause.",
        [no_weekly, late_child],
        [
            (
                "after_the_first",
                {"time": "2027-03-09T13:00:00Z"},
                ("2027-03-09T12:00:00Z", "2027-03-10T02:00:00Z"),
                None,
            ),
            (
                "after_the_second",
                {"time": "2027-03-11T12:00:00Z"},
                ("2027-03-10T03:00:00Z", "2027-03-13T00:00:00Z"),
                "2027-03-10T02:00:00Z",
            ),
        ],
    )
    ny = grant(
        "2027-03-01T00:00:00Z",
        "2027-04-01T00:00:00Z",
        window(
            "America/New_York",
            "2027-03-08T05:00:00Z",
            "2027-03-20T04:00:00Z",
            data,
            weekly=[{"from": "mon 09:00", "until": "mon 10:00"}],
            pauses=[
                {"start": "2027-03-15T13:30:00Z", "end": "2027-03-15T13:45:00Z"},
                {"start": "2027-03-15T14:15:00Z", "end": "2027-03-15T14:30:00Z"},
            ],
        ),
    )
    chain(
        "new_york_hours_through_the_schedule",
        "Round 17 F17-2: New York, Mondays 09:00 to 10:00, across the 2027-03-14 change. On "
        "Monday 2027-03-15 (EDT, -04:00) the pause 13:30Z to 13:45Z is 09:30 to 09:45 and cuts "
        "the hours; the pause 14:15Z to 14:30Z is 10:15 to 10:30 and does not. Read at the "
        "window's first offset, -05:00, the answer would flip.",
        [ny],
        [
            (
                "monday_0915_edt",
                {"time": "2027-03-15T13:15:00Z"},
                ("2027-03-15T13:00:00Z", "2027-03-15T13:30:00Z"),
                None,
            ),
            ("monday_1100_edt", {"time": "2027-03-15T15:00:00Z"}, None, "2027-03-15T13:30:00Z"),
        ],
    )
    chain(
        "singapore_with_a_status_edge",
        "Round 17 F17-1 and F17-2 together: the Singapore root with a status list created at "
        "2027-05-06T10:30:00Z under statusMaxAgeSeconds 1800, so its status edge is "
        "2027-05-06T11:00:00.000000001Z. With clockSkewSeconds 60, Thursday's opening ends at "
        "10:59:00.000000001Z. lastCuttingPauseStart depends on neither the skew nor the list.",
        [root],
        [
            (
                "thursday_1830",
                {"time": "2027-05-06T10:30:00Z", "clockSkewSeconds": 60},
                ("2027-05-06T10:00:00Z", "2027-05-06T10:59:00.000000001Z"),
                "2027-05-04T16:00:00Z",
            ),
            (
                "at_until",
                {"time": "2027-05-06T10:59:00.000000001Z", "clockSkewSeconds": 60},
                None,
                "2027-05-04T16:00:00Z",
            ),
        ],
        status={"created": "2027-05-06T10:30:00Z", "max_age": 1800},
    )
    return {
        "description": "The time part of timeEdges for one grant and for chains (design section 6; round 17 F17-1 and F17-2). Each chain lists its grants, root first, each with its validity and canonical window. expected.opening is the chain's opening: the intersection of its grants' openings (openings.json), with until no later than statusEdge when the chain has one, then moved S seconds earlier, S the largest of the target's clockSkewSeconds and every grant's minClockSkewSeconds. expected.lastCuttingPauseStart is the latest start, at or before time, of a pause of any grant that shares an instant with the chain's hours, or null. The chain's hours are the instants inside every grant's validity, window and weekly hours read through that grant's own recorded offsets, with pauses ignored. It depends on neither runStartedAt nor the skew, and is given whether the opening is null or not. Item 14 reads it (A14-1): a standing approval given at instant A starts a run at R only when lastCuttingPauseStart at R is null or earlier than A. statusEdge (from statusList, which is for people) is an input here; verifyChain computes it. local is the time read in the root's zone, for people. Every expected value is computed by brute force, one second at a time, and checked against the intent written in the generator.",
        "chains": chains,
    }


# ----------------------------------------------------------- schedules


def schedules(data: Data) -> Dict[str, Any]:
    cases = []

    def computed(
        name: str, zone: str, start: str, end: str, note: str, intent_entries: Optional[int] = None
    ) -> None:
        sch = schedule(data.zone(zone), secs(start), secs(end))
        for _f, o in sch:
            assert o % 60 == 0 and abs(o) <= 14 * 3600, (zone, o)
        if intent_entries is not None and len(sch) != intent_entries:
            fail(f"{name}: {len(sch)} entries, the design expects {intent_entries}")
        reading = [
            {"from": iso(f), "local": local_reading(zone, data.zone(zone), f)} for f, _ in sch
        ]
        cases.append(
            {
                "name": name,
                "note": note,
                "timeZone": zone,
                "start": start,
                "end": end,
                "expected": {
                    "offsets": schedule_json(sch) if zone != "UTC" else None,
                    "localStarts": reading,
                },
            }
        )

    computed(
        "u1_new_york",
        "America/New_York",
        "2027-03-08T14:00:00Z",
        "2027-03-19T21:00:00Z",
        "U1: -05:00 from the start, -04:00 from 2027-03-14T07:00:00Z.",
        2,
    )
    sch = schedule(
        data.zone("America/New_York"), secs("2027-03-08T14:00:00Z"), secs("2027-03-19T21:00:00Z")
    )
    if schedule_json(sch) != [
        {"from": "2027-03-08T14:00:00Z", "offset": "-05:00"},
        {"from": "2027-03-14T07:00:00Z", "offset": "-04:00"},
    ]:
        fail("U1's schedule differs from the design's")
    computed(
        "u2_kolkata",
        "Asia/Kolkata",
        "2026-05-04T03:30:00Z",
        "2026-05-15T11:30:00Z",
        "U2: one entry, +05:30.",
        1,
    )
    computed(
        "london_year",
        "Europe/London",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "Both of 2026's changes.",
        3,
    )
    computed(
        "lord_howe",
        "Australia/Lord_Howe",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "30-minute changes.",
        3,
    )
    computed(
        "chatham",
        "Pacific/Chatham",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "+12:45 and +13:45.",
        3,
    )
    computed(
        "kiritimati",
        "Pacific/Kiritimati",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "+14:00, no change.",
        1,
    )
    computed(
        "kathmandu",
        "Asia/Kathmandu",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "+05:45, no change.",
        1,
    )
    computed(
        "vancouver_2026f",
        "America/Vancouver",
        "2026-10-01T00:00:00Z",
        "2026-12-01T00:00:00Z",
        "Release 2026f: no fall back on 2026-11-01 (only the abbreviation changes, so no entry).",
        1,
    )
    computed(
        "havana_2026f",
        "America/Havana",
        "2026-10-01T00:00:00Z",
        "2026-12-01T00:00:00Z",
        "Release 2026f: Cuba stays on -04:00.",
        1,
    )
    computed(
        "casablanca_2026",
        "Africa/Casablanca",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "Morocco's 2026 changes in release 2026f.",
    )
    computed(
        "edmonton_2026",
        "America/Edmonton",
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "Alberta in release 2026f.",
    )
    computed(
        "transition_at_start",
        "America/New_York",
        "2026-03-08T07:00:00Z",
        "2026-03-09T00:00:00Z",
        "A change exactly at the window's start is the first entry's offset, not a second entry.",
        1,
    )
    computed(
        "transition_at_end",
        "America/New_York",
        "2026-03-01T00:00:00Z",
        "2026-03-08T07:00:00Z",
        "A change exactly at the window's end is outside the window.",
        1,
    )
    computed(
        "transition_one_second_before_end",
        "America/New_York",
        "2026-03-01T00:00:00Z",
        "2026-03-08T07:00:01Z",
        "A change one second before the end is inside.",
        2,
    )

    refusals = [
        {
            "name": "lmt_not_whole_minutes",
            "timeZone": "America/New_York",
            "start": "1883-11-01T00:00:00Z",
            "end": "1883-12-01T00:00:00Z",
            "expected": {"code": "time_zone_offset_unsupported", "path": "/w/offsets"},
            "note": "Local mean time before 1883-11-18 is -04:56:02.",
        },
        {
            "name": "forty_years",
            "timeZone": "America/New_York",
            "start": "2000-01-01T00:00:00Z",
            "end": "2040-01-01T00:00:00Z",
            "expected": {"code": "list_too_long", "path": "/w/offsets"},
            "note": "80 changes; the schedule holds at most 64 entries.",
        },
        {
            "name": "past_zone_data",
            "timeZone": "Europe/Berlin",
            "start": "9999-12-01T00:00:00Z",
            "end": "9999-12-31T00:00:00Z",
            "expected": {"code": "time_invalid", "path": "/w/offsets"},
            "note": "The zone data ends at 9999-12-30T22:00:00Z.",
        },
    ]
    off = offset_at(data.zone("America/New_York"), secs("1883-11-01T00:00:00Z"))
    if off % 60 == 0:
        fail("New York's 1883 offset is whole minutes; pick another refusal case")
    n = len(
        schedule(
            data.zone("America/New_York"),
            secs("2000-01-01T00:00:00Z"),
            secs("2040-01-01T00:00:00Z"),
        )
    )
    if n <= 64:
        fail(f"forty_years gives {n} entries")

    # Recorded schedules the validator recomputes.
    def rec(
        name: str,
        zone: str,
        start: str,
        end: str,
        offsets: Any,
        release: str,
        intent: Optional[str],
        note: str,
        path: str = "/w/offsets",
    ) -> Dict[str, Any]:
        c = {
            "name": name,
            "note": note,
            "timeZone": zone,
            "start": start,
            "end": end,
            "offsets": offsets,
            "recordedRelease": release,
        }
        c["expected"] = {"ok": True} if intent is None else {"code": intent, "path": path}
        return c

    van_old = schedule_json(
        schedule(
            zone_2025b("America/Vancouver"),
            secs("2026-10-01T00:00:00Z"),
            secs("2026-12-01T00:00:00Z"),
        )
    )
    if van_old != [
        {"from": "2026-10-01T00:00:00Z", "offset": "-07:00"},
        {"from": "2026-11-01T09:00:00Z", "offset": "-08:00"},
    ]:
        fail(f"2025b Vancouver schedule is {van_old}, not what section 6 says")
    hav_old = schedule_json(
        schedule(
            zone_2025b("America/Havana"), secs("2026-10-01T00:00:00Z"), secs("2026-12-01T00:00:00Z")
        )
    )
    if len(hav_old) != 2:
        fail(f"2025b Havana schedule is {hav_old}")
    van_new = schedule_json(
        schedule(
            data.zone("America/Vancouver"),
            secs("2026-10-01T00:00:00Z"),
            secs("2026-12-01T00:00:00Z"),
        )
    )
    oji_new = schedule_json(
        schedule(
            data.zone("America/Ojinaga"), secs("2023-06-01T00:00:00Z"), secs("2023-07-01T00:00:00Z")
        )
    )
    oji_old = [{"from": "2023-06-01T00:00:00Z", "offset": "-06:00"}]
    if oji_new == oji_old:
        fail("Ojinaga's 2026f schedule equals the old one")
    ny_win = ("2027-03-08T14:00:00Z", "2027-03-19T21:00:00Z")
    ny_ok = schedule_json(schedule(data.zone("America/New_York"), secs(ny_win[0]), secs(ny_win[1])))
    checks = [
        rec(
            "vancouver_built_on_2025b",
            "America/Vancouver",
            "2026-10-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            van_old,
            "2025b",
            "time_zone_rules_changed",
            "Section 6: a grant built on 2025b records -08:00 from 2026-11-01T09:00:00Z; release 2026f says -07:00 throughout.",
        ),
        rec(
            "havana_built_on_2025b",
            "America/Havana",
            "2026-10-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            hav_old,
            "2025b",
            "time_zone_rules_changed",
            "Cuba fell back on 2026-11-01 in 2025b; 2026f keeps -04:00.",
        ),
        rec(
            "ojinaga_before_2022g",
            "America/Ojinaga",
            "2023-06-01T00:00:00Z",
            "2023-07-01T00:00:00Z",
            oji_old,
            "2022f",
            "time_zone_rules_changed",
            "Per the 2022g entry of the 2026f NEWS file, Ojinaga was -06:00 all year before 2022g split America/Ciudad_Juarez from it; 2026f says -05:00 in summer 2023.",
        ),
        rec(
            "vancouver_2026f_matches",
            "America/Vancouver",
            "2026-10-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            van_new,
            "2026f",
            None,
            "The schedule this core computes.",
        ),
        rec(
            "older_release_same_schedule",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            ny_ok,
            "2025b",
            None,
            "When the schedules agree, the release does not matter.",
        ),
        rec(
            "newer_release_differs",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            [{"from": ny_win[0], "offset": "-05:00"}],
            "2027a",
            "time_zone_data_outdated",
            "A grant built on a newer release that differs: this core is out of date.",
        ),
        rec(
            "same_release_differs",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            [{"from": ny_win[0], "offset": "-05:00"}],
            "2026f",
            "time_zone_rules_changed",
            "A schedule that differs under the same release is refused the same way.",
        ),
        rec(
            "first_not_window_start",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            [{"from": "2027-03-08T14:00:01Z", "offset": "-05:00"}, ny_ok[1]],
            "2026f",
            "not_canonical",
            "The first entry starts at the window's start.",
            "/w/offsets/0/from",
        ),
        rec(
            "entry_at_window_end",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            ny_ok + [{"from": ny_win[1], "offset": "-05:00"}],
            "2026f",
            "not_canonical",
            "Every entry lies inside the window.",
            "/w/offsets/2/from",
        ),
        rec(
            "unsorted",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            [ny_ok[1], ny_ok[0]],
            "2026f",
            "not_canonical",
            "Sorted by from.",
            "/w/offsets/1/from",
        ),
        rec(
            "neighbours_alike",
            "America/New_York",
            ny_win[0],
            ny_win[1],
            [ny_ok[0], {"from": "2027-03-10T00:00:00Z", "offset": "-05:00"}],
            "2026f",
            "not_canonical",
            "No two neighbours hold the same offset.",
            "/w/offsets/1/offset",
        ),
        rec(
            "minus_zero",
            "Europe/London",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [{"from": "2026-01-05T00:00:00Z", "offset": "-00:00"}],
            "2026f",
            "time_offset_unknown",
            "-00:00 is never written.",
            "/w/offsets/0/offset",
        ),
        rec(
            "beyond_14",
            "Pacific/Kiritimati",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [{"from": "2026-01-05T00:00:00Z", "offset": "+14:30"}],
            "2026f",
            "time_offset_out_of_range",
            "At most 14:00.",
            "/w/offsets/0/offset",
        ),
        rec(
            "short_offset",
            "Asia/Kolkata",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [{"from": "2026-01-05T00:00:00Z", "offset": "+5:30"}],
            "2026f",
            "time_invalid",
            "Offsets are +HH:MM.",
            "/w/offsets/0/offset",
        ),
        rec(
            "from_with_offset",
            "Asia/Kolkata",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [{"from": "2026-01-05T05:30:00+05:30", "offset": "+05:30"}],
            "2026f",
            "not_canonical",
            "from is a canonical grant time.",
            "/w/offsets/0/from",
        ),
        rec(
            "extra_member",
            "Asia/Kolkata",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [{"from": "2026-01-05T00:00:00Z", "offset": "+05:30", "abbreviation": "IST"}],
            "2026f",
            "unknown_member",
            "Exactly from and offset.",
            "/w/offsets/0/abbreviation",
        ),
        rec(
            "empty",
            "Asia/Kolkata",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [],
            "2026f",
            "missing_window_offsets",
            "An empty schedule is missing.",
        ),
        rec(
            "not_a_list",
            "Asia/Kolkata",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            {"from": "2026-01-05T00:00:00Z", "offset": "+05:30"},
            "2026f",
            "wrong_type",
            "A list.",
        ),
        rec(
            "sixty_five",
            "Asia/Kolkata",
            "2026-01-05T00:00:00Z",
            "2026-01-10T00:00:00Z",
            [
                {
                    "from": iso(secs("2026-01-05T00:00:00Z") + i),
                    "offset": "+05:30" if i % 2 == 0 else "+05:00",
                }
                for i in range(65)
            ],
            "2026f",
            "list_too_long",
            "At most 64 entries.",
        ),
    ]
    return {
        "description": "The zone's offset schedule over a window (design 3.3.12). computed: the schedule a builder writes for [start, end), and each entry's local reading. refused: windows whose schedule cannot be written; the path is relative to a window at /w. recorded: schedules a validator recomputes, with the release the grant records.",
        "computed": cases,
        "refused": refusals,
        "recorded": checks,
    }


# ------------------------------------------------------- grant times


TIME_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|([+-])([0-9]{2}):([0-9]{2}))",
    re.ASCII,
)


def ref_time(s: str) -> Optional[Tuple[int, int, bool, bool]]:
    """The core's grammar: (UTC nanoseconds, offset seconds, has a fraction,
    is -00:00), or None."""
    import calendar
    from datetime import date

    m = TIME_RE.fullmatch(s)
    if not m:
        return None
    y, mo, d, h, mi, se = (int(m.group(i)) for i in range(1, 7))
    if not (1 <= y <= 9999 and 1 <= mo <= 12 and h <= 23 and mi <= 59 and se <= 59):
        return None
    if not 1 <= d <= calendar.monthrange(y, mo)[1]:
        return None
    if m.group(8) == "Z":
        off, minus_zero = 0, False
    else:
        oh, om = int(m.group(10)), int(m.group(11))
        if oh > 23 or om > 59:
            return None
        off = (oh * 3600 + om * 60) * (-1 if m.group(9) == "-" else 1)
        minus_zero = m.group(9) == "-" and oh == 0 and om == 0
    days = date(y, mo, d).toordinal() - date(1970, 1, 1).toordinal()
    frac = int((m.group(7) or "0").ljust(9, "0"))
    ns = (days * 86400 + h * 3600 + mi * 60 + se - off) * NS + frac
    if not MIN_NS <= ns <= MAX_NS:
        return None
    return ns, off, m.group(7) is not None, minus_zero


def ref_grant_input(s: str) -> Dict[str, Any]:
    r = ref_time(s)
    if r is None:
        return {"code": "time_invalid"}
    ns, off, frac, mz = r
    # Round 14 F14-9: an all-zero fraction is the whole second; only a
    # non-zero one is refused. Offsets are whole minutes, so the instant has
    # a fraction exactly when its nanoseconds do.
    if frac and ns % NS != 0:
        return {"code": "time_fraction_not_allowed"}
    if abs(off) > 14 * 3600:
        return {"code": "time_offset_out_of_range"}
    if mz:
        return {"code": "time_offset_unknown"}
    return {
        "utc": iso(ns // NS),
        "offsetSeconds": off,
        "canonical": s.endswith("Z") and len(s) == 20,
    }


def ref_local(text: str, z: Optional[ZoneInfo]) -> Optional[Dict[str, Any]]:
    """A local time written without an offset (round 6 V21), read in zone z
    with zoneinfo: {"unique": seconds, "offset": seconds}, {"repeated": True}
    or {"skipped": True}; None when the text is not such a local time. A
    local time is unique when both folds give one offset; when they differ,
    it is repeated if both readings convert back to the same wall time, and
    skipped otherwise."""
    if len(text) != 19 or ref_time(text + "Z") is None:
        return None
    local = secs(text + "Z")
    if z is None:
        return {"unique": local, "offset": 0}
    naive = datetime.fromisoformat(text)
    d0, d1 = naive.replace(tzinfo=z, fold=0), naive.replace(tzinfo=z, fold=1)
    o0, o1 = d0.utcoffset(), d1.utcoffset()
    assert o0 is not None and o1 is not None
    if o0 == o1:
        off = int(o0.total_seconds())
        return {"unique": local - off, "offset": off}

    def back(d: datetime) -> bool:
        return d.astimezone(UTC).astimezone(z).replace(tzinfo=None) == naive

    if back(d0) and back(d1):
        return {"repeated": True}
    return {"skipped": True}


def ref_grant(s: str) -> Dict[str, Any]:
    r = ref_grant_input(s)
    if "code" in r:
        return r
    if not r["canonical"]:
        return {"code": "not_canonical"}
    return {"utc": r["utc"]}


def ref_target(s: str) -> Dict[str, Any]:
    r = ref_time(s)
    if r is None:
        return {"code": "time_invalid"}
    ns, off, _, mz = r
    if abs(off) > 14 * 3600:
        return {"code": "time_offset_out_of_range"}
    if mz:
        return {"code": "time_offset_unknown"}
    return {"ns": str(ns)}


def ref_offset(s: str) -> Dict[str, Any]:
    if not re.fullmatch(r"[+-][0-9]{2}:[0-5][0-9]", s, re.ASCII):
        return {"code": "time_invalid"}
    mag = int(s[1:3]) * 3600 + int(s[4:6]) * 60
    if mag > 14 * 3600:
        return {"code": "time_offset_out_of_range"}
    if s[0] == "-" and mag == 0:
        return {"code": "time_offset_unknown"}
    return {"seconds": -mag if s[0] == "-" else mag}


def checked(
    kind: str, cases: Sequence[Tuple[str, Optional[str]]], ref: Callable[[str], Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Each case is (input, the design's code or None for accepted)."""
    out = []
    for text, intent in cases:
        got = ref(text)
        if got.get("code") != intent:
            fail(f"{kind} {text!r}: the reference says {got}, the design says {intent}")
        out.append({"input": text, "expected": got})
    return out


def grant_times(data: Data) -> Dict[str, Any]:
    common: List[Tuple[str, Optional[str]]] = [
        ("2027-03-08T14:00:00Z", None),
        ("0001-01-01T00:00:00Z", None),
        ("9999-12-31T23:59:59Z", None),
        ("1970-01-01T00:00:00Z", None),
        ("1969-12-31T23:59:59Z", None),
        ("2024-02-29T12:00:00Z", None),
        ("2023-02-29T12:00:00Z", "time_invalid"),
        ("1900-02-29T00:00:00Z", "time_invalid"),
        ("2000-02-29T00:00:00Z", None),
        ("2027-03-08T09:00:00-05:00", None),
        ("2027-03-08T14:00:00+00:00", None),
        ("2027-03-08T23:59:59+14:00", None),
        ("2027-03-08T00:00:00-14:00", None),
        ("2027-03-08T00:00:00+14:01", "time_offset_out_of_range"),
        ("2027-03-08T00:00:00-23:59", "time_offset_out_of_range"),
        ("2027-03-08T00:00:00+24:00", "time_invalid"),
        ("2027-03-08T00:00:00+05:60", "time_invalid"),
        ("2027-03-08T14:00:00-00:00", "time_offset_unknown"),
        ("2027-03-08T14:00:00.5Z", "time_fraction_not_allowed"),
        # Round 14 F14-9 (conformance L1): an all-zero fraction with Z or an
        # offset is the whole second (JavaScript's toISOString writes .000Z,
        # .NET's round-trip format .0000000); never canonical.
        ("2027-03-08T14:00:00.000000000Z", None),
        ("2027-03-08T14:00:00.000Z", None),
        ("2027-03-08T14:00:00.0000000+05:30", None),
        ("2027-03-08T14:00:00.000000001Z", "time_fraction_not_allowed"),
        ("2027-03-08T14:00:00.0000000000Z", "time_invalid"),
        ("2027-03-08T14:00:00.Z", "time_invalid"),
        ("2027-03-08T14:00:00", "time_invalid"),
        ("2027-02-01T03:30:00.000", "time_invalid"),
        ("2027-03-08T14:00Z", "time_invalid"),
        ("2027-03-08t14:00:00z", "time_invalid"),
        ("2027-03-08 14:00:00Z", "time_invalid"),
        ("2027-03-08T14:00:60Z", "time_invalid"),
        ("2016-12-31T23:59:60Z", "time_invalid"),
        ("2027-03-08T24:00:00Z", "time_invalid"),
        ("0000-12-31T23:59:59Z", "time_invalid"),
        ("0001-01-01T00:00:00+00:01", "time_invalid"),
        ("9999-12-31T23:59:59-00:01", "time_invalid"),
        ("+2027-03-08T14:00:00Z", "time_invalid"),
        ("2027-3-8T14:00:00Z", "time_invalid"),
        ("２０２７-03-08T14:00:00Z", "time_invalid"),
        ("2027-03-08T14:00:00+0500", "time_invalid"),
        ("2027-03-08T14:00:00+05", "time_invalid"),
        ("2027-03-08T14:00:00Z ", "time_invalid"),
        ("", "time_invalid"),
    ]
    validator_only = [
        (
            t,
            i if i is not None else (None if t.endswith("Z") and len(t) == 20 else "not_canonical"),
        )
        for t, i in common
    ]
    targets: List[Tuple[str, Optional[str]]] = [
        ("2027-03-08T14:00:00Z", None),
        ("2027-03-08T14:00:00.000000001Z", None),
        ("2027-03-08T14:00:00.123456789+05:30", None),
        ("2027-03-08T14:00:00.5-14:00", None),
        ("0001-01-01T00:00:00Z", None),
        ("9999-12-31T23:59:59.999999999Z", None),
        ("1969-12-31T23:59:59.999999999Z", None),
        ("2027-03-08T14:00:00.5+14:01", "time_offset_out_of_range"),
        ("2027-03-08T14:00:00.5-00:00", "time_offset_unknown"),
        ("2027-03-08T14:00:00.1234567890Z", "time_invalid"),
        ("2027-03-08T14:00:00", "time_invalid"),
    ]
    offsets: List[Tuple[str, Optional[str]]] = [
        ("+00:00", None),
        ("+05:30", None),
        ("+05:45", None),
        ("-03:30", None),
        ("+14:00", None),
        ("-14:00", None),
        ("+14:01", "time_offset_out_of_range"),
        ("-15:00", "time_offset_out_of_range"),
        ("+99:00", "time_offset_out_of_range"),
        ("-00:00", "time_offset_unknown"),
        ("+05:60", "time_invalid"),
        ("+5:30", "time_invalid"),
        ("05:30", "time_invalid"),
        ("+0530", "time_invalid"),
        ("Z", "time_invalid"),
        ("+05:30 ", "time_invalid"),
        ("", "time_invalid"),
    ]
    validity = []
    NY_ = "America/New_York"
    KOL = "Asia/Kolkata"
    for vf, vu, zname, utc, intent, path in [
        ("2027-03-01T00:00:00Z", "2027-04-01T00:00:00Z", "UTC", False, None, None),
        (
            "2027-03-01T00:00:00Z",
            "2027-03-01T00:00:00Z",
            "UTC",
            False,
            "validity_inverted",
            "/validUntil",
        ),
        (
            "2027-03-01T00:00:01Z",
            "2027-03-01T00:00:00Z",
            "UTC",
            False,
            "validity_inverted",
            "/validUntil",
        ),
        (
            "2027-03-01T05:00:00+05:00",
            "2027-03-01T00:00:00Z",
            "UTC",
            False,
            "validity_inverted",
            "/validUntil",
        ),
        ("2027-03-01T05:00:00+05:00", "2027-03-01T00:00:01Z", "UTC", False, None, None),
        (
            "2027-03-01T00:00:00.5Z",
            "2027-04-01T00:00:00Z",
            "UTC",
            False,
            "time_fraction_not_allowed",
            "/validFrom",
        ),
        (
            "2027-03-01T00:00:00Z",
            "2027-04-01T00:00:00-00:00",
            "UTC",
            False,
            "time_offset_unknown",
            "/validUntil",
        ),
        ("2027-04-05T09:00:00+05:30", "2027-05-01T00:00:00Z", "UTC", False, None, None),
        ("2027-04-05T09:00:00+05:30", "2027-05-01T05:30:00+05:30", "UTC", False, None, None),
        ("2027-04-05T03:30:00+00:00", "2027-05-01T00:00:00Z", "UTC", False, None, None),
        # Round 9 R9-8: a local time with no offset is read in the window's
        # zone under the window bounds' one-instant rule; an explicit offset
        # takes no zone check.
        ("2027-03-22T18:00:00", "2027-04-01T00:00:00Z", "Europe/London", False, None, None),
        ("2027-07-01T09:00:00", "2027-07-02T17:00:00", NY_, False, None, None),
        ("2027-07-01T09:00:00-05:00", "2027-07-02T00:00:00Z", NY_, False, None, None),
        ("2026-11-01T01:30:00", "2026-12-01T00:00:00Z", NY_, False, "time_invalid", "/validFrom"),
        ("2026-10-01T00:00:00Z", "2026-11-01T01:30:00", NY_, False, "time_invalid", "/validUntil"),
        ("2026-03-08T02:30:00", "2026-04-01T00:00:00Z", NY_, False, "time_invalid", "/validFrom"),
        ("2027-07-01T09:00:00", "2027-08-01T00:00:00Z", NY_, True, "time_invalid", "/validFrom"),
        ("2027-01-04T09:00:00", "2027-02-01T00:00:00Z", "Europe/London", True, None, None),
        ("2027-01-04T09:00:00", "2027-02-01T00:00:00Z", "UTC", False, None, None),
        (
            "2027-07-02T09:00:00",
            "2027-07-01T09:00:00",
            NY_,
            False,
            "validity_inverted",
            "/validUntil",
        ),
        ("2027-07-01T09:00:00.5", "2027-08-01T00:00:00Z", NY_, False, "time_invalid", "/validFrom"),
        # Round 14 F14-9: an all-zero fraction with an offset is converted;
        # on a local time with no offset it stays time_invalid, so pandas'
        # UTC written without its Z is never read as Kolkata time.
        ("2027-02-01T03:30:00.000Z", "2027-02-15T09:00:00.0000000+05:30", KOL, False, None, None),
        (
            "2027-02-01T03:30:00.000",
            "2027-02-15T03:30:00Z",
            KOL,
            False,
            "time_invalid",
            "/validFrom",
        ),
    ]:
        z = data.zone(zname) if zname != "UTC" else None

        def read(text: str, z: Optional[ZoneInfo] = z, utc: bool = utc) -> Dict[str, Any]:
            r = ref_grant_input(text)
            local = ref_local(text, z) if r.get("code") == "time_invalid" else None
            if local is None:
                return r
            if "unique" not in local or (utc and local["offset"] != 0):
                return {"code": "time_invalid"}
            return {"utc": iso(local["unique"]), "canonical": False}

        f, u = read(vf), read(vu)
        if "code" in f:
            got: Dict[str, Any] = {"code": f["code"], "path": "/validFrom"}
        elif "code" in u:
            got = {"code": u["code"], "path": "/validUntil"}
        elif secs(f["utc"]) >= secs(u["utc"]):
            got = {"code": "validity_inverted", "path": "/validUntil"}
        else:
            converted = [
                p for p, r in (("/validFrom", f), ("/validUntil", u)) if not r["canonical"]
            ]
            got = {"validFrom": f["utc"], "validUntil": u["utc"], "converted": converted}
        if got.get("code") != intent or got.get("path") != path:
            fail(f"validity {vf} {vu} in {zname}: {got}")
        validity.append(
            {
                "validFrom": vf,
                "validUntil": vu,
                "timeZone": zname,
                "timesAreUtc": utc,
                "expected": got,
            }
        )
    return {
        "description": "Grant times (design 3.3.12). builder: parse_grant_time_input, giving the UTC text, the written offset in seconds, and whether it is already canonical; or the code. validator: parse_grant_time, which also needs the canonical form (Z, whole seconds). targets: parse_target_time, nanoseconds since 1970 as a decimal string. offsets: parse_offset, as in window.offsets. validity: parse_validity_in_zone with the window's timeZone and timesAreUtc and paths /validFrom and /validUntil, giving both in UTC and the paths of the bounds a builder writes differently from the request (each a converted_to_utc rewrite in the report, round 8 X19), or the code. Round 9 R9-8: a bound written as a local time with no offset is read in the window's zone and named only when it is one instant (time_invalid when the zone repeats or skips it, or under timesAreUtc where the zone is not at zero); a bound with Z or an offset takes no zone check. builder, validator and targets read text alone, with no zone, so a local time stays time_invalid there.",
        "builder": checked("builder", common, ref_grant_input),
        "validator": checked("validator", validator_only, ref_grant),
        "targets": checked("target", targets, ref_target),
        "offsets": checked("offset", offsets, ref_offset),
        "validity": validity,
    }


# ------------------------------------------------------- zone names


def ref_zone_input(s: str, lists: Dict[str, Any]) -> Dict[str, Any]:
    accepted = lists["accepted"]
    exact = set(accepted)
    lower = {n.lower(): n for n in accepted}
    if s in exact:
        return {"timeZone": s, "renamed": False}
    if s.lower() in lower and s.isascii():
        return {"timeZone": lower[s.lower()], "renamed": True}
    if s.isascii() and s.lower() in {n.lower() for n in lists["renamedToUtc"]}:
        return {"timeZone": "UTC", "renamed": True}
    return ref_zone_refusal(s, lists) or {"code": "time_zone_unknown"}


def ref_zone_refusal(s: str, lists: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if s == "":
        return {"code": "missing_time_zone"}
    if s.isascii() and s.lower() in {n.lower() for n in lists["fixedOffset"]}:
        return {"code": "time_zone_fixed_offset"}
    for entry in lists["legacy"]:
        if s.isascii() and entry["name"].lower() == s.lower():
            return {"code": "time_zone_legacy_name", "linksTo": entry["linksTo"]}
    return None


def ref_zone(s: str, release: Optional[str], lists: Dict[str, Any]) -> Dict[str, Any]:
    if s in set(lists["accepted"]):
        return {"timeZone": s}
    r = ref_zone_input(s, lists)
    if "timeZone" in r:
        return {"code": "not_canonical"}
    if r["code"] != "time_zone_unknown":
        return r
    if release is not None and release > lists["timeZone"]:
        return {"code": "time_zone_data_outdated"}
    return r


def zone_names(lists: Dict[str, Any]) -> Dict[str, Any]:
    builder: List[Tuple[str, Optional[str]]] = [
        ("America/New_York", None),
        ("UTC", None),
        ("Europe/Amsterdam", None),
        ("Europe/Brussels", None),
        ("America/Ciudad_Juarez", None),
        ("America/Ojinaga", None),
        ("Asia/Kolkata", None),
        ("Australia/Lord_Howe", None),
        ("Pacific/Chatham", None),
        ("Pacific/Kiritimati", None),
        ("Pacific/Pago_Pago", None),
        ("america/new_york", None),
        ("AMERICA/NEW_YORK", None),
        ("utc", None),
        ("Etc/UTC", None),
        ("Etc/GMT", None),
        ("etc/utc", None),
        ("GMT", "time_zone_legacy_name"),
        ("Zulu", "time_zone_legacy_name"),
        ("Etc/Universal", "time_zone_legacy_name"),
        ("Etc/Zulu", "time_zone_legacy_name"),
        ("UCT", "time_zone_legacy_name"),
        ("Etc/GMT+5", "time_zone_fixed_offset"),
        ("Etc/GMT-14", "time_zone_fixed_offset"),
        ("etc/gmt+5", "time_zone_fixed_offset"),
        ("Etc/GMT+0", "time_zone_legacy_name"),
        ("Etc/GMT-0", "time_zone_legacy_name"),
        ("EST", "time_zone_legacy_name"),
        ("MST", "time_zone_legacy_name"),
        ("HST", "time_zone_legacy_name"),
        ("EST5EDT", "time_zone_legacy_name"),
        ("Factory", "time_zone_legacy_name"),
        ("US/Eastern", "time_zone_legacy_name"),
        ("us/eastern", "time_zone_legacy_name"),
        ("Pacific/Samoa", "time_zone_legacy_name"),
        ("Asia/Calcutta", "time_zone_legacy_name"),
        ("Europe/Kiev", "time_zone_legacy_name"),
        ("", "missing_time_zone"),
        ("Mars/Olympus_Mons", "time_zone_unknown"),
        # Round 14 F14-19: a Windows zone name (the detail names Asia/Kolkata).
        ("India Standard Time", "time_zone_unknown"),
        (" UTC", "time_zone_unknown"),
        # Round 15 canon L8: whitespace is never read away; the detail names
        # America/New_York and Europe/London, and gives the Windows advice for
        # a no-break space inside India Standard Time.
        ("America/New York", "time_zone_unknown"),
        (" Europe/London", "time_zone_unknown"),
        ("India\u00a0Standard Time", "time_zone_unknown"),
        ("UTC\u0000", "time_zone_unknown"),
        ("America/New_York/", "time_zone_unknown"),
        ("Amérique/Montréal", "time_zone_unknown"),
        ("Europe/Kyiv\u200b", "time_zone_unknown"),
        ("A" * 300, "time_zone_unknown"),
    ]
    b = []
    for name, intent in builder:
        got = ref_zone_input(name, lists)
        if got.get("code") != intent:
            fail(f"zone {name!r}: {got}, the design says {intent}")
        b.append({"input": name, "expected": got})
    for must, target in [
        ("Pacific/Samoa", "Pacific/Pago_Pago"),
        ("Asia/Calcutta", "Asia/Kolkata"),
        ("EST", "America/Panama"),
        ("US/Eastern", "America/New_York"),
    ]:
        if ref_zone_input(must, lists).get("linksTo") != target:
            fail(f"{must} should link to {target}")
    v = []
    for name, release, intent in [
        ("America/New_York", "2026f", None),
        ("UTC", "2026f", None),
        ("america/new_york", "2026f", "not_canonical"),
        ("Etc/UTC", "2026f", "not_canonical"),
        ("Asia/Calcutta", "2026f", "time_zone_legacy_name"),
        ("Etc/GMT+5", "2026f", "time_zone_fixed_offset"),
        ("", "2026f", "missing_time_zone"),
        ("Mars/Olympus_Mons", "2026f", "time_zone_unknown"),
        ("India Standard Time", "2026f", "time_zone_unknown"),
        ("Mars/Olympus_Mons", "2025b", "time_zone_unknown"),
        ("Mars/Olympus_Mons", "2027a", "time_zone_data_outdated"),
        ("Mars/Olympus_Mons", "2026g", "time_zone_data_outdated"),
        ("Mars/Olympus_Mons", None, "time_zone_unknown"),
    ]:
        got = ref_zone(name, release, lists)
        if got.get("code") != intent:
            fail(f"validator zone {name!r} {release}: {got}")
        v.append({"input": name, "recordedRelease": release, "expected": got})
    return {
        "description": "Time zone names (design 3.3.13). builder: parse_zone_input, giving the name a grant writes and whether it was renamed (zone_renamed), or the code; for a legacy name, linksTo is the zone the release links it to, named in the detail (empty when it links to none). validator: parse_zone with the release the grant records. zone-name-lists.json holds every name by class.",
        "builder": b,
        "validator": v,
    }


# ------------------------------------------------------- weekly hours


def ref_weekly_input(value: Any, path: str) -> Dict[str, Any]:
    """The builder's reading, written apart from the core: the canonical arcs
    (None for the whole week) and whether the written list differs, or the
    code and path."""

    def err(code: str, p: str) -> Dict[str, Any]:
        return {"code": code, "path": p}

    def hhmm(t: Any, allow24: bool) -> Optional[int]:
        if not isinstance(t, str) or not re.fullmatch(r"[0-9]{2}:[0-5][0-9]", t, re.ASCII):
            return None
        h, m = int(t[:2]), int(t[3:])
        if h < 24 or (allow24 and h == 24 and m == 0):
            return h * 60 + m
        return None

    def day_time(t: str, until: bool) -> Optional[int]:
        parts = t.split(" ", 1)
        if len(parts) != 2 or parts[0] not in DAYS:
            return None
        d = DAYS.index(parts[0])
        x = hhmm(parts[1], until and d == 6)
        return None if x is None else d * 1440 + x

    def shorthand(value: Dict[str, Any], path: str) -> Optional[Dict[str, Any]]:
        extra = sorted(k for k in value if k not in ("days", "start", "end"))
        if extra:
            return err("unknown_member", f"{path}/{extra[0]}")
        if "days" not in value:
            return err("missing_member", f"{path}/days")
        if not isinstance(value["days"], list):
            return err("wrong_type", f"{path}/days")
        if not value["days"]:
            return err("weekly_empty", f"{path}/days")
        for i, d in enumerate(value["days"]):
            if not isinstance(d, str):
                return err("wrong_type", f"{path}/days/{i}")
            if d not in DAYS:
                return err("weekly_invalid", f"{path}/days/{i}")
        for k in ("start", "end"):
            if k not in value:
                return err("missing_member", f"{path}/{k}")
            if not isinstance(value[k], str):
                return err("wrong_type", f"{path}/{k}")
            # Round 9 R9-7: an end of 24:00 is the end of that day.
            if hhmm(value[k], k == "end") is None:
                return err("weekly_invalid", f"{path}/{k}")
        if value["start"] == value["end"]:
            return err("weekly_empty_arc", f"{path}/end")
        return None

    if not isinstance(value, list):
        return err("wrong_type", path)
    if not value:
        return err("weekly_empty", path)
    for i, arc in enumerate(value):
        p = f"{path}/{i}"
        if not isinstance(arc, dict):
            return err("wrong_type", p)
        if any(k in arc for k in ("days", "start", "end")):
            bad = shorthand(arc, p)
            if bad:
                return bad
            continue
        extra = sorted(k for k in arc if k not in ("from", "until"))
        if extra:
            return err("unknown_member", f"{p}/{extra[0]}")
        for k in ("from", "until"):
            if k not in arc:
                return err("missing_member", f"{p}/{k}")
            if not isinstance(arc[k], str):
                return err("wrong_type", f"{p}/{k}")
            if day_time(arc[k], k == "until") is None:
                return err("weekly_invalid", f"{p}/{k}")
        f, u = day_time(arc["from"], False), day_time(arc["until"], True)
        assert f is not None and u is not None
        if f == u:
            return err("weekly_empty_arc", f"{p}/until")
        if u < f and f // 1440 == u // 1440:
            return err("weekly_ambiguous_arc", f"{p}/until")
    minutes = weekly_set(value)
    written: Optional[List[str]] = sorted(
        json.dumps(a, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for a in value
    )
    canon = weekly_canonical(minutes)
    if canon is None:
        return {"weekly": None, "changed": True}
    # Round 8 X13: at most 1024 arcs after merging; the raw list and a
    # shorthand's days are bounded only by the text limit.
    if len(canon) > 1024:
        return err("list_too_long", path)
    changed = written is None or written != sorted(
        json.dumps(a, sort_keys=True, separators=(",", ":")) for a in canon
    )
    return {"weekly": canon, "changed": changed}


SHORTHAND_1029_ARCS = [
    {
        "days": list(DAYS),
        "start": f"{(2 * k) // 60:02d}:{(2 * k) % 60:02d}",
        "end": f"{(2 * k + 1) // 60:02d}:{(2 * k + 1) % 60:02d}",
    }
    for k in range(147)
]


def weekly_vectors() -> Dict[str, Any]:
    P = "/window/weekly"
    builder: List[Tuple[Any, Optional[str], Optional[str]]] = [
        ([{"from": "mon 09:00", "until": "mon 17:00"}], None, None),
        (
            [
                {"from": "fri 22:00", "until": "sat 06:00"},
                {"from": "mon 09:00", "until": "mon 17:00"},
            ],
            None,
            None,
        ),
        (
            [
                {"from": "mon 09:00", "until": "mon 12:00"},
                {"from": "mon 12:00", "until": "mon 17:00"},
            ],
            None,
            None,
        ),
        (
            [
                {"from": "mon 09:00", "until": "mon 13:00"},
                {"from": "mon 12:00", "until": "mon 17:00"},
            ],
            None,
            None,
        ),
        (
            [
                {"from": "mon 09:00", "until": "mon 17:00"},
                {"from": "mon 09:00", "until": "mon 17:00"},
            ],
            None,
            None,
        ),
        ([{"from": "sun 22:00", "until": "mon 06:00"}], None, None),
        ([{"from": "sat 22:00", "until": "tue 06:00"}], None, None),
        (
            [
                {"from": "sun 20:00", "until": "sun 24:00"},
                {"from": "mon 00:00", "until": "mon 02:00"},
            ],
            None,
            None,
        ),
        ([{"from": "mon 00:00", "until": "sun 24:00"}], None, None),
        ([{"from": "wed 00:00", "until": "wed 00:01"}], None, None),
        ([{"from": "tue 08:00", "until": "mon 08:00"}], None, None),
        (
            [
                {"from": "tue 08:00", "until": "tue 08:01"},
                {"from": "tue 08:01", "until": "tue 07:59"},
            ],
            "weekly_ambiguous_arc",
            f"{P}/1/until",
        ),
        ([MON_FRI_9_17], None, None),
        ([{"days": ["fri", "sat"], "start": "22:00", "end": "06:00"}], None, None),
        ([{"days": ["sun"], "start": "22:00", "end": "06:00"}], None, None),
        ([{"days": ["mon", "mon", "tue"], "start": "09:00", "end": "17:00"}], None, None),
        ([{"days": DAYS, "start": "00:00", "end": "23:59"}], None, None),
        ([MON_FRI_9_17, {"from": "sat 10:00", "until": "sat 14:00"}], None, None),
        (
            [
                {"from": "mon 08:00", "until": "mon 10:00"},
                MON_FRI_9_17,
                {"days": ["mon"], "start": "16:00", "end": "18:00"},
            ],
            None,
            None,
        ),
        (
            [
                {"days": ["fri"], "start": "22:00", "end": "06:00"},
                {"from": "sat 05:00", "until": "sat 07:00"},
            ],
            None,
            None,
        ),
        ([{"days": DAYS, "start": "12:00", "end": "12:00"}], "weekly_empty_arc", f"{P}/0/end"),
        (
            [
                {"from": "mon 09:00", "until": "mon 10:00"},
                {"days": [], "start": "09:00", "end": "17:00"},
            ],
            "weekly_empty",
            f"{P}/1/days",
        ),
        ([{"days": ["Mon"], "start": "09:00", "end": "17:00"}], "weekly_invalid", f"{P}/0/days/0"),
        ([{"days": ["mon"], "start": "9:00", "end": "17:00"}], "weekly_invalid", f"{P}/0/start"),
        # Round 9 R9-7: a shorthand end of 24:00 is the end of that day; a
        # start of 24:00 is still refused.
        ([{"days": ["mon"], "start": "09:00", "end": "24:00"}], None, None),
        ([{"days": ["sun"], "start": "00:00", "end": "24:00"}], None, None),
        ([{"days": DAYS, "start": "00:00", "end": "24:00"}], None, None),
        ([{"days": ["mon"], "start": "24:00", "end": "09:00"}], "weekly_invalid", f"{P}/0/start"),
        ([{"days": ["mon"], "start": "09:00", "end": "24:01"}], "weekly_invalid", f"{P}/0/end"),
        # Round 9 R9-4: an absent member is missing_member.
        ([{"days": ["mon"], "start": "09:00"}], "missing_member", f"{P}/0/end"),
        ([{"days": ["mon"], "end": "17:00"}], "missing_member", f"{P}/0/start"),
        ([{"days": "mon", "start": "09:00", "end": "17:00"}], "wrong_type", f"{P}/0/days"),
        (
            [{"days": ["mon"], "start": "09:00", "end": "17:00", "zone": "UTC"}],
            "unknown_member",
            f"{P}/0/zone",
        ),
        (
            [{"days": ["mon"], "start": "09:00", "end": "17:00", "from": "mon 09:00"}],
            "unknown_member",
            f"{P}/0/from",
        ),
        (MON_FRI_9_17, "wrong_type", P),
        ([], "weekly_empty", P),
        (
            [{"from": "mon 09:00", "until": "mon 17:00"}, {"start": "09:00"}],
            "missing_member",
            f"{P}/1/days",
        ),
        ([{"from": "fri 22:00", "until": "fri 06:00"}], "weekly_ambiguous_arc", f"{P}/0/until"),
        ([{"from": "mon 09:00", "until": "mon 09:00"}], "weekly_empty_arc", f"{P}/0/until"),
        ([{"from": "mon 09:00", "until": "mon 24:00"}], "weekly_invalid", f"{P}/0/until"),
        ([{"from": "sun 24:00", "until": "mon 01:00"}], "weekly_invalid", f"{P}/0/from"),
        ([{"from": "Mon 09:00", "until": "mon 17:00"}], "weekly_invalid", f"{P}/0/from"),
        ([{"from": "mon  09:00", "until": "mon 17:00"}], "weekly_invalid", f"{P}/0/from"),
        ([{"from": "mon 09:00", "until": "mon 17:60"}], "weekly_invalid", f"{P}/0/until"),
        ([{"from": "mon 09:00"}], "missing_member", f"{P}/0/until"),
        ([{"until": "mon 17:00"}], "missing_member", f"{P}/0/from"),
        ([{"from": "mon 09:00", "until": 1700}], "wrong_type", f"{P}/0/until"),
        (
            [{"from": "mon 09:00", "until": "mon 17:00", "note": "x"}],
            "unknown_member",
            f"{P}/0/note",
        ),
        (["mon 09:00"], "wrong_type", f"{P}/0"),
        ("mon-fri", "wrong_type", P),
        (None, "wrong_type", P),
        # Round 8 X13: the cap counts the canonical arcs. 147 shorthand items,
        # item k one minute at 2k minutes past midnight on every day, give
        # 1029 arcs that never touch.
        (SHORTHAND_1029_ARCS, "list_too_long", P),
        ([{"days": ["tue"] * 1025, "start": "09:00", "end": "17:00"}], None, None),
    ]
    b = []
    for value, intent, path in builder:
        got = ref_weekly_input(value, P)
        if got.get("code") != intent or got.get("path") != path:
            fail(f"weekly {value!r}: {got}, the design says {intent} at {path}")
        b.append({"input": value, "expected": got})
    arcs = len(weekly_canonical(weekly_set(SHORTHAND_1029_ARCS)) or [])
    if arcs != 1029 or SHORTHAND_1029_ARCS[-1]["start"] != "04:52":
        fail(f"the 147-item shorthand gives {arcs} arcs, the design says 1029")
    canon_cases = [
        [{"from": "mon 09:00", "until": "mon 17:00"}],
        [{"from": "mon 00:00", "until": "mon 06:00"}, {"from": "sun 22:00", "until": "sun 24:00"}],
    ]
    v = []
    for value in canon_cases:
        got = ref_weekly_input(value, P)
        assert got["weekly"] == value and not got["changed"], (value, got)
        v.append({"input": value, "expected": {"ok": True}})
    for value, path in [
        ([{"from": "sun 22:00", "until": "mon 06:00"}], P),
        (
            [
                {"from": "mon 09:00", "until": "mon 12:00"},
                {"from": "mon 12:00", "until": "mon 17:00"},
            ],
            P,
        ),
        (
            [
                {"from": "tue 09:00", "until": "tue 17:00"},
                {"from": "mon 09:00", "until": "mon 17:00"},
            ],
            P,
        ),
        ([MON_FRI_9_17], P),
        ([{"from": "mon 00:00", "until": "sun 24:00"}], P),
        # Round 9 R9-7: shorthand is builder input, whatever its end.
        ([{"days": ["mon"], "start": "09:00", "end": "24:00"}], P),
    ]:
        v.append({"input": value, "expected": {"code": "not_canonical", "path": path}})
    for value, intent, path in builder:
        if intent is not None:
            v.append({"input": value, "expected": {"code": intent, "path": path}})
    return {
        "description": "Weekly hours (design 3.3.14, round 5 Z7: each item of the list is an arc or a shorthand object, and the builder takes their union; the value is always a list; round 8 X13: at most 1024 arcs after merging, list_too_long at the weekly path, and no cap on the raw list or a shorthand's days; round 9 R9-7: a shorthand end of 24:00 is the end of that day; round 9 R9-4: an absent member of an arc or a shorthand is missing_member). builder: parse_weekly_input at /window/weekly, giving the canonical arcs (null for the whole week, which a grant leaves out) and whether the written value differs from them, or the code and path. validator: parse_weekly, which accepts only the canonical arcs.",
        "builder": b,
        "validator": v,
    }


# ------------------------------------------------------- windows


IB = "/window"
GB = "/credentialSubject/engagement/window"
REQUEST_MEMBERS = [
    "timeZone",
    "start",
    "end",
    "offsets",
    "weekly",
    "pauses",
    "maxRunMinutes",
    "minClockSkewSeconds",
]


def jcs_text(v: Any) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def ref_build_window(
    req: Any,
    vf: int,
    vu: int,
    times_are_utc: bool,
    copied: List[str],
    data: Data,
    lists: Dict[str, Any],
    validity_paths: Optional[List[str]],
) -> Dict[str, Any]:
    def err(code: str, p: str) -> Dict[str, Any]:
        return {"code": code, "path": p}

    if not isinstance(req, dict):
        return err("wrong_type", IB)
    extra = sorted(k for k in req if k not in REQUEST_MEMBERS)
    if extra:
        return err("unknown_member", f"{IB}/{extra[0]}")
    rewrites: List[Dict[str, Any]] = []
    if "offsets" in req:
        # Round 8 X12: dropped unread, whatever its value; the builder writes
        # its own schedule.
        rewrites.append(
            {"kind": "dropped_redundant", "inputPaths": [f"{IB}/offsets"], "grantPaths": []}
        )
    if "timeZone" not in req:
        return err("missing_time_zone", f"{IB}/timeZone")
    if not isinstance(req["timeZone"], str):
        return err("wrong_type", f"{IB}/timeZone")
    zr = ref_zone_input(req["timeZone"], lists)
    if "code" in zr:
        return err(zr["code"], f"{IB}/timeZone")
    zname = zr["timeZone"]
    z = data.zone(zname)
    if zr["renamed"]:
        rewrites.append(
            {
                "kind": "zone_renamed",
                "inputPaths": [f"{IB}/timeZone"],
                "grantPaths": [f"{GB}/timeZone"],
                "from": req["timeZone"],
                "to": zname,
            }
        )

    def zone_offset(s: int, p: str) -> Any:
        if z is None:
            return 0
        if s > ZONE_DATA_MAX_S:
            return err("time_invalid", p)
        o = offset_at(z, s)
        if o % 60 or abs(o) > 14 * 3600:
            return err("time_zone_offset_unsupported", p)
        return o

    def bound(text: Any, p: str, is_copied: bool) -> Any:
        if not isinstance(text, str):
            return err("wrong_type", p)
        if is_copied:
            r = ref_grant(text)
            if "code" in r:
                return err(r["code"], p)
            return (secs(r["utc"]), True)
        r = ref_grant_input(text)
        if "code" in r:
            local = ref_local(text, z) if r["code"] == "time_invalid" else None
            if local is None or "unique" not in local:
                return err(r["code"], p)
            # Round 6 V21: one instant in the zone, written in UTC.
            s = local["unique"]
            if not MIN_S <= s <= MAX_S:
                return err("time_invalid", p)
            at = zone_offset(s, p)
            if isinstance(at, dict):
                return at
            if at != local["offset"] or (times_are_utc and at != 0):
                return err("time_invalid", p)
            return (s, False)
        s = secs(r["utc"])
        at = zone_offset(s, p)
        if isinstance(at, dict):
            return at
        if r["offsetSeconds"] != 0 and r["offsetSeconds"] != at:
            return err("time_offset_mismatch", p)
        if r["offsetSeconds"] == 0 and at != 0 and not times_are_utc:
            return err("time_offset_mismatch", p)
        return (s, r["canonical"])

    vals = {}
    for key, missing in (("start", "missing_window_start"), ("end", "missing_window_end")):
        if key not in req:
            return err(missing, f"{IB}/{key}")
        r = bound(req[key], f"{IB}/{key}", key in copied)
        if isinstance(r, dict):
            return r
        vals[key] = r[0]
        if not r[1]:
            rewrites.append(
                {
                    "kind": "converted_to_utc",
                    "inputPaths": [f"{IB}/{key}"],
                    "grantPaths": [f"{GB}/{key}"],
                    "local": local_or_none(zname, z, r[0]),
                    "utc": iso(r[0]),
                }
            )
    start, end = vals["start"], vals["end"]
    if start >= end:
        return err("window_inverted", f"{IB}/end")
    if start < vf:
        return err("window_outside_validity", f"{IB}/start")
    if end > vu:
        return err("window_outside_validity", f"{IB}/end")
    sch: List[Tuple[int, int]] = []
    if z is not None:
        if end > ZONE_DATA_MAX_S:
            return err("time_invalid", f"{GB}/offsets")
        sch = schedule(z, start, end)
        for _, o in sch:
            if o % 60 or abs(o) > 14 * 3600:
                return err("time_zone_offset_unsupported", f"{GB}/offsets")
        if len(sch) > 64:
            return err("list_too_long", f"{GB}/offsets")
    weekly = None
    if "weekly" in req:
        w = ref_weekly_input(req["weekly"], f"{IB}/weekly")
        if "code" in w:
            return w
        weekly = w["weekly"]
        if w["changed"]:
            ins = (
                [f"{IB}/weekly/{i}" for i in range(len(req["weekly"]))]
                if isinstance(req["weekly"], list)
                else [f"{IB}/weekly"]
            )
            if weekly is None:
                rewrites.append(
                    {"kind": "dropped_redundant", "inputPaths": sorted(ins), "grantPaths": []}
                )
            else:
                rewrites.append(
                    {
                        "kind": "merged",
                        "inputPaths": sorted(ins),
                        "grantPaths": sorted(f"{GB}/weekly/{i}" for i in range(len(weekly))),
                    }
                )
    # (start and end after any cut, input path, start and end canonical,
    # start and end as written, whether the start and the end were cut).
    pauses: List[Tuple[int, int, str, bool, bool, int, int, bool, bool]] = []
    if "pauses" in req:
        pl = req["pauses"]
        if not isinstance(pl, list):
            return err("wrong_type", f"{IB}/pauses")
        if not pl:
            rewrites.append(
                {"kind": "dropped_empty", "inputPaths": [f"{IB}/pauses"], "grantPaths": []}
            )
        for i, item in enumerate(pl):
            ip = f"{IB}/pauses/{i}"
            if not isinstance(item, dict):
                return err("wrong_type", ip)
            ex = sorted(k for k in item if k not in ("start", "end"))
            if ex:
                return err("unknown_member", f"{ip}/{ex[0]}")
            for k in ("start", "end"):
                if k not in item:
                    # Round 9 R9-4: an absent member is missing_member.
                    return err("missing_member", f"{ip}/{k}")
                if not isinstance(item[k], str):
                    return err("wrong_type", f"{ip}/{k}")
            if "pauses" in copied:
                rs, re_ = ref_grant(item["start"]), ref_grant(item["end"])
                if "code" in rs:
                    return err(rs["code"], f"{ip}/start")
                if "code" in re_:
                    return err(re_["code"], f"{ip}/end")
                ps, pe = secs(rs["utc"]), secs(re_["utc"])
                if ps >= pe:
                    return err("pause_inverted", f"{ip}/end")
                ps, pe = max(ps, start), min(pe, end)
                if ps >= pe:
                    continue
                pauses.append((ps, pe, ip, True, True, ps, pe, False, False))
                continue
            rs = bound(item["start"], f"{ip}/start", False)
            if isinstance(rs, dict):
                return rs
            re_ = bound(item["end"], f"{ip}/end", False)
            if isinstance(re_, dict):
                return re_
            if rs[0] >= re_[0]:
                return err("pause_inverted", f"{ip}/end")
            # Round 10 R10-11: only a pause wholly outside the window is
            # refused; one partly outside is cut to [start, end).
            if re_[0] <= start:
                return err("pause_outside_window", f"{ip}/start")
            if rs[0] >= end:
                return err("pause_outside_window", f"{ip}/end")
            cs, ce = max(rs[0], start), min(re_[0], end)
            pauses.append((cs, ce, ip, rs[1], re_[1], rs[0], re_[0], cs != rs[0], ce != re_[0]))
    # Merge: sort by (start, end); join overlapping or touching.
    order = sorted(range(len(pauses)), key=lambda i: (pauses[i][0], pauses[i][1]))
    merged: List[List[int]] = []
    into = [0] * len(pauses)
    for i in order:
        ps, pe = pauses[i][0], pauses[i][1]
        if merged and ps <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], pe)
        else:
            merged.append([ps, pe])
        into[i] = len(merged) - 1
    # Round 8 X13: at most 1024 pauses after merging.
    if len(merged) > 1024:
        return err("list_too_long", f"{IB}/pauses")
    for k in range(len(merged)):
        members = [pauses[i][2] for i in range(len(pauses)) if into[i] == k]
        if len(members) > 1:
            rewrites.append(
                {
                    "kind": "merged",
                    "inputPaths": sorted(members),
                    "grantPaths": [f"{GB}/pauses/{k}"],
                }
            )
    # Round 10 R10-11: each cut pause, from its cut bounds to the same bounds
    # of the grant pause it went into.
    for i, (_, _, ip, _, _, _, _, s_cut, e_cut) in enumerate(pauses):
        keys = [key for key, cut in (("start", s_cut), ("end", e_cut)) if cut]
        if keys:
            rewrites.append(
                {
                    "kind": "cut_to_window",
                    "inputPaths": sorted(f"{ip}/{key}" for key in keys),
                    "grantPaths": sorted(f"{GB}/pauses/{into[i]}/{key}" for key in keys),
                }
            )
    for i, (_, _, ip, sc, ec, ps, pe, _, _) in enumerate(pauses):
        k = into[i]
        for key, val, canon, kept in (
            ("start", ps, sc, merged[k][0] == ps),
            ("end", pe, ec, merged[k][1] == pe),
        ):
            if not canon:
                gp = f"{GB}/pauses/{k}/{key}" if kept else f"{GB}/pauses/{k}"
                rewrites.append(
                    {
                        "kind": "converted_to_utc",
                        "inputPaths": [f"{ip}/{key}"],
                        "grantPaths": [gp],
                        "local": local_or_none(zname, z, val),
                        "utc": iso(val),
                    }
                )
    mr = req.get("maxRunMinutes")
    if "maxRunMinutes" in req and (type(mr) is not int or not 1 <= mr <= 2**53 - 1):
        return err("wrong_type", f"{IB}/maxRunMinutes")
    ms = req.get("minClockSkewSeconds")
    if "minClockSkewSeconds" in req:
        if type(ms) is not int:
            return err("wrong_type", f"{IB}/minClockSkewSeconds")
        if not 1 <= ms <= 120:
            return err("clock_skew_invalid", f"{IB}/minClockSkewSeconds")
    out: Dict[str, Any] = {"timeZone": zname, "start": iso(start), "end": iso(end)}
    if z is not None:
        out["offsets"] = schedule_json(sch)
    if weekly is not None:
        out["weekly"] = weekly
    if merged:
        out["pauses"] = [{"start": iso(a), "end": iso(b)} for a, b in merged]
    if "maxRunMinutes" in req:
        out["maxRunMinutes"] = mr
    if "minClockSkewSeconds" in req:
        out["minClockSkewSeconds"] = ms
    local_times = []
    pts = [(f"{GB}/start", start), (f"{GB}/end", end)]
    if validity_paths:
        pts += [(validity_paths[0], vf), (validity_paths[1], vu)]
    for k, (a, b) in enumerate(merged):
        pts += [(f"{GB}/pauses/{k}/start", a), (f"{GB}/pauses/{k}/end", b)]
    for p, s in pts:
        r = local_or_none(zname, z, s)
        if r is not None:
            local_times.append({"path": p, "local": r})
    local_times.sort(key=lambda x: x["path"])
    for r in rewrites:
        if r.get("local") is None:
            r.pop("local", None)
    rewrites.sort(key=jcs_text)
    return {
        "window": out,
        "rewrites": rewrites,
        "localTimes": local_times,
        "builderFilled": [f"{GB}/offsets"] if z is not None else [],
    }


def windows(data: Data, lists: Dict[str, Any]) -> Dict[str, Any]:
    VF, VU = "2027-03-01T00:00:00Z", "2027-04-01T00:00:00Z"
    NY = "America/New_York"
    cases: List[Dict[str, Any]] = []

    def case(
        name: str,
        req: Any,
        intent: Optional[str],
        path: Optional[str] = None,
        vf: str = VF,
        vu: str = VU,
        utc: bool = False,
        copied: Optional[List[str]] = None,
        validity_paths: Optional[List[str]] = None,
        note: str = "",
    ) -> None:
        got = ref_build_window(
            req, secs(vf), secs(vu), utc, copied or [], data, lists, validity_paths
        )
        if got.get("code") != intent or (intent is not None and got.get("path") != path):
            fail(f"window {name}: {got}, the design says {intent} at {path}")
        c: Dict[str, Any] = {
            "name": name,
            "validFrom": vf,
            "validUntil": vu,
            "timesAreUtc": utc,
            "copied": copied or [],
            "window": req,
            "expected": got,
        }
        if validity_paths:
            c["validityPaths"] = validity_paths
        if note:
            c["note"] = note
        cases.append(c)

    u1 = {
        "timeZone": NY,
        "start": "2027-03-08T09:00:00-05:00",
        "end": "2027-03-19T17:00:00-04:00",
        "weekly": [MON_FRI_9_17],
    }
    case(
        "u1",
        u1,
        None,
        validity_paths=["/validFrom", "/validUntil"],
        note="U1: local bounds converted, the schedule written, the shorthand rewritten. Round 10 R10-17 (E7): the end, 17:00 EDT on 2027-03-19 after the March change, is 2027-03-19T21:00:00Z.",
    )
    if cases[-1]["expected"]["window"]["end"] != "2027-03-19T21:00:00Z" or secs(
        "2027-03-19T17:00:00-05:00"
    ) != secs("2027-03-19T22:00:00Z"):
        fail("R10-17: U1's end is not 21:00Z")
    case(
        "u1_utc_bounds_need_flag",
        dict(u1, start="2027-03-08T14:00:00Z"),
        "time_offset_mismatch",
        "/window/start",
        note="Z where New York is at -05:00: maybe local time written with Z.",
    )
    case(
        "u1_utc_bounds_with_flag",
        dict(u1, start="2027-03-08T14:00:00Z", end="2027-03-19T21:00:00Z"),
        None,
        utc=True,
    )
    case(
        "u1_plus_zero_with_flag",
        dict(u1, start="2027-03-08T14:00:00+00:00", end="2027-03-19T21:00:00Z"),
        None,
        utc=True,
        note="+00:00 is a zero offset like Z: it is converted (written Z) and needs timesAreUtc.",
    )
    case(
        "winter_offset_on_summer_date",
        dict(u1, end="2027-03-19T16:00:00-05:00"),
        "time_offset_mismatch",
        "/window/end",
        note="Winter's -05:00 written on a summer date.",
    )
    case(
        "local_time_without_offset",
        dict(u1, start="2027-03-08T09:00:00"),
        None,
        note="Round 6 V21: a local time with no offset that names one instant is read in the window's zone, written in UTC and reported as converted_to_utc.",
    )
    case(
        "local_time_three_spellings",
        dict(u1, start="2027-03-08T09:00:00", end="2027-03-19T17:00:00"),
        None,
        note="E2: the same window as u1, from local times with no offset.",
    )
    case(
        "local_time_utc_zone",
        {"timeZone": "UTC", "start": "2027-03-08T09:00:00", "end": "2027-03-19T00:00:00Z"},
        None,
        note="In UTC every local time is one instant.",
    )
    case(
        "local_time_repeated",
        {"timeZone": NY, "start": "2026-11-01T00:00:00-04:00", "end": "2026-11-01T01:30:00"},
        "time_invalid",
        "/window/end",
        vf="2026-10-01T00:00:00Z",
        vu="2026-12-01T00:00:00Z",
        note="01:30 happens twice in New York on 2026-11-01; the detail gives both offsets.",
    )
    case(
        "local_time_skipped",
        {"timeZone": NY, "start": "2026-03-08T02:30:00", "end": "2026-03-09T00:00:00-04:00"},
        "time_invalid",
        "/window/start",
        vf="2026-03-01T00:00:00Z",
        vu="2026-04-01T00:00:00Z",
        note="02:30 never happens in New York on 2026-03-08.",
    )
    case(
        "local_time_with_times_are_utc",
        dict(u1, start="2027-03-08T09:00:00", end="2027-03-19T21:00:00Z"),
        "time_invalid",
        "/window/start",
        utc=True,
        note="timesAreUtc says the times are UTC, so a local time with no offset could be either; refused where the zone is not at zero.",
    )
    case(
        "local_time_with_times_are_utc_at_zero",
        {
            "timeZone": "Europe/London",
            "start": "2027-01-04T09:00:00",
            "end": "2027-01-29T17:00:00Z",
        },
        None,
        vf="2027-01-01T00:00:00Z",
        vu="2027-02-01T00:00:00Z",
        utc=True,
        note="Where the zone is at zero, both readings name one instant.",
    )
    case(
        "local_time_pause",
        dict(u1, pauses=[{"start": "2027-03-10T12:00:00", "end": "2027-03-10T13:00:00"}]),
        None,
        note="Pause bounds read local times the same way.",
    )
    case(
        "local_time_past_zone_data",
        {"timeZone": NY, "start": "9999-12-01T00:00:00Z", "end": "9999-12-31T18:00:00"},
        "time_invalid",
        "/window/end",
        vf="9999-12-01T00:00:00Z",
        vu="9999-12-31T23:59:59Z",
        utc=True,
    )
    case(
        "local_time_copied_bound",
        dict(u1, start="2027-03-08T09:00:00"),
        "time_invalid",
        "/window/start",
        copied=["start"],
        note="A copied bound is a grant time, never a local one.",
    )
    by_name = {c["name"]: c["expected"] for c in cases}
    for spelling in ("u1_utc_bounds_with_flag", "local_time_three_spellings"):
        if by_name[spelling]["window"] != by_name["u1"]["window"]:
            fail(f"window {spelling}: E2 wants the bytes of u1")
    case(
        "fraction",
        dict(u1, start="2027-03-08T09:00:00.5-05:00"),
        "time_fraction_not_allowed",
        "/window/start",
    )
    case(
        "zero_fraction",
        dict(u1, start="2027-03-08T09:00:00.000-05:00", end="2027-03-19T17:00:00.0000000-04:00"),
        None,
        note="Round 14 F14-9 (conformance L1): an all-zero fraction is the whole second; each bound is checked against the zone, written in UTC and reported as converted_to_utc.",
    )
    if cases[-1]["expected"]["window"] != by_name["u1"]["window"]:
        fail("window zero_fraction: E2 wants the bytes of u1")
    case(
        "zero_fraction_copied",
        dict(u1, start="2027-03-08T14:00:00.000Z"),
        "not_canonical",
        "/window/start",
        copied=["start"],
        note="A copied bound is read as a grant time, so an all-zero fraction there is not_canonical.",
    )
    case(
        "offset_beyond_14",
        {"timeZone": "UTC", "start": "2027-03-08T00:00:00+14:30", "end": "2027-03-19T00:00:00Z"},
        "time_offset_out_of_range",
        "/window/start",
    )
    case(
        "minus_zero",
        {"timeZone": "UTC", "start": "2027-03-08T00:00:00-00:00", "end": "2027-03-19T00:00:00Z"},
        "time_offset_unknown",
        "/window/start",
    )
    case(
        "utc_zone_any_zero_offset",
        {"timeZone": "UTC", "start": "2027-03-08T00:00:00+00:00", "end": "2027-03-19T00:00:00Z"},
        None,
    )
    case(
        "utc_zone_nonzero_offset",
        {"timeZone": "UTC", "start": "2027-03-08T05:30:00+05:30", "end": "2027-03-19T00:00:00Z"},
        "time_offset_mismatch",
        "/window/start",
        note="In UTC a non-zero offset never matches.",
    )
    case(
        "e7_no_zone",
        {"start": "2027-03-08T14:00:00Z", "end": "2027-03-19T21:00:00Z"},
        "missing_time_zone",
        "/window/timeZone",
        note="E7: a window with no zone is refused.",
    )
    case("empty_zone", dict(u1, timeZone=""), "missing_time_zone", "/window/timeZone")
    case("zone_not_string", dict(u1, timeZone=None), "wrong_type", "/window/timeZone")
    case(
        "legacy_zone", dict(u1, timeZone="US/Eastern"), "time_zone_legacy_name", "/window/timeZone"
    )
    case("zone_renamed_case", dict(u1, timeZone="america/new_york"), None)
    case(
        "zone_renamed_etc_utc",
        {"timeZone": "Etc/UTC", "start": "2027-03-08T14:00:00Z", "end": "2027-03-19T21:00:00Z"},
        None,
    )
    case(
        "offsets_in_request",
        dict(u1, offsets=[]),
        None,
        note="Round 8 X12: a request's window.offsets is dropped unread (dropped_redundant, no grant path); the builder writes the schedule it computes.",
    )
    case(
        "offsets_in_request_any_value",
        dict(u1, offsets={"from": 1, "offset": None}),
        None,
        note="Round 8 X12: dropped whatever its value.",
    )
    case(
        "offsets_in_request_utc",
        {
            "timeZone": "UTC",
            "start": "2027-03-08T14:00:00Z",
            "end": "2027-03-19T21:00:00Z",
            "offsets": [{"from": "2027-03-08T14:00:00Z", "offset": "+00:00"}],
        },
        None,
        note="Round 8 X12: dropped in UTC too, where a grant has no schedule.",
    )
    case("unknown_member_first_by_bytes", dict(u1, zz=1, Note=1), "unknown_member", "/window/Note")
    case(
        "missing_start",
        {"timeZone": NY, "end": "2027-03-19T17:00:00-04:00"},
        "missing_window_start",
        "/window/start",
    )
    case(
        "missing_end",
        {"timeZone": NY, "start": "2027-03-08T09:00:00-05:00"},
        "missing_window_end",
        "/window/end",
    )
    case(
        "inverted",
        dict(u1, end="2027-03-08T09:00:00-05:00"),
        "window_inverted",
        "/window/end",
        note="Equal bounds are an empty window.",
    )
    case(
        "before_validity",
        dict(u1, start="2027-02-28T09:00:00-05:00"),
        "window_outside_validity",
        "/window/start",
    )
    case(
        "after_validity",
        dict(u1, end="2027-04-01T09:00:00-04:00"),
        "window_outside_validity",
        "/window/end",
    )
    case("window_equals_validity", {"timeZone": "UTC", "start": VF, "end": VU}, None)
    case(
        "kathmandu",
        {
            "timeZone": "Asia/Kathmandu",
            "start": "2027-03-08T09:00:00+05:45",
            "end": "2027-03-19T17:00:00+05:45",
        },
        None,
    )
    case(
        "chatham_both_offsets",
        {
            "timeZone": "Pacific/Chatham",
            "start": "2026-09-01T09:00:00+12:45",
            "end": "2026-10-01T09:00:00+13:45",
        },
        None,
        vf="2026-08-31T00:00:00Z",
        vu="2026-11-01T00:00:00Z",
    )
    case(
        "lord_howe_half_hour_change",
        {
            "timeZone": "Australia/Lord_Howe",
            "start": "2026-09-01T09:00:00+10:30",
            "end": "2026-11-01T09:00:00+11:00",
        },
        None,
        vf="2026-08-31T00:00:00Z",
        vu="2026-11-01T00:00:00Z",
    )
    case(
        "kiritimati_plus_14",
        {
            "timeZone": "Pacific/Kiritimati",
            "start": "2027-03-08T09:00:00+14:00",
            "end": "2027-03-19T17:00:00+14:00",
        },
        None,
        vf="2027-03-07T00:00:00Z",
    )
    case(
        "repeated_hour_bound",
        {
            "timeZone": "Europe/London",
            "start": "2026-10-25T01:30:00+01:00",
            "end": "2026-10-25T01:30:00+00:00",
        },
        None,
        vf="2026-10-01T00:00:00Z",
        vu="2026-11-01T00:00:00Z",
        note="01:30 happens twice on 2026-10-25; the offset picks which.",
    )
    case(
        "lmt_bound",
        {"timeZone": NY, "start": "1883-11-01T00:00:00Z", "end": "1883-12-01T00:00:00Z"},
        "time_zone_offset_unsupported",
        "/window/start",
        vf="1883-01-01T00:00:00Z",
        vu="1884-01-01T00:00:00Z",
        utc=True,
        note="New York's offset before 1883-11-18 is not whole minutes.",
    )
    case(
        "too_many_offset_changes",
        {"timeZone": NY, "start": "2000-01-01T00:00:00Z", "end": "2040-01-01T00:00:00Z"},
        "list_too_long",
        f"{GB}/offsets",
        vf="2000-01-01T00:00:00Z",
        vu="2040-01-01T00:00:00Z",
        utc=True,
    )
    case(
        "past_zone_data",
        {
            "timeZone": "Europe/Berlin",
            "start": "9999-12-30T00:00:00Z",
            "end": "9999-12-31T00:00:00Z",
        },
        "time_invalid",
        "/window/end",
        vf="9999-12-01T00:00:00Z",
        vu="9999-12-31T23:59:59Z",
        utc=True,
    )
    case(
        "utc_to_the_end",
        {"timeZone": "UTC", "start": "9999-12-30T00:00:00Z", "end": "9999-12-31T23:59:59Z"},
        None,
        vf="9999-12-01T00:00:00Z",
        vu="9999-12-31T23:59:59Z",
        validity_paths=["/validFrom", "/validUntil"],
    )
    case(
        "validity_in_local_mean_time",
        {"timeZone": NY, "start": "2027-03-08T09:00:00-05:00", "end": "2027-03-19T17:00:00-04:00"},
        None,
        vf="1883-01-01T00:00:00Z",
        validity_paths=["/validFrom", "/validUntil"],
        note="Round 8 X19: validity bounds get no zone check, so New York's local mean time at validFrom (not whole minutes) is no refusal; the reading prints the offset with seconds.",
    )
    case(
        "validity_past_zone_data",
        {"timeZone": NY, "start": "2027-03-08T09:00:00-05:00", "end": "2027-03-19T17:00:00-04:00"},
        None,
        vu="9999-12-31T23:59:59Z",
        validity_paths=["/validFrom", "/validUntil"],
        note="Round 8 X19: validUntil lies past the zone data's last instant, so it has no reading and is left out of localTimes.",
    )
    case(
        "z8_copied_pauses_cut_without_rewrite",
        {
            "timeZone": NY,
            "start": "2027-03-10T14:00:00Z",
            "end": "2027-03-19T21:00:00Z",
            "pauses": [
                {"start": "2027-03-09T14:00:00Z", "end": "2027-03-10T15:00:00Z"},
                {"start": "2027-03-19T20:00:00Z", "end": "2027-03-19T22:00:00Z"},
                {"start": "2027-03-20T00:00:00Z", "end": "2027-03-20T01:00:00Z"},
            ],
        },
        None,
        copied=["timeZone", "start", "end", "pauses"],
        note="Round 8 X19: copied pauses cut to the child's window, or dropped, are part of the filled window.pauses member and get no rewrite.",
    )
    case(
        "ny_validity_far_back",
        dict(u1, weekly=None)
        if False
        else {
            "timeZone": NY,
            "start": "2027-03-08T09:00:00-05:00",
            "end": "2027-03-19T17:00:00-04:00",
        },
        None,
        vf="0001-01-01T00:00:00Z",
        validity_paths=["/validFrom", "/validUntil"],
        note="validFrom's local time in New York falls before year 1, so it has no reading.",
    )
    case("weekly_whole_week", dict(u1, weekly=[{"from": "mon 00:00", "until": "sun 24:00"}]), None)
    case("weekly_canonical", dict(u1, weekly=[{"from": "mon 09:00", "until": "mon 17:00"}]), None)
    case(
        "weekly_reordered_only",
        dict(
            u1,
            weekly=[
                {"from": "tue 09:00", "until": "tue 17:00"},
                {"from": "mon 09:00", "until": "mon 17:00"},
            ],
        ),
        None,
        note="Sorting is the canonical form, not a rewrite.",
    )
    case(
        "weekly_mixed_list",
        dict(u1, weekly=[MON_FRI_9_17, {"from": "sat 10:00", "until": "sat 12:00"}]),
        None,
        note="Round 5 Z7: arcs and shorthand objects in one list, taken as their union.",
    )
    case(
        "weekly_bare_shorthand",
        dict(u1, weekly=MON_FRI_9_17),
        "wrong_type",
        "/window/weekly",
        note="The weekly value is always a list.",
    )
    pz = "2027-03-10T12:00:00-05:00"
    case(
        "pauses_merged_and_converted",
        dict(
            u1,
            pauses=[
                {"start": "2027-03-15T10:00:00-04:00", "end": "2027-03-15T11:00:00-04:00"},
                {"start": "2027-03-10T12:00:00-05:00", "end": "2027-03-10T13:00:00-05:00"},
                {"start": "2027-03-15T11:00:00-04:00", "end": "2027-03-15T12:00:00-04:00"},
                {"start": "2027-03-15T10:30:00-04:00", "end": "2027-03-15T10:45:00-04:00"},
            ],
        ),
        None,
    )
    case(
        "pauses_empty", dict(u1, pauses=[]), None, note="An empty list is dropped (dropped_empty)."
    )
    case(
        "pause_inverted",
        dict(u1, pauses=[{"start": pz, "end": pz}]),
        "pause_inverted",
        "/window/pauses/0/end",
    )
    case(
        "pause_cut_at_window_start",
        dict(
            u1, pauses=[{"start": "2027-03-08T08:00:00-05:00", "end": "2027-03-08T10:00:00-05:00"}]
        ),
        None,
        note="Round 10 R10-11: a pause partly before the window is cut to start at the window's start (cut_to_window). Refused as pause_outside_window before round 10.",
    )
    case(
        "pause_cut_at_window_end",
        dict(
            u1, pauses=[{"start": "2027-03-19T16:00:00-04:00", "end": "2027-03-19T18:00:00-04:00"}]
        ),
        None,
        note="Round 10 R10-11: a pause partly after the window is cut to end at the window's end. Refused as pause_outside_window before round 10.",
    )
    case(
        "pause_cut_at_both_ends",
        dict(
            u1, pauses=[{"start": "2027-03-01T00:00:00-05:00", "end": "2027-03-25T00:00:00-04:00"}]
        ),
        None,
        note="Round 10 R10-11: a pause over the whole window is cut at both ends; the window then allows nothing.",
    )
    case(
        "pause_cut_then_merged",
        dict(
            u1,
            pauses=[
                {"start": "2027-03-08T09:30:00-05:00", "end": "2027-03-08T11:00:00-05:00"},
                {"start": "2027-03-08T08:00:00-05:00", "end": "2027-03-08T10:00:00-05:00"},
            ],
        ),
        None,
        note="Round 10 R10-11: the cut comes before merging; the cut pause and the one it overlaps merge into one.",
    )
    case(
        "pause_wholly_before_window",
        dict(
            u1, pauses=[{"start": "2027-03-08T07:00:00-05:00", "end": "2027-03-08T09:00:00-05:00"}]
        ),
        "pause_outside_window",
        "/window/pauses/0/start",
        note="Round 10 R10-11: a pause that ends at the window's start shares no instant with it, which catches a wrong day, month or year.",
    )
    case(
        "pause_wholly_after_window",
        dict(
            u1, pauses=[{"start": "2027-03-19T17:00:00-04:00", "end": "2027-03-19T18:00:00-04:00"}]
        ),
        "pause_outside_window",
        "/window/pauses/0/end",
        note="Round 10 R10-11: a pause that starts at the window's end is still refused.",
    )
    case(
        "pause_wrong_year",
        dict(
            u1, pauses=[{"start": "2026-03-05T12:00:00-05:00", "end": "2026-03-05T13:00:00-05:00"}]
        ),
        "pause_outside_window",
        "/window/pauses/0/start",
        note="Round 10 R10-11: a pause written with last year's date lies wholly before the window.",
    )
    case(
        "r10_11_exam_block_cut_at_window_end",
        {
            "timeZone": NY,
            "start": "2027-04-19T08:00:00-04:00",
            "end": "2027-05-05T18:00:00-04:00",
            "pauses": [{"start": "2027-05-03T00:00:00-04:00", "end": "2027-05-08T00:00:00-04:00"}],
        },
        None,
        vf="2027-04-01T00:00:00Z",
        vu="2027-06-01T00:00:00Z",
        note="Round 10 R10-11: the university's exam block, 2027-05-03 to 2027-05-08, under a window that ends 2027-05-05 18:00 local, builds cut at the window's end.",
    )
    case(
        "pause_zone_mismatch",
        dict(
            u1, pauses=[{"start": "2027-03-15T10:00:00-05:00", "end": "2027-03-15T11:00:00-04:00"}]
        ),
        "time_offset_mismatch",
        "/window/pauses/0/start",
    )
    case(
        "pause_missing_end",
        dict(u1, pauses=[{"start": pz}]),
        "missing_member",
        "/window/pauses/0/end",
        note="Round 9 R9-4: an absent pause bound is missing_member.",
    )
    case(
        "pause_extra_member",
        dict(u1, pauses=[{"start": pz, "end": "2027-03-10T13:00:00-05:00", "reason": "x"}]),
        "unknown_member",
        "/window/pauses/0/reason",
    )
    case("pauses_not_list", dict(u1, pauses={"start": pz}), "wrong_type", "/window/pauses")
    case("max_run", dict(u1, maxRunMinutes=120, minClockSkewSeconds=30), None)
    case("max_run_zero", dict(u1, maxRunMinutes=0), "wrong_type", "/window/maxRunMinutes")
    case("max_run_float", dict(u1, maxRunMinutes=120.0), "wrong_type", "/window/maxRunMinutes")
    case("max_run_too_big", dict(u1, maxRunMinutes=2**53), "wrong_type", "/window/maxRunMinutes")
    case(
        "min_skew_zero",
        dict(u1, minClockSkewSeconds=0),
        "clock_skew_invalid",
        "/window/minClockSkewSeconds",
    )
    case(
        "min_skew_121",
        dict(u1, minClockSkewSeconds=121),
        "clock_skew_invalid",
        "/window/minClockSkewSeconds",
    )
    case(
        "min_skew_string",
        dict(u1, minClockSkewSeconds="30"),
        "wrong_type",
        "/window/minClockSkewSeconds",
    )
    case("not_object", [u1], "wrong_type", "/window")
    parent_copy = {
        "timeZone": NY,
        "start": "2027-03-10T14:00:00Z",
        "end": "2027-03-19T21:00:00Z",
        "pauses": [
            {"start": "2027-03-09T14:00:00Z", "end": "2027-03-09T15:00:00Z"},
            {"start": "2027-03-10T13:00:00Z", "end": "2027-03-10T15:00:00Z"},
            {"start": "2027-03-15T14:00:00Z", "end": "2027-03-15T15:00:00Z"},
        ],
    }
    case(
        "z8_copied_bounds_and_pauses",
        dict(parent_copy, start="2027-03-10T09:00:00-05:00"),
        None,
        copied=["timeZone", "end", "pauses"],
        note="Round 5 Z8: a sub-grant copies end and pauses from the parent; the request gives start. Copied bounds skip the offset rules; copied pauses are cut to the child's window, and one wholly before it is dropped.",
    )
    case(
        "z8_request_bound_still_checked",
        parent_copy,
        "time_offset_mismatch",
        "/window/start",
        copied=["timeZone", "pauses"],
        note="The request's own Z bound still needs timesAreUtc.",
    )
    case(
        "z8_copied_bound_not_canonical",
        dict(parent_copy, end="2027-03-19T17:00:00-04:00"),
        "not_canonical",
        "/window/end",
        copied=["end"],
        utc=True,
        note="A copied bound is already a grant time.",
    )
    v_cases = validator_windows(data, cases)
    zoned = []
    for zname, text, utc, intent in [
        (NY, "2027-07-01T09:00:00-04:00", False, None),
        (NY, "2027-07-01T13:00:00Z", False, "time_offset_mismatch"),
        (NY, "2027-07-01T13:00:00Z", True, None),
        (NY, "2027-07-01T13:00:00+00:00", False, "time_offset_mismatch"),
        (NY, "2027-07-01T09:00:00-05:00", False, "time_offset_mismatch"),
        (NY, "2027-07-01T09:00:00", False, None),
        (NY, "2027-07-01T09:00:00", True, "time_invalid"),
        (NY, "2026-11-01T01:30:00", False, "time_invalid"),
        (NY, "2026-03-08T02:30:00", False, "time_invalid"),
        (NY, "2026-03-08T03:00:00", False, None),
        ("UTC", "2027-01-04T09:00:00", True, None),
        ("Europe/London", "2027-01-04T09:00:00", True, None),
        ("Asia/Kathmandu", "2027-01-04T09:00:00", False, None),
        (NY, "2027-07-01T09:00:00.5-04:00", False, "time_fraction_not_allowed"),
        ("Europe/London", "2027-01-04T09:00:00Z", False, None),
        ("Asia/Kathmandu", "2027-01-04T09:00:00+05:45", False, None),
        ("UTC", "2027-01-04T09:00:00+01:00", True, "time_offset_mismatch"),
    ]:
        z = data.zone(zname)
        r = ref_grant_input(text)
        local = ref_local(text, z) if r.get("code") == "time_invalid" else None
        if local is not None and "unique" in local:
            sec = local["unique"]
            if utc and local["offset"] != 0:
                got: Dict[str, Any] = {"code": "time_invalid", "path": "/window/start"}
            else:
                got = {"utc": iso(sec), "local": local_or_none(zname, z, sec)}
        elif "code" in r:
            got = {"code": r["code"], "path": "/window/start"}
        else:
            sec = secs(r["utc"])
            at = offset_at(z, sec)
            if (r["offsetSeconds"] != 0 and r["offsetSeconds"] != at) or (
                r["offsetSeconds"] == 0 and at != 0 and not utc
            ):
                got = {"code": "time_offset_mismatch", "path": "/window/start"}
            else:
                got = {"utc": r["utc"], "local": local_or_none(zname, z, sec)}
        if got.get("code") != intent:
            fail(f"zoned bound {text} in {zname}: {got}")
        zoned.append({"timeZone": zname, "input": text, "timesAreUtc": utc, "expected": got})
    return {
        "zonedBounds": zoned,
        "description": "The window (design 3.2, 3.3.12 to 3.3.15, round 5 Z7 and Z8). builder: build_window with the request's window at /window, the grant's at /credentialSubject/engagement/window, the validity given, timesAreUtc, and the members a sub-grant copied from its parent; expected is the canonical window, the rewrites (sorted by their JCS bytes), the local readings (sorted by path) and builderFilled, or the code and path. validator: validate_window at /w with the grant's recorded release. zonedBounds: parse_zoned_bound_input for a window bound read on its own at /window/start, with the window's zone, giving the UTC text and its local reading for the report, or the code. A local time written without an offset is read in the window's zone when it names exactly one instant (round 6 V21), and refused (time_invalid) when it is repeated or skipped, or when timesAreUtc is set and the zone is not at zero then. A request pause partly outside the window is cut to it and reported cut_to_window, from the cut bounds of the request's pause to the same bounds of the grant pause it went into; a pause wholly outside is pause_outside_window; the validator gives not_canonical for a pause partly outside (round 10 R10-11).",
        "builder": cases,
        "validator": v_cases,
    }


def validator_windows(data: Data, built: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for c in built:
        if "window" in c["expected"]:
            out.append(
                {
                    "name": c["name"],
                    "validFrom": c["validFrom"],
                    "validUntil": c["validUntil"],
                    "recordedRelease": "2026f",
                    "window": c["expected"]["window"],
                    "expected": {"ok": True},
                }
            )
    base = next(c for c in built if c["name"] == "u1")["expected"]["window"]
    utc_base = next(c for c in built if c["name"] == "window_equals_validity")["expected"]["window"]
    VF, VU = "2027-03-01T00:00:00Z", "2027-04-01T00:00:00Z"
    bad: List[Tuple[str, Dict[str, Any], str, str]] = [
        (
            "start_with_offset",
            dict(base, start="2027-03-08T09:00:00-05:00"),
            "not_canonical",
            "/w/start",
        ),
        (
            "start_wrong_offset",
            dict(base, start="2027-03-08T10:00:00-04:00"),
            "time_offset_mismatch",
            "/w/start",
        ),
        (
            "start_plus_zero",
            dict(base, start="2027-03-08T14:00:00+00:00"),
            "not_canonical",
            "/w/start",
        ),
        ("zone_case", dict(base, timeZone="america/new_york"), "not_canonical", "/w/timeZone"),
        (
            "no_zone",
            {k: v for k, v in base.items() if k != "timeZone"},
            "missing_time_zone",
            "/w/timeZone",
        ),
        (
            "no_offsets",
            {k: v for k, v in base.items() if k != "offsets"},
            "missing_window_offsets",
            "/w/offsets",
        ),
        (
            "utc_with_offsets",
            dict(utc_base, offsets=[{"from": VF, "offset": "+00:00"}]),
            "not_canonical",
            "/w/offsets",
        ),
        (
            "offsets_changed",
            dict(base, offsets=[base["offsets"][0]]),
            "time_zone_rules_changed",
            "/w/offsets",
        ),
        ("weekly_shorthand", dict(base, weekly=[MON_FRI_9_17]), "not_canonical", "/w/weekly"),
        ("weekly_bare_shorthand", dict(base, weekly=MON_FRI_9_17), "wrong_type", "/w/weekly"),
        (
            "weekly_whole",
            dict(base, weekly=[{"from": "mon 00:00", "until": "sun 24:00"}]),
            "not_canonical",
            "/w/weekly",
        ),
        ("pauses_empty", dict(base, pauses=[]), "not_canonical", "/w/pauses"),
        (
            "pauses_touching",
            dict(
                base,
                pauses=[
                    {"start": "2027-03-10T17:00:00Z", "end": "2027-03-10T18:00:00Z"},
                    {"start": "2027-03-10T18:00:00Z", "end": "2027-03-10T19:00:00Z"},
                ],
            ),
            "not_canonical",
            "/w/pauses/1",
        ),
        (
            "pauses_unsorted",
            dict(
                base,
                pauses=[
                    {"start": "2027-03-11T17:00:00Z", "end": "2027-03-11T18:00:00Z"},
                    {"start": "2027-03-10T18:00:00Z", "end": "2027-03-10T19:00:00Z"},
                ],
            ),
            "not_canonical",
            "/w/pauses/1",
        ),
        (
            "pause_converted_not_canonical",
            dict(
                base, pauses=[{"start": "2027-03-10T12:00:00-05:00", "end": "2027-03-10T18:00:00Z"}]
            ),
            "not_canonical",
            "/w/pauses/0/start",
        ),
        # Round 10 R10-11: a pause partly outside the window is not
        # canonical, because a builder cuts it; one wholly outside is still
        # pause_outside_window.
        (
            "pause_partly_before_window",
            dict(base, pauses=[{"start": "2027-03-08T13:00:00Z", "end": "2027-03-08T15:00:00Z"}]),
            "not_canonical",
            "/w/pauses/0/start",
        ),
        (
            "pause_partly_after_window",
            dict(base, pauses=[{"start": "2027-03-19T20:00:00Z", "end": "2027-03-19T22:00:00Z"}]),
            "not_canonical",
            "/w/pauses/0/end",
        ),
        (
            "pause_partly_outside_both_ends",
            dict(base, pauses=[{"start": "2027-03-08T13:00:00Z", "end": "2027-03-19T22:00:00Z"}]),
            "not_canonical",
            "/w/pauses/0/start",
        ),
        (
            "pause_wholly_before_window",
            dict(base, pauses=[{"start": "2027-03-08T12:00:00Z", "end": "2027-03-08T14:00:00Z"}]),
            "pause_outside_window",
            "/w/pauses/0/start",
        ),
        (
            "pause_wholly_after_window",
            dict(base, pauses=[{"start": "2027-03-19T21:00:00Z", "end": "2027-03-19T22:00:00Z"}]),
            "pause_outside_window",
            "/w/pauses/0/end",
        ),
        ("unknown_member", dict(base, note="x"), "unknown_member", "/w/note"),
        ("max_run_float", dict(base, maxRunMinutes=60.0), "wrong_type", "/w/maxRunMinutes"),
    ]
    for name, w, code, path in bad:
        out.append(
            {
                "name": name,
                "validFrom": VF,
                "validUntil": VU,
                "recordedRelease": "2026f",
                "window": w,
                "expected": {"code": code, "path": path},
            }
        )
    out.append(
        {
            "name": "offsets_changed_newer_release",
            "validFrom": VF,
            "validUntil": VU,
            "recordedRelease": "2027a",
            "window": dict(base, offsets=[base["offsets"][0]]),
            "expected": {"code": "time_zone_data_outdated", "path": "/w/offsets"},
        }
    )
    out.append(
        {
            "name": "zone_unknown_newer_release",
            "validFrom": VF,
            "validUntil": VU,
            "recordedRelease": "2027a",
            "window": dict(base, timeZone="America/Nowhere"),
            "expected": {"code": "time_zone_data_outdated", "path": "/w/timeZone"},
        }
    )
    return out


# ------------------------------------------------------------ native instants

INSTANT_MEMBERS = {"count", "binary64", "binary32", "unit", "epochSeconds"}
INSTANT_VALUES = ["count", "binary64", "binary32"]
I64_MAX = 2**63 - 1


def is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def ref_instant(request: Any) -> Dict[str, Any]:
    """instantText (design section 9, round 16 F16-4), a second reader with
    exact fractions throughout: the exact value (the count, or the binary
    float's exact value) times the unit, plus epochSeconds, floored once to
    the nanosecond toward the past."""

    def err(code: str, path: str) -> Dict[str, Any]:
        return {"code": code, "path": path}

    if not isinstance(request, dict):
        return err("wrong_type", "")
    unknown = sorted(k for k in request if k not in INSTANT_MEMBERS)
    if unknown:
        return err("unknown_member", "/" + unknown[0])
    present = [k for k in INSTANT_VALUES if k in request]
    if len(present) != 1:
        return err("wrong_type", "/" + present[0] if present else "")
    member = present[0]
    raw = request[member]
    if not isinstance(raw, str):
        return err("wrong_type", "/" + member)
    if member == "count":
        if not re.fullmatch(r"-?(0|[1-9][0-9]*)", raw):
            return err("wrong_type", "/count")
    elif not re.fullmatch(r"[0-9a-f]{%d}" % (16 if member == "binary64" else 8), raw):
        return err("wrong_type", "/" + member)
    unit = request.get("unit")
    if unit is None:
        return err("missing_member", "/unit")
    if not isinstance(unit, list) or len(unit) != 2:
        return err("wrong_type", "/unit")
    for i, part in enumerate(unit):
        if not is_int(part) or not 1 <= part <= I64_MAX:
            return err("wrong_type", f"/unit/{i}")
    epoch = request.get("epochSeconds", 0)
    if not is_int(epoch) or not MIN_S <= epoch <= MAX_S:
        return err("wrong_type", "/epochSeconds")
    if member == "count":
        value = Fraction(int(raw))
    else:
        x = float_of(member, raw)
        if math.isnan(x) or math.isinf(x):
            return err("time_invalid", "/" + member)
        value = Fraction(x)
    ns = math.floor((value * Fraction(unit[0], unit[1]) + epoch) * NS)
    if not MIN_NS <= ns <= MAX_NS:
        return err("time_invalid", "/" + member)
    return {"ok": format_target(ns), "ns": str(ns)}


def instants() -> Dict[str, Any]:
    cases: List[Dict[str, Any]] = []

    def case(name: str, about: str, request: Any, intent: Any) -> None:
        got = ref_instant(request)
        want = {"ok": intent} if isinstance(intent, str) else {"code": intent[0], "path": intent[1]}
        if {k: v for k, v in got.items() if k != "ns"} != want:
            fail(f"instants/{name}: the reference says {got}, the design says {want}")
        cases.append({"name": name, "about": about, "request": request, "expected": got})

    ns_unit = [1, 1_000_000_000]
    # Round 16 canon M3: C++ floating time points.
    cpp_exact, cpp_chrono = cpp_double_minutes()
    gap_whole, gap_part, floored_gap = cpp_double_minutes_gaps()
    if (gap_whole, gap_part, floored_gap) != (59, Fraction(19813, 32768), 60):
        fail(f"instants: the C++ double gaps {gap_whole} {gap_part} {floored_gap}")
    case(
        "cpp_double_minutes",
        f"C++ sys_time<duration<double, ratio<60>>> holding 30155460.016666666: exactly "
        f"{gap_whole} and {gap_part} ns before the window bound {cpp_chrono} that "
        f"std::chrono::floor gives; the floored answer is {floored_gap} ns before it",
        {"binary64": "417cc22c40444444", "unit": [60, 1]},
        cpp_exact,
    )
    float_exact, float_product = cpp_float_seconds()
    case(
        "cpp_float_seconds",
        f"C++ sys_time<duration<float>> holding 1809332352, exact; a float multiply by 1e9 gives "
        f"{float_product}",
        {"binary32": "4ed7b071", "unit": [1, 1]},
        float_exact,
    )
    # Round 15 canon L1 and round 16: Swift Dates from 2001-01-01.
    swift_exact, swift_1970 = swift_next_down("2027-05-03T07:00:00Z")
    below = math.nextafter(float(secs("2027-05-03T07:00:00Z") - 978307200), -math.inf)
    if float_bits("binary64", below) != "41c8c42eb7ffffff":
        fail("instants: the Swift value's bits")
    swift_unit: Dict[str, Any] = {"unit": [1, 1], "epochSeconds": 978307200}
    case(
        "swift_next_down",
        f"Swift Date(timeIntervalSinceReferenceDate: 831020400.0.nextDown), 120 ns before the "
        f"bound; through timeIntervalSince1970 it rounds to {swift_1970}",
        dict(swift_unit, binary64="41c8c42eb7ffffff"),
        swift_exact,
    )
    case(
        "swift_bound",
        "Swift Date(timeIntervalSinceReferenceDate: 831020400.0)",
        dict(swift_unit, binary64="41c8c42eb8000000"),
        "2027-05-03T07:00:00Z",
    )
    case(
        "swift_400_microseconds_before",
        "Swift Date 0.4 ms before the bound",
        dict(swift_unit, binary64="41c8c42eb7fff2e5"),
        "2027-05-03T06:59:59.999600052Z",
    )
    # Negative values floor toward the past; truncation would not.
    case(
        "negative_tenth_of_a_nanosecond",
        "-1e-10 s floors to the nanosecond before 1970; truncation gives 1970-01-01T00:00:00Z",
        {"binary64": float_bits("binary64", -1e-10), "unit": [1, 1]},
        "1969-12-31T23:59:59.999999999Z",
    )
    case(
        "negative_half_second",
        "-0.5 s",
        {"binary64": float_bits("binary64", -0.5), "unit": [1, 1]},
        "1969-12-31T23:59:59.5Z",
    )
    case(
        "negative_zero",
        "-0.0 is zero",
        {"binary64": "8000000000000000", "unit": [1, 1]},
        "1970-01-01T00:00:00Z",
    )
    case(
        "smallest_subnormal",
        "the smallest positive binary64, 2^-1074 s",
        {"binary64": "0000000000000001", "unit": [1, 1]},
        "1970-01-01T00:00:00Z",
    )
    case(
        "smallest_negative_subnormal",
        "the smallest negative binary64 floors to one nanosecond before 1970",
        {"binary64": "8000000000000001", "unit": [1, 1]},
        "1969-12-31T23:59:59.999999999Z",
    )
    case(
        "smallest_negative_binary32_subnormal",
        "the smallest negative binary32, -2^-149 s",
        {"binary32": "80000001", "unit": [1, 1]},
        "1969-12-31T23:59:59.999999999Z",
    )
    # Integer counts in any unit.
    case(
        "thirds_below_the_second",
        "count 5427982802 at 1/3 s",
        {"count": "5427982802", "unit": [1, 3]},
        "2027-05-03T07:00:00.666666666Z",
    )
    case(
        "thirds_at_the_second",
        "count 5427982803 at 1/3 s",
        {"count": "5427982803", "unit": [1, 3]},
        "2027-05-03T07:00:01Z",
    )
    case(
        "negative_third",
        "count -1 at 1/3 s floors toward the past",
        {"count": "-1", "unit": [1, 3]},
        "1969-12-31T23:59:59.666666666Z",
    )
    case(
        "dotnet_ticks",
        ".NET ticks from 0001-01-01, 100 ns each",
        {"count": "639449244009999999", "unit": [1, 10_000_000], "epochSeconds": MIN_S},
        "2027-05-03T07:00:00.9999999Z",
    )
    case(
        "dotnet_last_tick",
        "the last .NET tick, DateTime.MaxValue",
        {"count": "3155378975999999999", "unit": [1, 10_000_000], "epochSeconds": MIN_S},
        "9999-12-31T23:59:59.9999999Z",
    )
    case(
        "python_microseconds",
        "a Python datetime as microseconds since 1970",
        {"count": "1809327600999999", "unit": [1, 1_000_000]},
        "2027-05-03T07:00:00.999999Z",
    )
    case(
        "javascript_milliseconds",
        "a JavaScript Date's getTime()",
        {"count": "1809327600999", "unit": [1, 1000]},
        "2027-05-03T07:00:00.999Z",
    )
    case(
        "java_go_nanoseconds",
        "a Java Instant or Go time.Time as nanoseconds since 1970",
        {"count": "1809327600999999999", "unit": ns_unit},
        "2027-05-03T07:00:00.999999999Z",
    )
    case(
        "beyond_int64_nanoseconds",
        "2300-01-01T00:00:00Z as nanoseconds, past int64 (2262), exact",
        {"count": str(secs("2300-01-01T00:00:00Z") * NS), "unit": ns_unit},
        "2300-01-01T00:00:00Z",
    )
    case(
        "epoch_defaults_to_1970",
        "epochSeconds left out is 0",
        {"count": "0", "unit": [1, 1]},
        "1970-01-01T00:00:00Z",
    )
    case(
        "minus_zero_count",
        "-0 is zero",
        {"count": "-0", "unit": [1, 1], "epochSeconds": 0},
        "1970-01-01T00:00:00Z",
    )
    # The range's ends.
    case(
        "first_instant",
        "0001-01-01T00:00:00Z",
        {"count": str(MIN_NS), "unit": ns_unit},
        "0001-01-01T00:00:00Z",
    )
    case(
        "before_the_first_instant",
        "one nanosecond before 0001-01-01",
        {"count": str(MIN_NS - 1), "unit": ns_unit},
        ("time_invalid", "/count"),
    )
    case(
        "last_instant",
        "9999-12-31T23:59:59.999999999Z",
        {"count": str(MAX_NS), "unit": ns_unit},
        "9999-12-31T23:59:59.999999999Z",
    )
    case(
        "after_the_last_instant",
        "one nanosecond after the last instant",
        {"count": str(MAX_NS + 1), "unit": ns_unit},
        ("time_invalid", "/count"),
    )
    case(
        "floored_back_into_range",
        "half a nanosecond before 10000-01-01 floors to the last instant",
        {"count": str(MAX_NS * 2 + 1), "unit": [1, 2_000_000_000]},
        "9999-12-31T23:59:59.999999999Z",
    )
    case(
        "widest_unit",
        "count 1 at (2^63 - 1)/(2^63 - 1) s",
        {"count": "1", "unit": [I64_MAX, I64_MAX]},
        "1970-01-01T00:00:01Z",
    )
    case(
        "largest_binary64",
        "the largest finite binary64 at the smallest unit is far out of range",
        {"binary64": "7fefffffffffffff", "unit": [1, I64_MAX]},
        ("time_invalid", "/binary64"),
    )
    case(
        "count_past_128_bits",
        "a 40-digit count is out of range at any unit",
        {"count": "1" * 40, "unit": [1, I64_MAX]},
        ("time_invalid", "/count"),
    )
    # NaN and the infinities.
    for name, member, bits in [
        ("nan", "binary64", "7ff8000000000000"),
        ("infinity", "binary64", "7ff0000000000000"),
        ("negative_infinity", "binary64", "fff0000000000000"),
        ("binary32_nan", "binary32", "7fc00000"),
        ("binary32_infinity", "binary32", "7f800000"),
    ]:
        case(
            name,
            f"{member} {bits} names no instant",
            {member: bits, "unit": [1, 1]},
            (
                "time_invalid",
                "/" + member,
            ),
        )
    # Shapes.
    shapes: List[Tuple[str, Any, str, str]] = [
        ("not_an_object", [], "wrong_type", ""),
        ("no_value", {"unit": [1, 1]}, "wrong_type", ""),
        (
            "count_and_binary64",
            {"count": "1", "binary64": "417cc22c40444444", "unit": [1, 1]},
            "wrong_type",
            "/count",
        ),
        # Round 17 F17-9 (canon L3): with more than one value member, the
        # refusal points at the first present in the order count, binary64,
        # binary32.
        (
            "binary64_and_binary32",
            {"binary64": "417cc22c40444444", "binary32": "4ed7b071", "unit": [1, 1]},
            "wrong_type",
            "/binary64",
        ),
        ("count_as_a_number", {"count": 1, "unit": [1, 1]}, "wrong_type", "/count"),
        ("count_leading_zero", {"count": "01", "unit": [1, 1]}, "wrong_type", "/count"),
        ("count_plus_sign", {"count": "+1", "unit": [1, 1]}, "wrong_type", "/count"),
        ("count_with_a_fraction", {"count": "1.0", "unit": [1, 1]}, "wrong_type", "/count"),
        ("count_empty", {"count": "", "unit": [1, 1]}, "wrong_type", "/count"),
        (
            "binary64_upper_case",
            {"binary64": "417CC22C40444444", "unit": [1, 1]},
            "wrong_type",
            "/binary64",
        ),
        (
            "binary64_short",
            {"binary64": "417cc22c4044444", "unit": [1, 1]},
            "wrong_type",
            "/binary64",
        ),
        (
            "binary32_given_64_bits",
            {"binary32": "417cc22c40444444", "unit": [1, 1]},
            "wrong_type",
            "/binary32",
        ),
        ("no_unit", {"count": "1"}, "missing_member", "/unit"),
        ("unit_of_one", {"count": "1", "unit": [1]}, "wrong_type", "/unit"),
        ("unit_zero", {"count": "1", "unit": [0, 1]}, "wrong_type", "/unit/0"),
        ("unit_with_a_fraction", {"count": "1", "unit": [60.0, 1]}, "wrong_type", "/unit/0"),
        ("unit_past_int64", {"count": "1", "unit": [1, 2**63]}, "wrong_type", "/unit/1"),
        (
            "epoch_out_of_range",
            {"count": "1", "unit": [1, 1], "epochSeconds": MAX_S + 1},
            "wrong_type",
            "/epochSeconds",
        ),
        (
            "an_offset",
            {"count": "1", "unit": [1, 1], "offset": "+05:30"},
            "unknown_member",
            "/offset",
        ),
        (
            "malformed_unit_before_range",
            {"count": "1" * 40, "unit": [0, 1]},
            "wrong_type",
            "/unit/0",
        ),
    ]
    for name, request, code, path in shapes:
        case(name, f"{code} at {path or 'the request'}", request, (code, path))
    return {
        "description": "Native instants (design 3.8, typed wrappers, and section 9, instantText; round 16 F16-4). Each case is an instantText request and its answer: ok, the target time a typed wrapper passes on, and ns, its nanoseconds since 1970 as a decimal string; or the code and path. The request gives exactly one of count (a decimal integer string, an optional -, no leading zero), binary64 (16 lowercase hex digits) or binary32 (8 lowercase hex digits), the unit as [numerator, denominator] in seconds, and epochSeconds (default 0). The instant is the exact value (the count, or the exact value the bits encode) times the unit, plus epochSeconds, floored once to the nanosecond toward the past, never rounded, written in UTC with Z and a fraction with no trailing zeros. NaN, the infinities and instants outside 0001-01-01T00:00:00Z to 9999-12-31T23:59:59.999999999Z are time_invalid. Every expected value is computed with exact fractions, never with floats.",
        "cases": cases,
    }


# ------------------------------------------------------------ main


def find_crate(explicit: Optional[str]) -> Path:
    if explicit:
        return Path(explicit)
    hits = sorted(glob.glob(os.path.expanduser("~/.cargo/registry/src/*/jiff-tzdb-1.0.0")))
    if not hits:
        fail("jiff-tzdb 1.0.0 is not in the cargo registry; run cargo fetch, or pass --jiff-tzdb")
    return Path(hits[0])


def write(name: str, doc: Dict[str, Any]) -> None:
    path = OUT / name
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    # A no-break space prints as a space; write it as the escape \u00a0 so
    # the file shows it (round 15 canon L8).
    text = text.replace("\u00a0", "\\u00a0")
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--jiff-tzdb", help="jiff-tzdb crate source directory")
    args = ap.parse_args()
    data = Data(find_crate(args.jiff_tzdb))
    versions = json.loads((OUT / "versions.json").read_text(encoding="utf-8"))
    if (
        versions["timeZone"] != data.release
        or versions["concatenatedZoneinfoSha256"] != data.blob_sha
    ):
        fail(
            "jiff-tzdb's release or data differ from versions.json; rerun scripts/gen_engagement_zone_names.py first"
        )

    lists = json.loads((OUT / "zone-name-lists.json").read_text(encoding="utf-8"))
    if lists["timeZone"] != data.release:
        fail("zone-name-lists.json is for another release")
    for name in lists["accepted"]:
        if name != "UTC":
            data.zone(name)  # every accepted name loads from the bundled bytes

    write("grant-times.json", grant_times(data))
    write("zone-names.json", zone_names(lists))
    write("weekly.json", weekly_vectors())
    write("windows.json", windows(data, lists))
    write("schedules.json", schedules(data))
    write("decisions.json", decisions(data))
    write("openings.json", openings(data))
    write("instants.json", instants())
    write("cutting-pauses.json", cutting_pauses(data))


if __name__ == "__main__":
    main()
