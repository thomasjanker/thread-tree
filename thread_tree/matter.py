"""Matter facts from DNS-SD records (SRP registrations over the air, mDNS in the LAN): passive, no pairing."""

from __future__ import annotations

import re

MATTER_SD_TTL = 7 * 86400  # an instance not confirmed for this long is gone (device left that fabric)
INSTANCE_RE = re.compile(r"^([0-9A-Fa-f]{16})-([0-9A-Fa-f]{16})\._matter\._tcp\.", re.ASCII)
COMMISSIONABLE_RE = re.compile(r"^[0-9A-Fa-f]{16}\._matterc\._udp\.", re.ASCII)
HOST_RE = re.compile(r"^([0-9A-Fa-f]{16})\.(?:default\.service\.arpa|local)\.?$", re.ASCII)
INT_KEYS = ("SII", "SAI", "SAT", "T", "ICD", "CM", "D", "DT")
STR_KEYS = ("VP", "DN")


def parse_txt(strings: list[str]) -> dict:
    """'SII=2000' ... -> {'sii': 2000, ...}: the Matter keys only; empty or unknown entries are skipped,
    an integer key with a non-integer value too."""
    out: dict = {}
    for s in strings:
        key, sep, value = s.partition("=")
        if not sep:
            continue
        key = key.strip().upper()
        if key in INT_KEYS:
            try:
                out[key.lower()] = int(value)
            except ValueError:
                continue
        elif key in STR_KEYS and value:
            out[key.lower()] = value
    return out


def summarize(names: list[str], txt: list[str]) -> dict | None:
    """Matter facts of one DNS-SD registration (SRP update or the mDNS records of one host):
    {'host': 'b216518d70d86b88' | None, 'instances': ['0AE6...-0000...', ...] (upper case, sorted, unique),
     'commissionable': bool, 'txt': parse_txt(txt)}; None without any Matter instance."""
    instances: set[str] = set()
    commissionable = False
    host = None
    for name in names:
        m = INSTANCE_RE.match(name)
        if m:
            instances.add(f"{m.group(1)}-{m.group(2)}".upper())
        elif COMMISSIONABLE_RE.match(name):
            commissionable = True
        elif host is None:
            h = HOST_RE.match(name)
            if h:
                host = h.group(1).lower()
    if not instances and not commissionable:
        return None
    return {"host": host, "instances": sorted(instances), "commissionable": commissionable, "txt": parse_txt(txt)}


def live_instances(sd: dict | None, now: float) -> list[tuple[str, float]]:
    """(instance, last confirmed) of the instances confirmed within MATTER_SD_TTL, sorted by name."""
    if not sd:
        return []
    return sorted((i, ts) for i, ts in sd.get("instances", {}).items() if now - ts <= MATTER_SD_TTL)


def fabric_ids(sd: dict | None, now: float) -> list[str]:
    """Sorted distinct fabric IDs (the part before '-') of the instances confirmed within MATTER_SD_TTL."""
    return sorted({i.split("-")[0] for i, _ in live_instances(sd, now)})
