"""mDNS query for Matter devices in the LAN (stdlib only): a PTR question for _matter._tcp and _matterc._udp,
answered unicast (QU bit) with PTR, SRV, TXT and AAAA records. Feeds Engine.on_matter_sd."""

from __future__ import annotations

import ipaddress
import logging
import socket
import struct
import threading
import time

from . import matter

log = logging.getLogger(__name__)

SERVICES = ("_matter._tcp.local", "_matterc._udp.local")
MDNS_GROUP = "ff02::fb"
MDNS_PORT = 5353
TYPE_PTR, TYPE_TXT, TYPE_AAAA, TYPE_SRV = 12, 16, 28, 33
MAX_JUMPS = 64


def build_query(services=SERVICES) -> bytes:
    """One PTR question per service, class IN with the QU bit (unicast answer)."""
    out = struct.pack("!HHHHHH", 0, 0, len(services), 0, 0, 0)
    for service in services:
        for label in service.split("."):
            raw = label.encode()
            out += bytes([len(raw)]) + raw
        out += b"\x00" + struct.pack("!HH", TYPE_PTR, 0x8001)
    return out


def _name(buf: bytes, pos: int) -> tuple[str, int]:
    """Name at pos (with compression pointers) and the position after it in the record."""
    labels: list[str] = []
    end = None
    jumps = 0
    while True:
        length = buf[pos]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            jumps += 1
            if jumps > MAX_JUMPS:
                raise ValueError("too many compression jumps")
            pos = ((length & 0x3F) << 8) | buf[pos + 1]
            continue
        pos += 1
        if length == 0:
            return ".".join(labels), pos if end is None else end
        if length & 0xC0:
            raise ValueError("bad label")
        labels.append(buf[pos:pos + length].decode("utf-8", "replace"))
        pos += length


def parse_message(buf: bytes) -> list[tuple[str, int, object]]:
    """(owner name, type, value) of every PTR, SRV, TXT and AAAA record in answer, authority and additional sections."""
    try:
        _id, _flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
        pos = 12
        for _ in range(qd):
            _, pos = _name(buf, pos)
            pos += 4
        out: list[tuple[str, int, object]] = []
        for _ in range(an + ns + ar):
            owner, pos = _name(buf, pos)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", buf[pos:pos + 10])
            pos += 10
            rdata_end = pos + rdlen
            if rdata_end > len(buf):
                raise ValueError("truncated record")
            value: object | None = None
            if rtype == TYPE_PTR:
                value = _name(buf, pos)[0]
            elif rtype == TYPE_SRV:
                value = _name(buf, pos + 6)[0]
            elif rtype == TYPE_TXT:
                strings, p = [], pos
                while p < rdata_end:
                    n = buf[p]
                    strings.append(buf[p + 1:p + 1 + n].decode("utf-8", "replace"))
                    p += 1 + n
                value = strings
            elif rtype == TYPE_AAAA and rdlen == 16:
                value = str(ipaddress.IPv6Address(buf[pos:rdata_end]))
            if value is not None:
                out.append((owner, rtype, value))
            pos = rdata_end
        return out
    except (IndexError, struct.error, ValueError):
        return []


def _strip_local(name: str) -> str:
    name = name.rstrip(".")
    return name[:-6] if name.lower().endswith(".local") else name


def group_by_host(records) -> list[dict]:
    """[{'host': 'B216518D70D86B88', 'names': [...], 'txt': [...], 'addresses': [...]}]: instances grouped by their
    SRV target; an instance without SRV is dropped."""
    target: dict[str, str] = {}
    txt: dict[str, list[str]] = {}
    addresses: dict[str, list[str]] = {}
    for owner, rtype, value in records:
        if rtype == TYPE_SRV:
            target[owner.rstrip(".")] = _strip_local(value)  # type: ignore[arg-type]
        elif rtype == TYPE_TXT:
            txt.setdefault(owner.rstrip("."), []).extend(value)  # type: ignore[arg-type]
        elif rtype == TYPE_AAAA:
            found = addresses.setdefault(_strip_local(owner), [])
            if value not in found:
                found.append(value)  # type: ignore[arg-type]
    hosts: dict[str, dict] = {}
    for instance, host in target.items():
        g = hosts.setdefault(host, {"host": host, "names": [f"{host}.local"], "txt": [],
                                    "addresses": addresses.get(host, [])})
        g["names"].append(instance + ".")
        g["txt"].extend(txt.get(instance, []))
    return list(hosts.values())


def query(timeout: float = 3.0) -> list[dict]:
    """Ask every interface, collect the answers for timeout seconds."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    records: list[tuple[str, int, object]] = []
    try:
        sock.bind(("::", 0))
        sock.settimeout(0.5)
        packet = build_query()
        for index, name in socket.if_nameindex():
            if name == "lo":
                continue
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
                sock.sendto(packet, (MDNS_GROUP, MDNS_PORT, 0, index))
            except OSError:
                continue
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, _addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            records.extend(parse_message(data))
    finally:
        sock.close()
    return group_by_host(records)


class MdnsThread(threading.Thread):
    """Asks the LAN for Matter devices every interval seconds and hands what they announce to the engine."""

    def __init__(self, engine, interval: float):
        super().__init__(name="mdns", daemon=True)
        self.engine = engine
        self.interval = interval
        self._stop_event = threading.Event()
        self._last_error: str | None = None
        with engine.lock:
            engine.matter_lan["interval"] = interval

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._round()
                self._last_error = None
            except OSError as exc:
                if str(exc) != self._last_error:
                    log.warning("mDNS query failed: %s", exc)
                self._last_error = str(exc)
                with self.engine.lock:
                    self.engine.matter_lan["error"] = self._last_error
            self._stop_event.wait(self.interval)

    def _round(self) -> None:
        groups = query()
        now = time.time()
        others = []
        answers = 0
        for g in groups:
            info = matter.summarize(g["names"], g["txt"])
            if info is None:
                continue
            answers += 1
            with self.engine.lock:
                node = self.engine.nodes.get(info["host"]) if info["host"] else None
                if node is None:
                    node = next((n for a in g["addresses"] if (n := self.engine.node_for_ip(a))), None)
            if self.engine.on_matter_sd(now, node, info, "mdns") is None:
                others.append({"host": g["host"], "instances": info["instances"], "commissionable": info["commissionable"],
                               "txt": info["txt"], "addresses": g["addresses"]})
        with self.engine.lock:
            self.engine.matter_lan.update(ts=now, error=None, answers=answers, others=others)
