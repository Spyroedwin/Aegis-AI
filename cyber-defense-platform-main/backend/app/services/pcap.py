"""Minimal, dependency-free classic-libpcap reader/writer + IP/TCP/UDP dissector.

Only what evidence carving and signature generation need. pcapng is detected and rejected
with an actionable message (convert with `editcap -F pcap in.pcapng out.pcap`).
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

LINK_ETHERNET, LINK_RAW, LINK_RAW2, LINK_SLL = 1, 101, 12, 113
_MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
           b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}


class PcapError(ValueError):
    pass


@dataclass
class Packet:
    ts: float
    link: int
    raw: bytes


@dataclass
class Dissected:
    src: str
    dst: str
    proto: str
    sport: int | None
    dport: int | None
    flags: int | None
    payload: bytes


def _header(f):
    h = f.read(24)
    if len(h) < 24:
        raise PcapError("file too short to be a pcap")
    if h[:4] == b"\x0a\x0d\x0d\x0a":
        raise PcapError("pcapng detected - convert with: editcap -F pcap in.pcapng out.pcap")
    if h[:4] not in _MAGICS:
        raise PcapError("not a libpcap file (bad magic)")
    end, div = _MAGICS[h[:4]]
    snaplen, link = struct.unpack(end + "II", h[16:24])
    return end, div, link


def read_packets(path: str | Path) -> Iterator[Packet]:
    with open(path, "rb") as f:
        end, div, link = _header(f)
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(end + "IIII", ph)
            if incl > 262144:
                raise PcapError("corrupt record length")
            data = f.read(incl)
            if len(data) < incl:
                return
            yield Packet(sec + frac / div, link, data)


def write_packets(path: str | Path, packets: list[Packet], link: int = LINK_ETHERNET) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link))
        for p in packets:
            sec = int(p.ts)
            f.write(struct.pack("<IIII", sec, int((p.ts - sec) * 1_000_000), len(p.raw), len(p.raw)))
            f.write(p.raw)


def dissect(pkt: Packet) -> Dissected | None:
    raw, off = pkt.raw, 0
    if pkt.link == LINK_ETHERNET:
        if len(raw) < 14:
            return None
        et, off = struct.unpack("!H", raw[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(raw) >= off + 4:   # VLAN tags
            et, off = struct.unpack("!H", raw[off + 2:off + 4])[0], off + 4
        if et not in (0x0800, 0x86DD):
            return None
    elif pkt.link == LINK_SLL:
        if len(raw) < 16:
            return None
        et, off = struct.unpack("!H", raw[14:16])[0], 16
        if et not in (0x0800, 0x86DD):
            return None
    elif pkt.link not in (LINK_RAW, LINK_RAW2):
        return None
    if len(raw) < off + 1:
        return None
    ver = raw[off] >> 4
    if ver == 4:
        if len(raw) < off + 20:
            return None
        ihl = (raw[off] & 0x0F) * 4
        proto_n = raw[off + 9]
        src = str(ipaddress.IPv4Address(raw[off + 12:off + 16]))
        dst = str(ipaddress.IPv4Address(raw[off + 16:off + 20]))
        l4 = off + ihl
    elif ver == 6:
        if len(raw) < off + 40:
            return None
        proto_n = raw[off + 6]
        src = str(ipaddress.IPv6Address(raw[off + 8:off + 24]))
        dst = str(ipaddress.IPv6Address(raw[off + 24:off + 40]))
        l4 = off + 40
    else:
        return None
    if proto_n == 6 and len(raw) >= l4 + 20:
        sport, dport = struct.unpack("!HH", raw[l4:l4 + 4])
        doff = (raw[l4 + 12] >> 4) * 4
        return Dissected(src, dst, "tcp", sport, dport, raw[l4 + 13], raw[l4 + doff:])
    if proto_n == 17 and len(raw) >= l4 + 8:
        sport, dport = struct.unpack("!HH", raw[l4:l4 + 4])
        return Dissected(src, dst, "udp", sport, dport, None, raw[l4 + 8:])
    return Dissected(src, dst, {1: "icmp", 58: "icmp"}.get(proto_n, "ip"), None, None, None, b"")


def pcap_summary(path: str | Path) -> dict:
    n, first, last = 0, None, None
    for p in read_packets(path):
        n += 1
        first = p.ts if first is None else min(first, p.ts)
        last = p.ts if last is None else max(last, p.ts)
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat() if t is not None else None  # noqa: E731
    return {"packets": n, "first_ts": iso(first), "last_ts": iso(last)}
