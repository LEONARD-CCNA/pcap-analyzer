"""Reads capture files: the old pcap format and the newer pcapng."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import BinaryIO, NamedTuple

BIGGEST = 0x4000000  # 64 MB. No packet is near this, so a larger length means a damaged file.


class BadCapture(Exception):
    """The file isn't a capture, or it's damaged."""


class Frame(NamedTuple):
    """One packet as it was captured."""

    time: float
    link: int
    """What kind of network it's from: 1 is Ethernet."""
    data: bytes
    length: int
    """How long it was on the wire. The capture may hold only the start of it."""


def frames(file: BinaryIO) -> Iterator[Frame]:
    """Gives the packets one at a time, so that a file can be larger than the memory."""
    magic = file.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(file)
    elif magic in _PCAP:
        yield from _pcap(file, *_PCAP[magic])
    elif magic[:2] == b"\x1f\x8b":
        raise BadCapture("this is a gzip file: unpack it first")
    else:
        raise BadCapture("this isn't a pcap or pcapng file")


# The first four bytes tell the byte order of the computer that wrote it, and whether times are to the micro- or nanosecond.
_PCAP = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def _pcap(file: BinaryIO, order: str, unit: float) -> Iterator[Frame]:
    header = file.read(20)
    if len(header) < 20:
        raise BadCapture("the file ends in its header")
    link = struct.unpack(order + "HHiIII", header)[5] & 0xFFFF
    record = struct.Struct(order + "IIII")
    while head := file.read(16):
        if len(head) < 16:
            raise BadCapture("the file ends in the middle of a packet")
        seconds, part, captured, length = record.unpack(head)
        if captured > BIGGEST:
            raise BadCapture(f"a packet claims to be {captured} bytes long, so the file is damaged")
        data = file.read(captured)
        if len(data) < captured:
            raise BadCapture("the file ends in the middle of a packet")
        yield Frame(seconds + part / unit, link, data, length)


def _pcapng(file: BinaryIO) -> Iterator[Frame]:
    """A pcapng file is a row of blocks. Each has a type, its length, its contents and its length once more."""
    order = "<"
    interfaces: list[tuple[int, float, int]] = []  # link type, units in a second, and an offset in seconds
    kind = b"\x0a\x0d\x0d\x0a"
    while kind:
        head = file.read(4)
        if len(kind) < 4 or len(head) < 4:
            raise BadCapture("the file ends in the middle of a block")
        section = kind == b"\x0a\x0d\x0d\x0a"
        if section:
            mark = file.read(4)
            if mark not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise BadCapture("a section of this pcapng file has no byte order")
            order = "<" if mark == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        size = struct.unpack(order + "I", head)[0]
        if size < 12 or size % 4 or size > BIGGEST:
            raise BadCapture(f"a block claims to be {size} bytes long, so the file is damaged")
        rest = size - (12 if section else 8)
        body = file.read(rest)
        if len(body) < rest:
            raise BadCapture("the file ends in the middle of a block")
        body = body[:-4]
        number = struct.unpack(order + "I", kind)[0]
        if section:
            pass
        elif number == 1 and len(body) >= 8:
            options = _options(body[8:], order)
            resolution = options.get(9, b"\x06")[0]
            units = 2.0 ** (resolution & 127) if resolution & 128 else 10.0**resolution
            offset = struct.unpack(order + "q", options[14])[0] if len(options.get(14, b"")) == 8 else 0
            interfaces.append((struct.unpack(order + "H", body[:2])[0], units, offset))
        elif number == 6 and len(body) >= 20:
            which, high, low, captured, length = struct.unpack(order + "IIIII", body[:20])
            if which >= len(interfaces) or captured > len(body) - 20:
                raise BadCapture("a packet in this file is damaged")
            link, units, offset = interfaces[which]
            yield Frame(((high << 32) | low) / units + offset, link, body[20 : 20 + captured], length)
        elif number == 3 and len(body) >= 4 and interfaces:  # a simple packet, with no time
            length = struct.unpack(order + "I", body[:4])[0]
            yield Frame(0.0, interfaces[0][0], body[4 : 4 + length], length)
        kind = file.read(4)


def _options(data: bytes, order: str) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    at = 0
    while at + 4 <= len(data):
        code, size = struct.unpack(order + "HH", data[at : at + 4])
        if code == 0:
            break
        if size:
            found[code] = data[at + 4 : at + 4 + size]
        at += 4 + (size + 3) // 4 * 4
    return found
