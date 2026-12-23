import io
import random
import struct

import make
import pytest

from pcapan import BadCapture, Frame, analyse, frames

PACKETS = [(1000.25, b"a" * 60), (1000.5, b"b" * 61), (4_000_000_000.000001, b"")]


def read(data: bytes) -> list[Frame]:
    return list(frames(io.BytesIO(data)))


def block(kind: int, body: bytes, order: str = "<") -> bytes:
    body += b"\0" * (-len(body) % 4)
    return struct.pack(order + "II", kind, len(body) + 12) + body + struct.pack(order + "I", len(body) + 12)


def pcapng(packets: list[tuple[float, bytes]], order: str = "<", resolution: bytes = b"\x06") -> bytes:
    units = 2 ** (resolution[0] & 127) if resolution[0] & 128 else 10 ** resolution[0]
    out = block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1), order)
    out += block(
        1,
        struct.pack(order + "HHI", 1, 0, 0)
        + struct.pack(order + "HH", 2, 3)
        + b"en0\0"
        + struct.pack(order + "HH", 9, 1)
        + resolution
        + b"\0\0\0"
        + struct.pack(order + "HH", 0, 0),
        order,
    )
    for t, p in packets:
        n = round(t * units)
        out += block(6, struct.pack(order + "IIIII", 0, n >> 32, n & 0xFFFFFFFF, len(p), len(p) + 5) + p, order)
    return out + block(5, b"\0" * 12, order)


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("nano", [False, True])
def test_pcap(order: str, nano: bool) -> None:
    got = read(make.pcap(PACKETS, order, nano))
    assert [f.data for f in got] == [p for _, p in PACKETS]
    assert [f.time for f in got] == pytest.approx([t for t, _ in PACKETS], abs=1e-6)
    assert read(make.pcap(PACKETS, snap=10))[0] == Frame(1000.25, 1, b"a" * 10, 60)


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("resolution", [b"\x06", b"\x09", b"\x8a"])
def test_pcapng(order: str, resolution: bytes) -> None:
    got = read(pcapng(PACKETS, order, resolution))
    assert [f.data for f in got] == [p for _, p in PACKETS]
    assert [f.time for f in got] == pytest.approx([t for t, _ in PACKETS], abs=1e-3)
    assert got[0].length == 65
    twice = read(pcapng(PACKETS, order) + pcapng(PACKETS, "<" if order == ">" else ">"))
    assert len(twice) == 6, "files put one after another, from two kinds of computer"


def test_what_is_not_a_capture() -> None:
    for data in (b"", b"abc", b"\x1f\x8b\x08\0" * 9, b"\xd4\xc3\xb2\xa1", b"\x0a\x0d\x0d\x0a", b"PK\3\4"):
        with pytest.raises(BadCapture):
            read(data)


def test_a_file_that_breaks_off_still_gives_what_it_had() -> None:
    data = make.pcap(make.office()[:50])
    a = analyse(frames(io.BytesIO(data[:-20])))
    assert a.packets == 49 and "middle of a packet" in a.problem
    a = analyse(frames(io.BytesIO(data + b"\0" * 8 + b"\xff" * 8)))
    assert a.packets == 50 and "damaged" in a.problem


def test_random_damage_never_does_worse_than_an_error() -> None:
    chance = random.Random(1)
    good = [make.pcap(make.office()[:300]), pcapng(make.office()[:300])]
    for i in range(400):
        data = bytearray(good[i % 2])
        for _ in range(chance.randrange(1, 40)):
            data[chance.randrange(len(data))] = chance.randrange(256)
        try:
            a = analyse(frames(io.BytesIO(bytes(data[: chance.randrange(len(data))]))))
        except BadCapture:
            continue
        a.worth_a_look()
