import random
import struct

import make
import pytest

from pcapan import decode, inside
from pcapan.decode import ACK, SYN


def test_the_layers() -> None:
    p = decode(1, make.tcp("10.0.0.1", 5000, "10.0.0.2", 80, SYN | ACK, 7, 9, b"hi", 100))
    assert (p.kind, p.src, p.sport, p.dst, p.dport, p.flags, p.seq, p.ack, p.window, p.payload, p.size) == (
        "TCP",
        "10.0.0.1",
        5000,
        "10.0.0.2",
        80,
        SYN | ACK,
        7,
        9,
        100,
        b"hi",
        2,
    )
    assert p.src_mac == "02:00:0a:00:00:01"
    p = decode(1, make.udp("2001:db8::1", 53, "2001:db8::2", 999, b"xyz"))
    assert (p.kind, p.src, p.dst, p.payload) == ("UDP", "2001:db8::1", "2001:db8::2", b"xyz")
    p = decode(1, make.arp(2, "10.0.0.1", "10.0.0.2"))
    assert (p.kind, p.src, p.dst, p.flags) == ("ARP", "10.0.0.1", "10.0.0.2", 2)


def test_what_ethernet_adds_at_the_end_is_not_data() -> None:
    p = decode(1, make.tcp("10.0.0.1", 1, "10.0.0.2", 2, ACK, 0))
    assert p.length == 60 and p.payload == b"" and p.size == 0


def test_tags_fragments_and_headers_in_between() -> None:
    body = struct.pack(">HHHH", 1, 2, 9, 0) + b"x"
    packet = make.ip("10.0.0.1", "10.0.0.2", 17, body)
    assert decode(1, make.ether("10.0.0.1", "10.0.0.2", packet, vlan=30)).dport == 2
    double = make.ether("10.0.0.1", "10.0.0.2", packet, vlan=30)
    double = double[:12] + b"\x88\xa8\0\5" + double[12:]
    assert decode(1, double).dport == 2
    assert (
        decode(1, make.ether("10.0.0.1", "10.0.0.2", make.ip("10.0.0.1", "10.0.0.2", 17, body, extra=100))).kind
        == "IPv4 fragment"
    )
    assert (
        decode(1, make.ether("10.0.0.1", "10.0.0.2", make.ip("10.0.0.1", "10.0.0.2", 17, body, extra=0x2000))).dport
        == 2
    ), "the first one has the ports"
    for kind, header in ((0, b"\x11\0" + b"\0" * 6), (60, b"\x11\1" + b"\0" * 14), (44, b"\x11\0\0\1\0\0\0\1")):
        assert decode(1, make.ether("::1", "::2", make.ip("::1", "::2", kind, header + body))).dport == 2
    assert (
        decode(1, make.ether("::1", "::2", make.ip("::1", "::2", 44, b"\x11\0\0\x08\0\0\0\1" + body))).kind
        == "IPv6 fragment"
    )


def test_other_kinds_of_network() -> None:
    packet = make.ip("10.0.0.1", "10.0.0.2", 17, struct.pack(">HHHH", 1, 2, 9, 0) + b"x")
    assert decode(101, packet).dport == 2
    assert decode(0, b"\2\0\0\0" + packet).dport == 2
    assert decode(113, b"\0" * 14 + b"\x08\0" + packet).dport == 2
    assert decode(276, b"\x08\0" + b"\0" * 18 + packet).dport == 2
    assert decode(999, packet).kind == "unknown"


def test_nothing_makes_it_fail() -> None:
    chance = random.Random(4)
    good = [p for _, p in make.office()[::20]]
    for i in range(30_000):
        data = bytearray(chance.choice(good)[:300]) if i % 3 else bytearray(chance.randbytes(chance.randrange(90)))
        for _ in range(chance.randrange(6)):
            if data:
                data[chance.randrange(len(data))] = chance.randrange(256)
        p = decode(chance.choice([1, 1, 1, 0, 101, 113, 276]), bytes(data[: chance.randrange(len(data) + 1)]))
        inside.dns(p.payload)
        inside.tls_name(p.payload)
        inside.http(p.payload)


def test_dns() -> None:
    d = inside.dns(make.dns(7, "WWW.Example.com", "203.0.113.5", answer=True))
    assert d and (d.id, d.answer, d.code, d.name, d.type, d.addresses) == (
        7,
        True,
        "ok",
        "www.example.com",
        "A",
        ["203.0.113.5"],
    )
    d = inside.dns(make.dns(7, "a.b", code=3, answer=True))
    assert d and d.code == "no such name"
    d = inside.dns(make.dns(7, "a.b", "2001:db8::1", answer=True))
    assert d and d.addresses == ["2001:db8::1"]
    head = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    assert inside.dns(head + b"\xc0\x0c\0\1\0\1") is None, "a name that points at itself"
    assert inside.dns(head + b"\1a\xc0\x0c\0\1\0\1") is None, "or goes round"
    d = inside.dns(head + b"\3a\n\x1b\0\0\1\0\1")
    assert d and "\n" not in d.name and "\x1b" not in d.name, "nothing that could play tricks with a terminal"


@pytest.mark.parametrize("padding", [0, 700, 5000])
def test_the_name_in_tls(padding: int) -> None:
    whole = make.hello("shop.example.com", padding)
    assert inside.tls_name(whole) == "shop.example.com"
    for cut in (10, 100, len(whole) - 1):
        if cut < len(whole):
            assert inside.tls_name(whole[:cut]) == "", "not all here yet"
    message = whole[5:]
    split = b"".join(
        b"\x16\x03\x01" + struct.pack(">H", len(message[i : i + 50])) + message[i : i + 50]
        for i in range(0, len(message), 50)
    )
    assert inside.tls_name(split) == "shop.example.com"
    assert inside.tls_name(b"\x16\x03\x01\0\1\2") is None and inside.tls_name(b"GET / HTTP/1.1") is None


def test_http() -> None:
    assert inside.http(b"GET /a?token=1 HTTP/1.1\r\nHost: x.example\r\n\r\n") == ("GET", "x.example/a", False)
    assert inside.http(b"POST / HTTP/1.1\r\nhost:x\r\nAuthorization: Basic abc\r\n\r\n") == ("POST", "x/", True)
    assert inside.http(b"GET / HTTP/1.1\r\n") == ("GET", "/", False)
    assert inside.http(b"GETTING / HTTP/1.1\r\n") is None
