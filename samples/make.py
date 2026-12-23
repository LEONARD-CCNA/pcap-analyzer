"""
Makes samples/office.pcap: two made-up minutes in a small office, with some trouble in them. Nobody's real traffic is in
it, and it comes out the same each time. The tests build their packets with this too.
"""

from __future__ import annotations

import random
import struct
from ipaddress import ip_address
from pathlib import Path

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
Item = tuple[float, bytes]


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    n = sum(struct.unpack(f">{len(data) // 2}H", data))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def mac(address: str) -> bytes:
    return b"\x02\x00" + ip_address(address).packed[-4:]


def ip(src: str, dst: str, protocol: int, body: bytes, extra: int = 0) -> bytes:
    a, b = ip_address(src), ip_address(dst)
    pseudo = a.packed + b.packed + struct.pack(">II", len(body), protocol)
    if protocol in (6, 17):
        at = 16 if protocol == 6 else 6
        body = body[:at] + struct.pack(">H", checksum(pseudo + body) or 0xFFFF) + body[at + 2 :]
    if a.version == 6:
        return struct.pack(">IHBB", 6 << 28, len(body), protocol, 64) + a.packed + b.packed + body
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, extra, 64, protocol, 0) + a.packed + b.packed
    return head[:10] + struct.pack(">H", checksum(head)) + head[12:] + body


def ether(src: str, dst: str, packet: bytes, vlan: int | None = None) -> bytes:
    kind = b"\x86\xdd" if packet[0] >> 4 == 6 else b"\x08\x00"
    tag = struct.pack(">HH", 0x8100, vlan) if vlan is not None else b""
    return (mac(dst) + mac(src) + tag + kind + packet).ljust(60, b"\0")


def udp(src: str, sport: int, dst: str, dport: int, data: bytes) -> bytes:
    return ether(src, dst, ip(src, dst, 17, struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data))


def tcp(
    src: str,
    sport: int,
    dst: str,
    dport: int,
    flags: int,
    seq: int,
    ack: int = 0,
    data: bytes = b"",
    window: int = 64000,
) -> bytes:
    return ether(
        src,
        dst,
        ip(
            src,
            dst,
            6,
            struct.pack(">HHIIBBHHH", sport, dport, seq % 2**32, ack % 2**32, 5 << 4, flags, window, 0, 0) + data,
        ),
    )


def arp(kind: int, src: str, dst: str, src_mac: bytes | None = None) -> bytes:
    own = src_mac or mac(src)
    return (
        b"\xff" * 6
        + own
        + b"\x08\x06"
        + struct.pack(">HHBBH", 1, 0x0800, 6, 4, kind)
        + own
        + ip_address(src).packed
        + b"\0" * 6
        + ip_address(dst).packed
    ).ljust(60, b"\0")


def dns(number: int, name: str, address: str | None = None, code: int = 0, answer: bool = False) -> bytes:
    asked = (
        b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
        + b"\0"
        + struct.pack(">HH", 28 if address and ":" in address else 1, 1)
    )
    flags = (0x8180 if answer else 0x0100) | code
    out = struct.pack(">HHHHHH", number, flags, 1, 1 if address else 0, 0, 0) + asked
    if address:
        packed = ip_address(address).packed
        out += b"\xc0\x0c" + struct.pack(">HHIH", 28 if len(packed) == 16 else 1, 1, 300, len(packed)) + packed
    return out


def hello(name: str, padding: int = 0) -> bytes:
    """The first message of a TLS connection, with a site's name in it."""
    server = struct.pack(">HBH", len(name) + 3, 0, len(name)) + name.encode()
    extensions = struct.pack(">HH", 21, padding) + b"\0" * padding + struct.pack(">HH", 0, len(server)) + server
    body = (
        b"\x03\x03"
        + b"r" * 32
        + b"\0"
        + struct.pack(">H", 4)
        + b"\x13\x01\x13\x02"
        + b"\x01\0"
        + struct.pack(">H", len(extensions))
        + extensions
    )
    message = b"\x01" + len(body).to_bytes(3) + body
    return b"\x16\x03\x01" + struct.pack(">H", len(message)) + message


class Talk:
    """A TCP connection that keeps count of its own numbers."""

    def __init__(
        self, at: float, client: str, sport: int, server: str, dport: int, trip: float = 0.02, first: int = 1000
    ) -> None:
        self.now, self.trip = at, trip
        self.ends = ((client, sport), (server, dport))
        self.seq = [first, first + 5_000_000]
        self.out: list[Item] = []

    def send(
        self,
        side: int,
        flags: int = ACK,
        data: bytes = b"",
        after: float = 0.0,
        seq: int | None = None,
        window: int = 64000,
    ) -> None:
        self.now += after
        me, you = self.ends[side], self.ends[1 - side]
        number = self.seq[side] if seq is None else seq
        self.out.append(
            (self.now, tcp(*me, *you, flags, number, self.seq[1 - side] if flags & ACK else 0, data, window))
        )
        if seq is None:
            self.seq[side] += len(data) + bool(flags & SYN) + bool(flags & FIN)

    def open(self) -> Talk:
        self.send(0, SYN)
        self.send(1, SYN | ACK, after=self.trip)
        self.send(0, ACK, after=0.0002)
        return self

    def close(self) -> Talk:
        self.send(0, FIN | ACK, after=0.01)
        self.send(1, FIN | ACK, after=self.trip)
        self.send(0, ACK, after=0.0002)
        return self


def office() -> list[Item]:
    chance = random.Random(2027)
    start = 1_799_992_800.0  # 15 January 2027, 09:00 in Nairobi
    out: list[Item] = []
    router, ann, ben, printer = "192.168.10.1", "192.168.10.21", "192.168.10.34", "192.168.10.9"
    sites = {
        "mail.example.com": "203.0.113.10",
        "www.example.org": "203.0.113.40",
        "cdn.example.net": "198.51.100.7",
        "2.example.edu": "2001:db8:5::80",
    }
    number = 100

    def ask(at: float, who: str, name: str, code: int = 0, answer: bool = True) -> None:
        nonlocal number
        number += 1
        port = 50000 + number
        out.append((at, udp(who, port, router, 53, dns(number, name))))
        if answer:
            out.append(
                (
                    at + chance.uniform(0.008, 0.09),
                    udp(router, 53, who, port, dns(number, name, sites.get(name), code, True)),
                )
            )

    for i, (who, name, minutes, amount) in enumerate(
        [
            (ann, "mail.example.com", 2, 40),
            (ben, "www.example.org", 9, 160),
            (ann, "cdn.example.net", 14, 900),
            (ben, "cdn.example.net", 40, 420),
            (ann, "www.example.org", 71, 220),
            (ben, "mail.example.com", 95, 60),
        ]
    ):
        at = start + minutes
        ask(at, who, name)
        t = Talk(
            at + 0.12,
            who,
            51000 + i,
            sites[name],
            443,
            trip=0.18 if "org" in name else 0.031,
            first=chance.randrange(2**32),
        ).open()
        t.send(0, PSH | ACK, hello(name, 1300)[:1400])
        t.send(0, PSH | ACK, hello(name, 1300)[1400:], after=0.0001)
        t.send(1, PSH | ACK, b"\x16\x03\x03\x00\x7a" + b"s" * 122, after=t.trip)
        for n in range(amount):
            piece = b"\x17\x03\x03\x05\x73" + b"d" * 1395
            if (
                name == "cdn.example.net" and who == ann and chance.random() < 0.06
            ):  # a bad line: it gets lost on the way to us
                lost = t.seq[1]
                t.seq[1] += 1400
                t.send(1, ACK, piece, after=chance.uniform(0.001, 0.03))
                t.send(0, ACK, after=0.0001)
                t.send(1, PSH | ACK, piece, after=0.06, seq=lost)
            else:
                t.send(1, ACK, piece, after=chance.uniform(0.001, 0.03))
            if n % 2:
                t.send(0, ACK, after=0.0001)
        out += t.close().out

    t = Talk(start + 25, ben, 51900, printer, 80, trip=0.004).open()
    t.send(
        0,
        PSH | ACK,
        b"GET /status?user=ben HTTP/1.1\r\nHost: printer.office\r\nAuthorization: Basic YmVuOnNlY3JldA==\r\n\r\n",
    )
    t.send(1, PSH | ACK, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready", after=0.02)
    out += t.close().out

    for n in range(6):
        ask(start + 50 + n / 3, ben, f"fileserver{n}.old-domain.example", code=3)
    for port in range(20, 60):  # a visitor's laptop tries every door of the printer
        t = Talk(start + 60 + port / 50, "192.168.10.200", 40000 + port, printer, port)
        t.send(0, SYN)
        t.send(1, RST | ACK, after=0.001)
        out += t.out
    for n in range(3):
        out.append((start + 80 + 2**n, tcp(ann, 52000, "192.168.10.50", 445, SYN, 77)))
    for n in range(4):
        out.append((start + 5 + 30 * n, arp(1, ann, router)))
        out.append((start + 5.001 + 30 * n, arp(2, router, ann)))
    out.append((start + 77, arp(2, router, ann, b"\x02\xbb\xbb\xbb\xbb\xbb")))  # and someone else says so too
    at = start + 33
    t = Talk(at, "2001:db8:10::34", 51950, sites["2.example.edu"], 443, trip=0.2).open()
    t.send(0, PSH | ACK, hello("2.example.edu"))
    t.send(1, PSH | ACK, b"\x17\x03\x03\x01\x00" + b"x" * 256, after=0.2)
    out += t.close().out
    return sorted(out, key=lambda x: x[0])


def pcap(packets: list[Item], order: str = "<", nano: bool = False, snap: int = 262144, link: int = 1) -> bytes:
    unit = 10**9 if nano else 10**6
    out = [struct.pack(order + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, snap, link)]
    for t, p in packets:
        whole = round(t * unit)
        out.append(struct.pack(order + "IIII", whole // unit, whole % unit, min(len(p), snap), len(p)) + p[:snap])
    return b"".join(out)


if __name__ == "__main__":
    path = Path(__file__).with_name("office.pcap")
    path.write_bytes(pcap(office()))
    print(path, path.stat().st_size, "bytes")
