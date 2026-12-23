"""Takes a packet apart: the network, the addresses, the ports, and what's inside."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv6Address

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


@dataclass(slots=True)
class Packet:
    time: float
    length: int
    kind: str = "unknown"
    """The innermost thing that could be told: TCP, UDP, ICMP, ARP..."""
    src_mac: str = ""
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    flags: int = 0
    seq: int = 0
    ack: int = 0
    window: int = 0
    payload: bytes = b""
    size: int = 0
    """How long the payload was on the wire, even if only part of it was captured."""


def mac(b: bytes) -> str:
    return b.hex(":")


def ipv4(b: bytes) -> str:
    return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"


def ipv6(b: bytes) -> str:
    return str(IPv6Address(b))


def decode(link: int, data: bytes, time: float = 0, length: int = 0) -> Packet:
    """
    Never fails, whatever the bytes are: a capture holds what was on the wire, and anyone can put anything there. What
    can't be read is left at the last thing that could.
    """
    p = Packet(time, length or len(data))
    if link == 1:  # Ethernet
        if len(data) < 14:
            p.kind = "cut short"
            return p
        p.src_mac = mac(data[6:12])
        _ether(p, int.from_bytes(data[12:14]), data, 14)
    elif link in (101, 12, 14, 228, 229):  # bare IP
        _ip(p, data, 0)
    elif link == 113 and len(data) >= 16:  # Linux "any" interface
        _ether(p, int.from_bytes(data[14:16]), data, 16)
    elif link == 276 and len(data) >= 20:  # the same, newer
        _ether(p, int.from_bytes(data[0:2]), data, 20)
    elif link in (0, 108) and len(data) >= 4:  # loopback on BSD and macOS
        _ip(p, data, 4)
    return p


def _ether(p: Packet, kind: int, data: bytes, at: int) -> None:
    while kind in (0x8100, 0x88A8, 0x9100) and len(data) >= at + 4:  # VLAN tags, perhaps one inside another
        kind = int.from_bytes(data[at + 2 : at + 4])
        at += 4
    if kind in (0x0800, 0x86DD):
        _ip(p, data, at)
    elif kind == 0x0806:
        p.kind = "ARP"
        if len(data) >= at + 28 and data[at + 2 : at + 6] == b"\x08\x00\x06\x04":
            p.flags = int.from_bytes(data[at + 6 : at + 8])  # 1 asks, 2 answers
            p.src_mac, p.src, p.dst = (
                mac(data[at + 8 : at + 14]),
                ipv4(data[at + 14 : at + 18]),
                ipv4(data[at + 24 : at + 28]),
            )
    elif kind < 0x0600:
        p.kind = "802.3"  # an old-style frame with a length here, such as spanning tree
    else:
        p.kind = {0x88CC: "LLDP", 0x888E: "802.1X", 0x8863: "PPPoE", 0x8864: "PPPoE", 0x8847: "MPLS"}.get(
            kind, f"ethertype {kind:#06x}"
        )


def _ip(p: Packet, data: bytes, at: int) -> None:
    if len(data) <= at:
        p.kind = "cut short"
        return
    version = data[at] >> 4
    if version == 4 and len(data) >= at + 20:
        head = (data[at] & 15) * 4
        total = int.from_bytes(data[at + 2 : at + 4]) or p.length - at  # 0 when the network card was left to fill it in
        fragment = int.from_bytes(data[at + 6 : at + 8])
        p.src, p.dst = ipv4(data[at + 12 : at + 16]), ipv4(data[at + 16 : at + 20])
        if head < 20 or total < head:
            p.kind = "bad IPv4"
        elif fragment & 0x1FFF:
            p.kind = "IPv4 fragment"  # the ports are only in the first one
        else:
            _transport(p, data[at + 9], data, at + head, total - head)
    elif version == 6 and len(data) >= at + 40:
        size, kind = int.from_bytes(data[at + 4 : at + 6]), data[at + 6]
        p.src, p.dst = ipv6(data[at + 8 : at + 24]), ipv6(data[at + 24 : at + 40])
        at += 40
        while kind in (0, 43, 44, 51, 60) and len(data) >= at + 8:  # headers in between, each naming the next
            if kind == 44:
                if int.from_bytes(data[at + 2 : at + 4]) & 0xFFF8:
                    p.kind = "IPv6 fragment"
                    return
                step = 8
            else:
                step = (data[at + 1] + 2) * 4 if kind == 51 else (data[at + 1] + 1) * 8
            kind, at, size = data[at], at + step, size - step
        _transport(p, kind, data, at, max(0, size))
    else:
        p.kind = "cut short" if version in (4, 6) else "bad IP"


_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6 in IPv4",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    59: "IPv6",
    88: "EIGRP",
    89: "OSPF",
    103: "PIM",
    112: "VRRP",
    132: "SCTP",
}


def _transport(p: Packet, number: int, data: bytes, at: int, size: int) -> None:
    p.kind = _PROTOCOLS.get(number, f"IP protocol {number}")
    end = at + size  # Ethernet pads short frames, so what comes after this isn't part of the packet
    if number == 6 and size >= 20 and len(data) >= at + 20:
        head = (data[at + 12] >> 4) * 4
        if not 20 <= head <= size:
            return
        p.sport, p.dport = int.from_bytes(data[at : at + 2]), int.from_bytes(data[at + 2 : at + 4])
        p.seq, p.ack = int.from_bytes(data[at + 4 : at + 8]), int.from_bytes(data[at + 8 : at + 12])
        p.flags, p.window = data[at + 13], int.from_bytes(data[at + 14 : at + 16])
        p.payload, p.size = data[at + head : end], size - head
    elif number == 17 and size >= 8 and len(data) >= at + 8:
        p.sport, p.dport = int.from_bytes(data[at : at + 2]), int.from_bytes(data[at + 2 : at + 4])
        p.payload, p.size = data[at + 8 : end], size - 8
    elif number in (1, 58):
        p.payload, p.size = data[at:end], size
