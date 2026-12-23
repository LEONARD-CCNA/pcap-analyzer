"""Reads what's inside TCP and UDP: names asked for in DNS, names in TLS and HTTP."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pcapan.decode import ipv4, ipv6

TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}
CODES = {0: "ok", 1: "bad request", 2: "server failed", 3: "no such name", 5: "refused"}


@dataclass(slots=True)
class Dns:
    id: int
    answer: bool
    code: str
    name: str
    type: str
    addresses: list[str] = field(default_factory=list)


def _name(data: bytes, at: int) -> tuple[str, int]:
    """
    Reads a name, and says where it ends. A name can end by pointing back to an earlier one. A pointer can also be made
    to point at itself, so only ever going backwards is what keeps this from running for ever.
    """
    parts: list[str] = []
    end, before = -1, at
    while True:
        size = data[at]
        if size & 0xC0 == 0xC0:
            target = (size & 63) << 8 | data[at + 1]
            if end < 0:
                end = at + 2
            if target >= before:
                raise ValueError("a pointer that doesn't go back")
            at = before = target
        elif size == 0:
            return ".".join(parts).lower() or ".", end if end >= 0 else at + 1
        elif size > 63 or len(parts) > 127:
            raise ValueError("not a name")
        else:
            if at + 1 + size > len(data):
                raise IndexError
            parts.append(
                re.sub(
                    r"[^\w-]",
                    lambda m: f"\\{ord(m[0]):03d}",
                    data[at + 1 : at + 1 + size].decode("latin-1"),
                    flags=re.ASCII,
                )
            )
            at += 1 + size


def dns(data: bytes) -> Dns | None:
    try:
        if len(data) < 12 or int.from_bytes(data[4:6]) != 1:
            return None
        flags = int.from_bytes(data[2:4])
        if flags & 0x7800:  # not a plain question
            return None
        name, at = _name(data, 12)
        kind = int.from_bytes(data[at : at + 2])
        found = Dns(
            int.from_bytes(data[:2]),
            bool(flags & 0x8000),
            CODES.get(flags & 15, f"error {flags & 15}"),
            name,
            TYPES.get(kind, f"type {kind}"),
        )
        at += 4
    except (IndexError, ValueError):
        return None
    try:
        for _ in range(int.from_bytes(data[6:8])):
            _, at = _name(data, at)
            kind, size = int.from_bytes(data[at : at + 2]), int.from_bytes(data[at + 8 : at + 10])
            value = data[at + 10 : at + 10 + size]
            if kind == 1 and len(value) == 4:
                found.addresses.append(ipv4(value))
            elif kind == 28 and len(value) == 16:
                found.addresses.append(ipv6(value))
            at += 10 + size
    except (IndexError, ValueError):
        pass  # cut short: keep what there was
    return found


def tls_name(data: bytes) -> str | None:
    """
    The site named in the first message of a TLS connection. It's sent in the clear, which is how anyone on the way can
    tell which site you visit even though they can't read what you do there. An empty text means "not all here yet".
    """
    if len(data) < 6 or data[0] != 22 or data[1] != 3:
        return None
    message = b""
    at = 0
    while at + 5 <= len(data) and data[at] == 22:  # it can be spread over several records
        size = int.from_bytes(data[at + 3 : at + 5])
        message += data[at + 5 : at + 5 + size]
        at += 5 + size
    if message[:1] != b"\x01":
        return None
    if len(message) < 4 + int.from_bytes(message[1:4]):
        return ""
    try:
        at = 38
        at += 1 + message[at]  # session
        at += 2 + int.from_bytes(message[at : at + 2])  # ciphers
        at += 1 + message[at]  # compression
        end = at + 2 + int.from_bytes(message[at : at + 2])
        at += 2
        while at + 4 <= end:
            kind, size = int.from_bytes(message[at : at + 2]), int.from_bytes(message[at + 2 : at + 4])
            if kind == 0 and size >= 5:
                length = int.from_bytes(message[at + 7 : at + 9])
                name = message[at + 9 : at + 9 + length].decode("ascii")
                return name.lower() if re.fullmatch(r"[\w.-]{1,253}", name, re.ASCII) else None
            at += 4 + size
    except (IndexError, UnicodeDecodeError):
        pass
    return None


_REQUEST = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) ([^ \r\n]{1,2000}) HTTP/1\.[01]\r\n")
_HOST = re.compile(rb"\r\nhost: *([\w.:\[\]-]{1,253})\r\n", re.IGNORECASE)
_SECRET = re.compile(rb"\r\nauthorization: *basic ", re.IGNORECASE)


def http(data: bytes) -> tuple[str, str, bool] | None:
    """The method and address of a plain HTTP request, and whether there's a readable password in it."""
    m = _REQUEST.match(data)
    if not m:
        return None
    host = _HOST.search(data)
    path = (
        m[2].split(b"?")[0].decode("latin-1")
    )  # what comes after ? can be private, and it's in the capture if you need it
    path = "".join(c if c.isprintable() else "?" for c in path)
    return m[1].decode(), (host[1].decode() if host else "") + path[:100], bool(_SECRET.search(data))


def guess(kind: str, sport: int, dport: int, data: bytes) -> str | None:
    """Names the protocol from its first bytes where they're telling, and else from its port."""
    if kind == "TCP":
        if data[:1] in (b"\x16", b"\x17", b"\x14", b"\x15") and data[1:2] == b"\x03":
            return "TLS"
        if _REQUEST.match(data) or data.startswith((b"HTTP/1.", b"CONNECT ")):
            return "HTTP"
        if data.startswith(b"SSH-"):
            return "SSH"
        if data.startswith(b"PRI * HTTP/2"):
            return "HTTP/2"
        ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            179: "BGP",
            443: "TLS",
            445: "SMB",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            6379: "Redis",
        }
    else:
        if 443 in (sport, dport) and data and data[0] & 0x40:
            return "QUIC"
        ports = {
            53: "DNS",
            67: "DHCP",
            68: "DHCP",
            123: "NTP",
            137: "NetBIOS",
            161: "SNMP",
            500: "IKE",
            514: "Syslog",
            1900: "SSDP",
            3478: "STUN",
            4500: "IPsec",
            5353: "mDNS",
            5355: "LLMNR",
            51820: "WireGuard",
        }
    return ports.get(dport) or ports.get(sport)
