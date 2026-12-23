"""Follows the packets of a capture and adds up what they mean."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import ip_address

from pcapan import inside
from pcapan.decode import ACK, FIN, RST, SYN, Packet, decode
from pcapan.reader import Frame

WRAP = 1 << 32
HELLO = 20_000  # the most we keep of the start of a connection while waiting for a whole TLS greeting


@dataclass(slots=True)
class Side:
    """One direction of a TCP connection."""

    next: int = -1
    """The number that the next byte should have."""
    holes: list[tuple[int, int]] = field(default_factory=list)
    """Numbers that were jumped over, and may still come."""
    packets: int = 0
    bytes: int = 0
    data: int = 0
    again: int = 0
    late: int = 0
    lost: int = 0
    stuck: int = 0


@dataclass(slots=True)
class Flow:
    """Everything between two addresses and ports. The client is whoever began, as far as the capture shows."""

    kind: str
    client: tuple[str, int]
    server: tuple[str, int]
    first: float
    last: float
    up: Side = field(default_factory=Side)
    down: Side = field(default_factory=Side)
    protocol: str = ""
    name: str = ""
    syn: float = 0
    syns: int = 0
    synack: float = 0
    opened: float = 0
    reset: str = ""
    fins: int = 0
    greeting: bytearray | None = None

    @property
    def bytes(self) -> int:
        return self.up.bytes + self.down.bytes

    @property
    def state(self) -> str:
        if self.kind != "TCP":
            return ""
        if self.synack == 0 and self.syns and not self.down.packets:
            return "no answer"
        if self.synack == 0 and self.syns and self.reset == "server":
            return "refused"
        return "reset" if self.reset else "closed" if self.fins == 3 else "open"


@dataclass(slots=True)
class Host:
    sent: int = 0
    received: int = 0
    packets: int = 0


@dataclass(slots=True)
class Lookup:
    asked: int = 0
    answered: int = 0
    failed: Counter[str] = field(default_factory=Counter)
    slowest: float = 0


class Analysis:
    def __init__(self) -> None:
        self.packets = self.bytes = self.cut = 0
        self.first, self.last = float("inf"), float("-inf")
        self.kinds: Counter[str] = Counter()
        self.kind_bytes: Counter[str] = Counter()
        self.hosts: defaultdict[str, Host] = defaultdict(Host)
        self.flows: list[Flow] = []
        self._open: dict[tuple[str, str, int, str, int], Flow] = {}
        self.lookups: defaultdict[str, Lookup] = defaultdict(Lookup)
        self._asked: dict[tuple[str, int, int, str], float] = {}
        self.names: dict[str, str] = {}
        """What each address was called, from DNS answers and TLS greetings."""
        self.requests: Counter[tuple[str, str]] = Counter()
        self.macs: defaultdict[str, Counter[str]] = defaultdict(Counter)
        self.secrets: Counter[tuple[str, str]] = Counter()
        self.seconds: Counter[int] = Counter()
        self.problem = ""
        """Why reading stopped early, if it did."""

    # ---- Taking packets in

    def add(self, frame: Frame) -> None:
        p = decode(frame.link, frame.data, frame.time, frame.length)
        self.packets += 1
        self.bytes += p.length
        self.cut += len(frame.data) < frame.length
        self.first, self.last = min(self.first, p.time), max(self.last, p.time)
        self.seconds[int(p.time)] += p.length
        if p.src:
            host = self.hosts[p.src]
            host.sent += p.length
            host.packets += 1
            other = self.hosts[p.dst]
            other.received += p.length
            other.packets += p.dst != p.src
        kind = p.kind
        if kind == "ARP":
            if p.src and p.src != "0.0.0.0":
                self.macs[p.src][p.src_mac] += 1
        elif p.sport or p.dport:
            flow = self._flow(p)
            kind = flow.protocol or p.kind
        self.kinds[kind] += 1
        self.kind_bytes[kind] += p.length

    def _flow(self, p: Packet) -> Flow:
        key = (p.kind, p.src, p.sport, p.dst, p.dport)
        flow = self._open.get(key)
        # A SYN on ports that were used before is a new connection, unless it's only the first SYN sent again.
        if (
            flow
            and p.kind == "TCP"
            and p.flags & (SYN | ACK) == SYN
            and (flow.opened or flow.reset or flow.fins)
            and p.seq + 1 != flow.up.next
        ):
            flow = None
        if flow is None:
            # Without the beginning, the lower port is most likely the server's.
            began = p.flags & SYN and not p.flags & ACK if p.kind == "TCP" else None
            answer = p.kind == "TCP" and p.flags & (SYN | ACK) == SYN | ACK
            backwards = answer or (not began and p.sport < p.dport and p.sport < 32768)
            client, server = ((p.dst, p.dport), (p.src, p.sport)) if backwards else ((p.src, p.sport), (p.dst, p.dport))
            flow = Flow(p.kind, client, server, p.time, p.time)
            self.flows.append(flow)
            self._open[key] = self._open[(p.kind, p.dst, p.dport, p.src, p.sport)] = flow
        up = (p.src, p.sport) == flow.client
        side = flow.up if up else flow.down
        side.packets += 1
        side.bytes += p.length
        side.data += p.size
        flow.last = max(flow.last, p.time)
        if p.kind == "TCP":
            self._tcp(flow, side, up, p)
        if p.payload:
            self._inside(flow, up, p)
        return flow

    def _tcp(self, flow: Flow, side: Side, up: bool, p: Packet) -> None:
        if p.flags & RST:
            flow.reset = flow.reset or ("client" if up else "server")
            return
        if p.flags & SYN:
            if up:
                flow.syns += 1
                flow.syn = flow.syn or p.time
            elif not flow.synack:
                flow.synack = p.time
        elif up and flow.synack and not flow.opened and p.flags & ACK:
            flow.opened = p.time
        if p.window == 0:
            side.stuck += 1
        if p.flags & FIN:
            flow.fins |= 1 if up else 2

        # SYN and FIN each take up one number, as if they were a byte.
        span = p.size + bool(p.flags & SYN) + bool(p.flags & FIN)
        if side.next < 0:
            side.next = (p.seq + span) % WRAP
            return
        if not span:
            return
        ahead = (p.seq - side.next + WRAP // 2) % WRAP - WRAP // 2  # numbers start again after 4 billion
        if ahead >= 0:
            if ahead:
                side.holes.append((side.next, p.seq))
                del side.holes[:-50]
                side.lost += 1
            side.next = (p.seq + span) % WRAP
            return
        for i, (a, b) in enumerate(side.holes):
            offset = (p.seq - a) % WRAP
            if offset < (b - a) % WRAP:  # it fills a hole: late, or sent again after it got lost before our capture
                end = offset + span
                left = [(a, p.seq)] if offset else []
                right = [((a + end) % WRAP, b)] if end < (b - a) % WRAP else []
                side.holes[i : i + 1] = left + right
                side.late += 1
                return
        if not (p.size <= 1 and ahead == -1):  # that would be a keep-alive, which repeats the last byte on purpose
            side.again += 1

    def _inside(self, flow: Flow, up: bool, p: Packet) -> None:
        if not flow.protocol:
            flow.protocol = inside.guess(p.kind, p.sport, p.dport, p.payload) or ""
        elif flow.protocol == "HTTP" and p.payload[:2] == b"\x16\x03":
            flow.protocol = "TLS"  # a proxy was asked to connect somewhere, and now it's only passing things on
        if flow.protocol in ("DNS", "mDNS", "LLMNR"):
            self._dns(flow, p)
        elif flow.protocol == "HTTP" and up:
            if found := inside.http(p.payload):
                method, address, secret = found
                self.requests[(method, address)] += 1
                flow.name = flow.name or address.split("/")[0]
                if secret:
                    self.secrets[("HTTP", flow.server[0])] += 1
        elif flow.protocol in ("FTP", "POP3") and up and p.payload[:5].upper() == b"PASS ":
            self.secrets[(flow.protocol, flow.server[0])] += 1
        elif flow.protocol == "TLS" and up and not flow.name and (flow.greeting is None or flow.greeting):
            if flow.greeting is None:
                flow.greeting = bytearray()
            flow.greeting += p.payload
            name = inside.tls_name(bytes(flow.greeting))
            if name:
                flow.name = name
                self.names.setdefault(flow.server[0], name)
            if name != "" or len(flow.greeting) > HELLO:
                flow.greeting = bytearray()  # found, or not worth waiting for

    def _dns(self, flow: Flow, p: Packet) -> None:
        d = inside.dns(p.payload if p.kind == "UDP" else p.payload[2:])
        if not d or flow.protocol != "DNS":
            return
        entry = self.lookups[d.name]
        if not d.answer:
            entry.asked += 1
            self._asked[(p.src, p.sport, d.id, d.name)] = p.time
            return
        entry.answered += 1
        asked = self._asked.pop((p.dst, p.dport, d.id, d.name), None)
        if asked is not None:
            entry.slowest = max(entry.slowest, p.time - asked)
        if d.code != "ok":
            entry.failed[d.code] += 1
        for a in d.addresses:
            self.names.setdefault(a, d.name)

    # ---- What it adds up to

    @property
    def duration(self) -> float:
        return max(0.0, self.last - self.first) if self.packets else 0.0

    def worth_a_look(self) -> list[str]:
        """Things that a person going through this capture would want pointed out. Each is a hint and not proof."""
        out: list[str] = []
        scans: defaultdict[tuple[str, str], set[int]] = defaultdict(set)
        sweeps: defaultdict[tuple[str, int], set[str]] = defaultdict(set)
        silent: Counter[tuple[str, int]] = Counter()
        for f in self.flows:
            if f.state in ("no answer", "refused"):
                scans[(f.client[0], f.server[0])].add(f.server[1])
                sweeps[(f.client[0], f.server[1])].add(f.server[0])
                silent[f.server] += f.syns
        scanned = set()
        for (who, whom), ports in scans.items():
            if len(ports) >= 15:
                scanned.add(whom)
                out.append(f"{who} tried {len(ports)} closed ports on {whom}, which looks like a port scan")
        for (who, port), hosts in sweeps.items():
            if len(hosts) >= 15:
                scanned |= hosts
                out.append(
                    f"{who} tried port {port} on {len(hosts)} machines that didn't answer, which looks like a sweep"
                )
        alone = [(server, n) for server, n in silent.most_common() if server[0] not in scanned]
        for (host, port), n in alone[:5]:
            out.append(f"{self.called(host)} port {port} never accepted a connection ({n} tried)")
        for (kind, host), n in self.secrets.most_common(5):
            out.append(
                f"{n} password{'s' if n > 1 else ''} sent to {self.called(host)} over {kind}, where anyone on the way can read them"
            )
        for ip, macs in self.macs.items():
            if len(macs) > 1:
                out.append(
                    f"{ip} is claimed by {len(macs)} machines ({', '.join(sorted(macs))}): an address used twice, or someone in between"
                )
        for f in sorted(self.flows, key=lambda f: -(f.up.again + f.down.again + f.up.late + f.down.late)):
            bad = f.up.again + f.down.again + f.up.late + f.down.late
            total = f.up.packets + f.down.packets
            if bad < 10 or bad < total * 0.02:
                break
            out.append(
                f"{f.client[0]} and {self.called(f.server[0])} had to send {bad} of {total} packets again or got them late ({100 * bad / total:.0f}%)"
            )
            if len(out) > 20:
                break
        stuck = [f for f in self.flows if f.up.stuck + f.down.stuck >= 5]
        for f in stuck[:3]:
            slow = f.client[0] if f.up.stuck > f.down.stuck else f.server[0]
            out.append(
                f"{self.called(slow)} said {f.up.stuck + f.down.stuck} times that it couldn't take more data, so it's the slow one there and not the network"
            )
        bad_names = sum(1 for x in self.lookups.values() if x.failed)
        if bad_names >= 5:
            out.append(f"{bad_names} names couldn't be looked up")
        unanswered = sum(1 for x in self.lookups.values() if x.asked and not x.answered)
        if unanswered >= 3:
            out.append(f"{unanswered} DNS questions got no answer")
        return out

    def called(self, address: str) -> str:
        name = self.names.get(address)
        return f"{address} ({name})" if name else address

    @staticmethod
    def private(address: str) -> bool:
        try:
            a = ip_address(address)
        except ValueError:
            return False
        return a.is_private or a.is_link_local


def analyse(frames: Iterable[Frame], keep_going: bool = True) -> Analysis:
    """Reads a whole capture. If it breaks off, what came before still counts, and `problem` says what happened."""
    from pcapan.reader import BadCapture

    a = Analysis()
    try:
        for frame in frames:
            a.add(frame)
    except BadCapture as e:
        if not a.packets or not keep_going:
            raise
        a.problem = str(e)
    return a
