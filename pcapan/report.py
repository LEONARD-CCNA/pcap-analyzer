"""Writes an analysis down, for people and for programs."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from pcapan.analysis import Analysis, Flow

BARS = " ▁▂▃▄▅▆▇█"


def size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" or n >= 100 else f"{n:.1f} {unit}"
        n /= 1000
    raise AssertionError


def table(rows: Iterable[Sequence[object]], right: Sequence[int] = ()) -> list[str]:
    cells = [[str(c) for c in r] for r in rows]
    if not cells:
        return []
    widths = [max(len(r[i]) for r in cells) for i in range(len(cells[0]))]
    return [
        "  "
        + "  ".join(
            c.rjust(w) if i in right else c.ljust(w) for i, (c, w) in enumerate(zip(r, widths, strict=True))
        ).rstrip()
        for r in cells
    ]


def chart(a: Analysis, width: int = 60) -> str:
    """Traffic over time in one line of blocks."""
    first, last = int(a.first), int(a.last)
    step = max(1, -(-(last - first + 1) // width))
    slots = [0] * ((last - first) // step + 1)
    for second, n in a.seconds.items():
        slots[(second - first) // step] += n
    most = max(slots)
    return (
        "".join(BARS[0 if not n else max(1, round(8 * n / most))] for n in slots)
        + f"  each block is {step} s, the highest {size(most / step)}/s"
    )


def text(a: Analysis, top: int = 10) -> str:
    out: list[str] = []
    if not a.packets:
        return "There are no packets in this capture.\n"

    def part(title: str, lines: list[str], more: int = 0) -> None:
        if lines:
            out.extend(["", title, *lines, *([f"  and {more} more"] if more > 0 else [])])

    when = datetime.fromtimestamp(a.first, UTC).strftime("%d %b %Y %H:%M:%S UTC")
    rate = f", {size(a.bytes / a.duration)}/s on average" if a.duration >= 1 else ""
    out.append(f"{a.packets:,} packets, {size(a.bytes)}, in {a.duration:.1f} s from {when}{rate}")
    if a.cut:
        out.append(f"{a.cut:,} packets were captured only in part")
    if a.problem:
        out.append(f"The file breaks off: {a.problem}. This is what came before.")
    if a.duration >= 3:
        out += ["", "  " + chart(a)]

    part("Worth a look", [f"  - {line}" for line in a.worth_a_look()])
    part(
        "Protocols",
        table(
            (
                (k, f"{n:,}", size(a.kind_bytes[k]), f"{100 * a.kind_bytes[k] / a.bytes:.1f}%")
                for k, n in sorted(a.kinds.items(), key=lambda x: -a.kind_bytes[x[0]])[:top]
            ),
            (1, 2, 3),
        ),
        len(a.kinds) - top,
    )
    hosts = sorted(a.hosts.items(), key=lambda x: -(x[1].sent + x[1].received))
    part(
        "Who talked most",
        table(
            (
                (a.called(ip), f"{size(h.sent)} out", f"{size(h.received)} in", f"{h.packets:,} packets")
                for ip, h in hosts[:top]
            ),
            (1, 2, 3),
        ),
        len(hosts) - top,
    )
    flows = sorted(a.flows, key=lambda f: -f.bytes)
    part("Largest conversations", table((_flow(a, f) for f in flows[:top]), (3, 4)), len(flows) - top)
    names = sorted(a.lookups.items(), key=lambda x: -x[1].asked)
    part(
        "Names looked up",
        table(
            (
                n,
                f"{x.asked}x",
                ", ".join(x.failed) or ("no answer" if not x.answered else f"{1000 * x.slowest:.0f} ms at most"),
            )
            for n, x in names[:top]
        ),
        len(names) - top,
    )
    part(
        "Unencrypted web requests",
        table((m, address, f"{n}x") for (m, address), n in a.requests.most_common(top)),
        len(a.requests) - top,
    )
    return "\n".join(out) + "\n"


def _flow(a: Analysis, f: Flow) -> tuple[str, ...]:
    end = f"{f.server[0]}:{f.server[1]}" if ":" not in f.server[0] else f"[{f.server[0]}]:{f.server[1]}"
    name = f.name or a.names.get(f.server[0], "")
    trouble = [
        f"{n} {word}" for n, word in ((f.up.again + f.down.again, "sent again"), (f.up.late + f.down.late, "late")) if n
    ]
    trip = [f"{1000 * (f.synack - f.syn):.1f} ms away"] if f.synack and f.syn else []
    return (
        f.client[0],
        f"-> {end}" + (f" {name}" if name else ""),
        f.protocol or f.kind,
        size(f.up.bytes) + " up",
        size(f.down.bytes) + " down",
        ", ".join([*([f.state] if f.state else []), *trip, *trouble]),
    )


def data(a: Analysis) -> dict[str, Any]:
    """The whole analysis as plain data, for JSON."""
    return {
        "packets": a.packets,
        "bytes": a.bytes,
        "seconds": round(a.duration, 6),
        "first": a.first if a.packets else None,
        "cut_short": a.cut,
        "problem": a.problem or None,
        "worth_a_look": a.worth_a_look(),
        "protocols": {k: {"packets": n, "bytes": a.kind_bytes[k]} for k, n in a.kinds.most_common()},
        "hosts": {
            ip: {"name": a.names.get(ip), "sent": h.sent, "received": h.received, "packets": h.packets}
            for ip, h in sorted(a.hosts.items(), key=lambda x: -(x[1].sent + x[1].received))
        },
        "conversations": [
            {
                "kind": f.kind,
                "protocol": f.protocol or None,
                "client": list(f.client),
                "server": list(f.server),
                "name": f.name or None,
                "state": f.state or None,
                "start": f.first,
                "seconds": round(f.last - f.first, 6),
                "connect_ms": round(1000 * (f.synack - f.syn), 3) if f.synack and f.syn else None,
                **{
                    side: {
                        "packets": s.packets,
                        "bytes": s.bytes,
                        "data": s.data,
                        "sent_again": s.again,
                        "late": s.late,
                        "gaps": s.lost,
                        "window_full": s.stuck,
                    }
                    for side, s in (("up", f.up), ("down", f.down))
                },
            }
            for f in sorted(a.flows, key=lambda f: -f.bytes)
        ],
        "lookups": {
            n: {
                "asked": x.asked,
                "answered": x.answered,
                "failed": dict(x.failed),
                "slowest_ms": round(1000 * x.slowest, 3),
            }
            for n, x in a.lookups.items()
        },
        "requests": [{"method": m, "address": address, "times": n} for (m, address), n in a.requests.most_common()],
    }
