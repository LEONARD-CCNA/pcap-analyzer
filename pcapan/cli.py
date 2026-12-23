"""The command line."""

from __future__ import annotations

import argparse
import json
import os
import sys

from pcapan.analysis import analyse
from pcapan.reader import BadCapture, frames
from pcapan.report import data, text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pcapan", description="Reads a packet capture and says who talked, about what, and what went wrong."
    )
    parser.add_argument("file", help='a pcap or pcapng file, or "-" for what tcpdump writes: tcpdump -w - | pcapan -')
    parser.add_argument("--json", action="store_true", help="everything, for another program")
    parser.add_argument("--top", type=int, default=10, help="how many lines to show in each part (usually 10)")
    a = parser.parse_args(argv)
    try:
        if a.file == "-":
            found = analyse(frames(sys.stdin.buffer))
        else:
            with open(a.file, "rb", buffering=1 << 20) as f:
                found = analyse(frames(f))
    except (OSError, BadCapture) as e:
        print(f"{a.file}: {e.strerror if isinstance(e, OSError) else e}", file=sys.stderr)
        return 1
    try:
        print(
            json.dumps(data(found), indent=2) if a.json else text(found, max(1, a.top)),
            end="" if not a.json else "\n",
            flush=True,
        )
    except BrokenPipeError:  # `| head` has seen enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    sys.exit(main())
