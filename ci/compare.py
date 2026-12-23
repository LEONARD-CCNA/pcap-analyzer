"""
Takes every packet of a capture apart and compares the result with tshark's, field by field:

    python ci/compare.py capture.pcap
"""

import subprocess
import sys

from pcapan import analyse, decode, frames

FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.flags",
    "tcp.len",
    "tcp.window_size_value",
    "tls.handshake.extensions_server_name",
]

path = sys.argv[1]
command = ["tshark", "-n", "-r", path, "-T", "fields", "-E", "separator=|", "-E", "occurrence=f"]
theirs = subprocess.run(
    [*command, *(x for f in FIELDS for x in ("-e", f))], stdout=subprocess.PIPE, text=True, check=True
).stdout.splitlines()
with open(path, "rb") as file:
    ours = list(frames(file))
if len(ours) != len(theirs):
    sys.exit(f"we see {len(ours)} packets and tshark {len(theirs)}")

wrong = checked = 0
for n, (frame, line) in enumerate(zip(ours, theirs, strict=True), 1):
    t = dict(zip(FIELDS, line.split("|"), strict=True))
    p = decode(frame.link, frame.data, frame.time, frame.length)
    expected = {"length": t["frame.len"], "src": t["ip.src"] or t["ipv6.src"], "dst": t["ip.dst"] or t["ipv6.dst"]}
    if t["tcp.srcport"] and p.kind != "ICMP":
        expected |= {
            "sport": t["tcp.srcport"],
            "dport": t["tcp.dstport"],
            "seq": t["tcp.seq_raw"],
            "ack": t["tcp.ack_raw"],
            "flags": str(int(t["tcp.flags"], 16) & 255),
            "size": t["tcp.len"],
            "window": t["tcp.window_size_value"],
        }
    elif t["udp.srcport"] and p.kind != "ICMP":
        expected |= {"sport": t["udp.srcport"], "dport": t["udp.dstport"]}
    if p.kind == "ARP":
        del expected["src"], expected["dst"]
    for name, value in expected.items():
        checked += 1
        if str(getattr(p, name)) != value:
            wrong += 1
            print(f"packet {n} ({p.kind}): {name} is {getattr(p, name)} here and {value} in tshark")
    checked += 1
    if abs(frame.time - float(t["frame.time_epoch"])) > 1e-5:
        wrong += 1
        print(f"packet {n}: the time differs")

with open(path, "rb") as file:
    a = analyse(frames(file))


def tshark(*arguments: str) -> list[str]:
    return subprocess.run([*command[:4], *arguments], capture_output=True, text=True, check=True).stdout.split()


names = {(f.client[0], f.client[1], f.name) for f in a.flows if f.protocol == "TLS" and f.name}
want = set()
for line in subprocess.run(
    [
        *command,
        "-Y",
        "tls.handshake.extensions_server_name && tcp",
        "-e",
        "ip.src",
        "-e",
        "ipv6.src",
        "-e",
        "tcp.srcport",
        "-e",
        "tls.handshake.extensions_server_name",
    ],
    capture_output=True,
    text=True,
    check=True,
).stdout.splitlines():
    v4, v6, port, name = line.split("|")
    want.add((v4 or v6, int(port), name.lower()))
asked = sum(x.asked for x in a.lookups.values())
questions = len(
    tshark(
        "-Y",
        "dns.flags.response == 0 && (udp.port == 53 || tcp.port == 53) && !icmp",
        "-T",
        "fields",
        "-e",
        "frame.number",
    )
)
for what, one, other in (("names in TLS", names, want), ("DNS questions", asked, questions)):
    checked += 1
    if one != other:
        wrong += 1
        print(f"{what}: {one} here and {other} in tshark")
# What counts as sent again is partly a matter of opinion, so this one is only shown.
again = sum(f.up.again + f.down.again + f.up.late + f.down.late for f in a.flows)
odd = len(
    tshark(
        "-Y",
        "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.spurious_retransmission || tcp.analysis.out_of_order",
        "-T",
        "fields",
        "-e",
        "frame.number",
    )
)
print(
    f"{path}: {len(ours)} packets, {checked} things compared, {wrong} different. Sent again or late: {again} here, {odd} in tshark. {len(want)} names in TLS, {questions} DNS questions."
)
sys.exit(wrong > 0)
