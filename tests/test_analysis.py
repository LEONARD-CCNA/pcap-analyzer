import json
from pathlib import Path

import make
import pytest

from pcapan import Analysis, Frame
from pcapan.cli import main
from pcapan.decode import ACK, FIN, PSH, RST, SYN
from pcapan.report import size

A, B = "10.0.0.1", "10.0.0.2"


def look(packets: list[make.Item]) -> Analysis:
    a = Analysis()
    for t, p in packets:
        a.add(Frame(t, 1, p, len(p)))
    return a


def talk(**options: float) -> make.Talk:
    return make.Talk(100.0, A, 50000, B, 443, **options)  # type: ignore[arg-type]


def test_a_clean_connection() -> None:
    t = talk(trip=0.05).open()
    t.send(0, PSH | ACK, make.hello("x.example"))
    t.send(1, ACK, b"\x17\x03\x03" + b"x" * 997, after=0.1)
    (f,) = look(t.close().out).flows
    assert (f.client, f.server, f.protocol, f.name, f.state) == ((A, 50000), (B, 443), "TLS", "x.example", "closed")
    assert f.synack - f.syn == pytest.approx(0.05)
    assert (f.up.again, f.up.late, f.down.again, f.down.late, f.down.lost, f.down.data) == (0, 0, 0, 0, 0, 1000)


@pytest.mark.parametrize("first", [1000, 2**32 - 1500], ids=["usual", "numbers start again half way"])
def test_lost_late_and_repeated(first: int) -> None:
    t = talk(first=first).open()
    at = [t.seq[0] + 1000 * n for n in range(8)]
    for n in (0, 1, 3, 4, 6, 7):  # 2 and 5 are missing
        t.send(0, ACK, b"x" * 1000, seq=at[n])
    (f,) = look(t.out).flows
    assert (f.up.lost, f.up.late, f.up.again) == (2, 0, 0)
    t.send(0, ACK, b"x" * 1000, seq=at[5])
    t.send(0, ACK, b"x" * 400, seq=at[2])
    t.send(0, ACK, b"x" * 600, seq=at[2] + 400)
    t.send(0, ACK, b"x" * 1000, seq=at[7])
    t.send(0, ACK, b"x" * 1000, seq=at[2])
    t.seq[0] = at[7] + 1000
    t.send(0, ACK, b"x", seq=t.seq[0] - 1)  # "are you still there?"
    (f,) = look(t.out).flows
    assert (f.up.lost, f.up.late, f.up.again) == (2, 3, 2)


def test_tls_through_a_proxy() -> None:
    t = talk().open()
    t.send(0, PSH | ACK, b"CONNECT shop.example:443 HTTP/1.1\r\n\r\n")
    t.send(1, PSH | ACK, b"HTTP/1.1 200 OK\r\n\r\n")
    t.send(0, PSH | ACK, make.hello("shop.example"))
    (f,) = look(t.out).flows
    assert (f.protocol, f.name) == ("TLS", "shop.example")


def test_how_connections_end() -> None:
    def state(*steps: tuple[int, int]) -> str:
        t = talk()
        for side, flags in steps:
            t.send(side, flags, after=0.01)
        return look(t.out).flows[0].state

    assert state((0, SYN)) == state((0, SYN), (0, SYN)) == "no answer"
    assert state((0, SYN), (1, RST | ACK)) == "refused"
    assert state((0, SYN), (1, SYN | ACK), (0, ACK)) == "open"
    assert state((0, SYN), (1, SYN | ACK), (0, ACK), (1, RST)) == "reset"
    assert state((0, SYN), (1, SYN | ACK), (0, ACK), (0, FIN | ACK), (1, FIN | ACK)) == "closed"
    assert state((0, SYN), (1, SYN | ACK), (0, ACK), (0, FIN | ACK)) == "open", "half closed"


def test_who_is_the_client() -> None:
    late = look([(1, make.tcp(B, 443, A, 50000, ACK, 5, 5, b"x")), (2, make.tcp(A, 50000, B, 443, ACK, 5, 6))])
    assert len(late.flows) == 1 and late.flows[0].client == (A, 50000)
    odd = look([(1, make.tcp(A, 80, B, 5000, SYN, 5))])
    assert odd.flows[0].client == (A, 80), "whoever says SYN began, whatever the ports"
    dns = look([(1, make.udp(A, 53, B, 4000, make.dns(1, "x.y", answer=True)))])
    assert dns.flows[0].client == (B, 4000)


def test_the_same_ports_again_are_a_new_connection() -> None:
    one = talk().open().close()
    two = make.Talk(200.0, A, 50000, B, 443, first=9_000_000).open()
    assert [f.state for f in look(one.out + two.out).flows] == ["closed", "open"]


def test_dns_adds_up() -> None:
    a = look(
        [
            (1.0, make.udp(A, 4000, B, 53, make.dns(1, "x.example"))),
            (1.25, make.udp(B, 53, A, 4000, make.dns(1, "x.example", "203.0.113.9", answer=True))),
            (2.0, make.udp(A, 4001, B, 53, make.dns(2, "no.example"))),
            (2.1, make.udp(B, 53, A, 4001, make.dns(2, "no.example", code=3, answer=True))),
            (3.0, make.udp(A, 4002, B, 53, make.dns(3, "silent.example"))),
        ]
    )
    assert a.lookups["x.example"].slowest == pytest.approx(0.25)
    assert a.names == {"203.0.113.9": "x.example"}
    assert a.lookups["no.example"].failed == {"no such name": 1}
    assert a.lookups["silent.example"].answered == 0
    assert a.kinds == {"DNS": 5}


def test_the_office(capsys: pytest.CaptureFixture[str]) -> None:
    path = Path(__file__).parent.parent / "samples" / "office.pcap"
    assert path.read_bytes() == make.pcap(make.office()), "the file fits the program that makes it"
    assert main([str(path)]) == 0
    text = capsys.readouterr().out
    for line in (
        "192.168.10.200 tried 40 closed ports on 192.168.10.9, which looks like a port scan",
        "192.168.10.50 port 445 never accepted a connection",
        "1 password sent to 192.168.10.9 over HTTP",
        "192.168.10.1 is claimed by 2 machines",
        "6 names couldn't be looked up",
        "198.51.100.7:443 cdn.example.net",
        "printer.office/status",
        "2.example.edu",
    ):
        assert line in text, text
    assert "YmVu" not in text and "secret" not in text and "user=ben" not in text, (
        "it says that there's a password, not which"
    )
    assert main([str(path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert sum(p["packets"] for p in data["protocols"].values()) == data["packets"] == len(make.office())
    assert sum(h["sent"] for h in data["hosts"].values()) == data["bytes"]
    assert "YmVu" not in json.dumps(data)


def test_files_that_cannot_be_read(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "x").write_bytes(b"hello there")
    (tmp_path / "empty.pcap").write_bytes(make.pcap([]))
    assert main([str(tmp_path / "x")]) == 1 and main([str(tmp_path / "missing")]) == 1
    assert "isn't a pcap" in capsys.readouterr().err
    assert main([str(tmp_path / "empty.pcap")]) == 0 and "no packets" in capsys.readouterr().out
    assert main([str(tmp_path / "empty.pcap"), "--json"]) == 0


def test_sizes() -> None:
    assert [size(n) for n in (0, 999, 1000, 1500, 123_456, 5e6, 7.2e12)] == [
        "0 B",
        "999 B",
        "1.0 KB",
        "1.5 KB",
        "123 KB",
        "5.0 MB",
        "7200 GB",
    ]
