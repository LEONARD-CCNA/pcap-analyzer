# pcap-analyzer

Give `pcapan` a packet capture and it tells you what was going on: who talked most, with which sites, over which protocols, how far away the servers were, and what looks wrong. It reads the files that Wireshark and tcpdump write (pcap and pcapng), and it's plain Python with nothing to install beside it.

```console
$ pcapan samples/office.pcap --top 5
3,000 packets, 2.8 MB, in 94.2 s from 15 Jan 2027 06:00:02 UTC, 29.5 KB/s on average

  ▂▁ ▂▇▁▆▇▆▇▇▆▆▆▄▁▁  ▇██▂ ▁    ▁ ▁  ▂▇▃▁ ▁▁▁    ▃▁  each block is 2 s, the highest 102 KB/s

Worth a look
  - 192.168.10.200 tried 40 closed ports on 192.168.10.9, which looks like a port scan
  - 192.168.10.50 port 445 never accepted a connection (3 tried)
  - 1 password sent to 192.168.10.9 over HTTP, where anyone on the way can read them
  - 192.168.10.1 is claimed by 2 machines (02:00:c0:a8:0a:01, 02:bb:bb:bb:bb:bb): an address used twice, or someone in between
  - 192.168.10.21 and 198.51.100.7 (cdn.example.net) had to send 57 of 1473 packets again or got them late (4%)
  - 6 names couldn't be looked up

Largest conversations
  192.168.10.21  -> 198.51.100.7:443 cdn.example.net   TLS  32.2 KB up  1.4 MB down  closed, 31.0 ms away, 57 late
  192.168.10.34  -> 198.51.100.7:443 cdn.example.net   TLS  14.3 KB up  611 KB down  closed, 31.0 ms away
  192.168.10.21  -> 203.0.113.40:443 www.example.org   TLS   8.3 KB up  320 KB down  closed, 180.0 ms away
  ...
```

(Shortened. It also lists protocols, hosts, names looked up and unencrypted web requests.)

## Try it

You need Python 3.12 or newer.

```bash
pip install .
pcapan samples/office.pcap
sudo tcpdump -w - -c 5000 | pcapan -       # your own traffic, as it goes by
pcapan capture.pcapng --json | jq .worth_a_look
```

The sample is made up by `samples/make.py`, so there's nobody's real traffic in it. Capture only on networks that are yours or where you've been allowed to.

## What it reads

- **Networks:** Ethernet, VLAN tags, Linux's "any" interface, loopback and bare IP; IPv4 and IPv6 with the headers in between; TCP, UDP, ICMP, ARP and the names of many more.
- **Sites, even with encryption.** The first message of a TLS connection names the site in the clear. It's often spread over two packets now that the messages have grown, so the start of each connection is put together before it's read. DNS answers give names to other addresses.
- **How connections went:** answered, refused, closed, or cut off, and how long the other side took to answer.
- **Trouble on the way:** data that jumped ahead, came late or was sent again. TCP's numbers start over after 4 billion, and that's handled.

What it points out under "Worth a look" are hints. A backup program that tries many machines can look like a sweep, and an address claimed by two machines can be a router with a spare.

**It never prints passwords.** It says that one was sent and where, not what it was. It also leaves off what comes after `?` in web addresses. The capture file still holds all of it, so treat captures as private.

## Checked against tshark

Reading packets is easy to get slightly wrong, so `ci/compare.py` takes every packet of a capture apart both here and with tshark, Wireshark's command line, and compares addresses, ports, sequence numbers, flags, lengths, times, names in TLS and DNS questions. CI does that for the sample and for a fresh capture of real traffic each time. On the sample, 32,801 values are compared and none differ.

The one thing that isn't expected to match exactly is what counts as sent again, which is partly a judgement: 57 here and 59 in tshark on the sample.

The tests also feed it 30,000 broken packets and 400 damaged files. A file that breaks off half way still gives a report on what came before.

## Limits

- It doesn't decrypt anything, and it doesn't put whole files back together from the packets.
- Names in QUIC (HTTP/3) aren't read, because that greeting is scrambled. Such connections show up as QUIC, with a name only if DNS gave one.
- One DNS question per message, which is all that's used in practice.
- About 120,000 packets a second. Fine for captures up to a few hundred MB. For larger ones, filter first with tcpdump.
- Counters for each connection stay in memory, so a capture with millions of connections needs a lot of it.

## Tests

```bash
pip install pytest ruff mypy
pytest
python ci/compare.py samples/office.pcap     # needs tshark
```

## Licence

MIT
