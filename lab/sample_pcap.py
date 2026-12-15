"""
Write a small synthetic capture for trying the pipeline offline:

    python -m lab.sample_pcap sample.pcap
    python -m capture.pcap_fallback --pcap sample.pcap

It only builds packets in memory and saves them; nothing is sent. The traffic is
scripted to exercise the detectors. It is not evaluation data.
"""
import base64
import random
import sys
import time

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap


def tcp_session(start, src, dst, sport, dport, up, down, duration, rng):
    """One complete TCP connection: handshake, `up` and `down` payloads, close."""
    steps = [(src, "S", b""), (dst, "SA", b""), (src, "A", b"")]
    for side, size in ((src, up), (dst, down)):
        while size > 0:
            chunk = min(size, 1400)
            steps.append((side, "PA", rng.randbytes(chunk)))
            size -= chunk
    steps += [(src, "FA", b""), (dst, "FA", b""), (src, "A", b"")]
    packets = []
    for i, (side, flags, payload) in enumerate(steps):
        ports = dict(sport=sport, dport=dport) if side == src else dict(sport=dport, dport=sport)
        p = Ether() / IP(src=side, dst=dst if side == src else src) / TCP(flags=flags, **ports)
        if payload:
            p = p / Raw(payload)
        p.time = start + duration * i / (len(steps) - 1)
        packets.append(p)
    return packets


def build(start=None, seed=7):
    rng = random.Random(seed)
    start = time.time() - 1800 if start is None else start
    packets = []
    # Ordinary browsing: irregular times and sizes
    t = start
    for i in range(12):
        t += rng.expovariate(1 / 90)
        packets += tcp_session(t, "10.0.0.20", f"93.184.216.{30 + i % 4}", 40000 + i, 443,
                               rng.randint(400, 4000), rng.randint(5_000, 120_000), rng.uniform(0.3, 20), rng)
    # Beacon: same small exchange every minute, 10% jitter
    t = start
    for i in range(14):
        t += 60 * rng.uniform(0.9, 1.1)
        packets += tcp_session(t, "10.0.0.66", "198.51.100.10", 41000 + i, 8443, 220, 180, 0.4, rng)
    # DNS tunnel: random data in the leftmost label
    for i in range(20):
        label = base64.b32encode(rng.randbytes(35)).decode().strip("=").lower()
        p = (Ether() / IP(src="10.0.0.77", dst="192.0.2.53") / UDP(sport=42000 + i, dport=53)
             / DNS(rd=1, qd=DNSQR(qname=f"{label}.t.example.com", qtype="TXT")))
        p.time = start + 300 + i * 1.5
        packets.append(p)
    # Exfiltration: 2 MB of random bytes to an unusual port
    packets += tcp_session(start + 600, "10.0.0.88", "203.0.113.9", 43000, 9999, 2_000_000, 600, 40, rng)
    # Port scan: SYN only
    for i in range(60):
        p = Ether() / IP(src="10.0.0.99", dst="10.0.0.5") / TCP(sport=44000, dport=2000 + i, flags="S")
        p.time = start + 900 + i * 0.05
        packets.append(p)
    return sorted(packets, key=lambda p: p.time)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    packets = build()
    wrpcap(path, packets)
    print(f"Wrote {len(packets)} packets to {path}")
