import pytest

for _mod in ("scapy", "dpkt", "kafka", "cryptography"):
    pytest.importorskip(_mod)

from collections import Counter

from scapy.all import wrpcap

from capture import pcap_fallback
from lab import sample_pcap


def test_packets_become_one_flow_per_connection(tmp_path, monkeypatch):
    path, flows = str(tmp_path / "sample.pcap"), []
    wrpcap(path, sample_pcap.build())

    class Producer:
        def __init__(self, **options): pass
        def send(self, topic, value): flows.append(value)
        def flush(self): pass

    monkeypatch.setattr(pcap_fallback, "KafkaProducer", Producer)
    pcap_fallback.FallbackCapture().start(pcap=path)

    per_host = Counter(f["src_ip"] for f in flows)
    assert per_host["10.0.0.66"] == 14 and per_host["10.0.0.99"] == 60
    assert not any(f["src_ip"].startswith(("198.", "203.", "192.")) for f in flows)  # replies belong to the client's flow
    upload = next(f for f in flows if f["src_ip"] == "10.0.0.88")
    assert upload["orig_bytes"] > 2_000_000 > upload["resp_bytes"] > 0
    assert upload["duration_s"] > 1 and len(upload["pkt_iats"]) == len(upload["pkt_sizes"])
