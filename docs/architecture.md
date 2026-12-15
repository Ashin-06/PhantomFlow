# Architecture

```
packets ─► capture/pcap_fallback.py ─► Kafka: network-flows ─► pipeline/orchestrator.py ─► PostgreSQL ─► api/ ─► dashboard/
                                                                       └─► Redis: counters, history, live alerts ─┘
```

## Capture

`capture/pcap_fallback.py` (Scapy) groups packets into two-way flows and publishes one JSON record per flow: addresses, ports, bytes and packets per direction, duration, packet times and sizes, entropy of the uploaded data, DNS query, and from TLS the server name, JA3, JA4 and certificate facts. A flow ends after FIN or RST, 30 seconds of silence, or 2 minutes. Its own service ports (Kafka, Redis, PostgreSQL, 8000, 8080) are skipped. It is written in Python and will drop packets on a busy link.

The other capture files are not connected: `xdp_loader.py` and `af_packet_capture.py` publish single packets to `raw_packets`, which nothing reads, and `zeek_custom.zeek` only writes Zeek logs. Any sensor that publishes the same flow records to `network-flows` will work.

## Detection

For every flow `pipeline/orchestrator.py`:

1. runs the model ensemble (`models/ensemble.py`): LSTM, XGBoost for DNS, Isolation Forest for uploads, a two-stage C2 filter, and a logistic regression on top. If the models do not load, the rules run alone.
2. runs the rules in `models/*_detector.py`: port scan, lateral movement, brute force, ransomware, TLS fingerprint, TLS certificate, beacon timing, DoH/DoT and payload entropy.
3. checks the suppression rules, stores the flow and the alert, sends the alert to the dashboard and the SIEM, and queues a response action. Nothing is blocked without approval.

Flows without an alert are counted, not stored. A message that cannot be read is logged and skipped. One process handles roughly 5 to 10 flows per second on a laptop; scoring one flow takes about 0.1 seconds.

## Storage

`pipeline/schema.sql` defines `flows`, `alerts`, `analyst_reviews`, `suppression_rules`, `response_audit` and `sensors`. Redis holds short-lived state: counters for the rules and the last 15 flows per host and per pair of hosts.

## Feedback

Triage decisions train `models/invariant_feedback.pkl`. The live detector does not use that model yet.

## Not connected

- `monitoring/metrics.py` defines Prometheus metrics, but no service exposes them, so the Grafana dashboard stays empty.
- `sensors/manager.py` can register sensors and find silent ones; no sensor reports to it.
- `train/federated.py` and `train/active_learning.py` are experiments.
