"""The flow pipeline with Kafka, Redis and PostgreSQL replaced by fakes."""
import asyncio
import json
import sys
import time
import types
import uuid
from unittest.mock import AsyncMock, MagicMock

import pytest

from config.secrets import SecretsManager
from pipeline import orchestrator
from pipeline.siem_exporter import SIEMExporter

COBALT_STRIKE_JA3 = "e7d705a3286e19ea42f587b344ee6865"


class Cache:
    def __init__(self):
        self.history = {}

    def record_flow_history(self, key, flow, max_size=15):
        self.history[key] = (self.history.get(key, []) + [flow])[-max_size:]

    def get_flow_history(self, key):
        return self.history.get(key, [])

    def __getattr__(self, name):
        return MagicMock()


@pytest.fixture
def process(monkeypatch):
    """process(flow, ...) runs the flows and returns the alerts saved."""
    monkeypatch.setattr(orchestrator, "_redis", None)
    monkeypatch.setattr(orchestrator, "siem", MagicMock())
    monkeypatch.setattr(orchestrator.baseline, "is_anomalous", lambda *a: False)
    db, cache = MagicMock(pool=None), Cache()
    db.save_flow, db.save_alert = AsyncMock(), AsyncMock(return_value=str(uuid.uuid4()))
    suppression = MagicMock()
    suppression.should_suppress.return_value = None

    def run(*flows):
        async def go():
            for flow in flows:
                await orchestrator._process_flow(flow, db, cache, suppression, AsyncMock(), None)
        asyncio.run(go())
        return [call.args[0] for call in db.save_alert.call_args_list]
    run.db = db
    return run


def flow(**extra):
    return {"src_ip": "10.0.0.66", "dst_ip": "198.51.100.10", "src_port": 40000, "dst_port": 8443, "proto": 6,
            "timestamp": time.time(), "duration_s": 0.5, "orig_bytes": 400, "resp_bytes": 300,
            "orig_pkts": 4, "resp_pkts": 4, **extra}


def test_database_url_keeps_special_characters_in_the_password(monkeypatch):
    monkeypatch.setattr(SecretsManager, "get_db_credentials", lambda self: {
        "host": "db", "port": 5432, "db": "pf", "user": "u", "password": "p@ss/w:rd"})
    assert SecretsManager().get_db_url() == "postgresql://u:p%40ss%2Fw%3Ard@db:5432/pf"


def test_one_malformed_message_does_not_stop_the_pipeline(monkeypatch):
    class Consumer:
        def __init__(self, *topics, value_deserializer=lambda v: v, **options):
            self.decode = value_deserializer

        start = stop = AsyncMock()

        async def __aiter__(self):
            for raw in (b"not json", b"\xff\xfe", b"null", json.dumps(flow()).encode()):
                yield types.SimpleNamespace(value=self.decode(raw))

    seen = []

    async def process(data, *rest):
        seen.append(data["src_ip"])

    monkeypatch.setitem(sys.modules, "aiokafka", types.SimpleNamespace(AIOKafkaConsumer=Consumer))
    monkeypatch.setitem(sys.modules, "models.ensemble", None)
    monkeypatch.setattr(orchestrator, "_process_flow", process)
    monkeypatch.setattr(orchestrator, "start_health_server", lambda: None)
    monkeypatch.setattr(orchestrator, "redis_suppression_listener", AsyncMock())
    db = MagicMock(connect=AsyncMock(), close=AsyncMock(), get_active_suppression_rules=AsyncMock(return_value=[]))
    monkeypatch.setattr(orchestrator, "Database", lambda url: db)
    monkeypatch.setattr(orchestrator, "FlowStateCache", lambda **options: Cache())
    asyncio.run(orchestrator.run_pipeline())
    assert seen == ["10.0.0.66"]


def test_a_nul_in_the_server_name_does_not_hide_the_alert(process):
    alert, = process(flow(ja3=COBALT_STRIKE_JA3, sni="a\0b.example"))
    assert alert["sni"] == "ab.example"
    assert process.db.save_flow.call_args.args[0]["sni"] == "ab.example"
    assert alert["timestamp"].tzinfo  # a naive time is stored hours off outside UTC
    assert "Mock" not in alert["explanation"]


def test_a_regular_beacon_is_found_among_other_traffic_of_the_host(process):
    pytest.importorskip("numpy")
    start = time.time() - 3600
    flows = []
    for i in range(12):
        flows.append(flow(timestamp=start + 60 * i))
        flows += [flow(timestamp=start + n * i * i, dst_ip=f"203.0.113.{n}", orig_bytes=900 * i * i) for n in (1, 2, 3)]
    alerts = process(*flows)
    assert {a["dst"] for a in alerts} == {"198.51.100.10"}
    assert "60.0 seconds" in alerts[0]["explanation"]


def test_siem_message_cannot_be_forged_by_a_server_name():
    exporter = SIEMExporter()
    exporter.sock.close()
    exporter.sock = MagicMock()
    exporter.send_cef({"severity": "critical", "threat_type": "c2_beacon", "src": "10.0.0.1", "dst": "10.0.0.2",
                       "explanation": "SNI a\n<132> CEF:0|x src=1.2.3.4"})
    message = exporter.sock.sendto.call_args.args[0].decode()
    assert "|c2_beacon Detected|10|" in message
    assert "\n" not in message and "src\\=1.2.3.4" in message


def test_suppression_rules_keep_reloading_after_a_redis_error(monkeypatch):
    import redis.asyncio
    monkeypatch.setattr(redis.asyncio, "Redis", MagicMock(side_effect=ConnectionError("down")))
    pauses = AsyncMock(side_effect=[None, None, asyncio.CancelledError])
    monkeypatch.setattr(orchestrator.asyncio, "sleep", pauses)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(orchestrator.redis_suppression_listener(MagicMock()))
    assert pauses.await_count == 3
