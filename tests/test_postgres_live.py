"""
The SQL against a real PostgreSQL. Needs an empty database with pipeline/schema.sql
loaded, and PHANTOMFLOW_PG_TEST set to its URL. CI provides one.
"""
import asyncio
import os
import uuid
from datetime import datetime, timezone

import pytest

from pipeline import active_response as ar
from pipeline.db_layer import Database

URL = os.getenv("PHANTOMFLOW_PG_TEST")
pytestmark = pytest.mark.skipif(not URL, reason="set PHANTOMFLOW_PG_TEST to a test database URL")


def with_db(scenario):
    async def run():
        db = Database(URL)
        await db.connect()
        try:
            async with db.pool.acquire() as conn:
                await conn.execute("TRUNCATE response_audit, analyst_reviews, alerts, flows, suppression_rules, sensors CASCADE")
            await scenario(db)
        finally:
            await db.close()
    asyncio.run(run())


async def new_alert(db, **extra):
    flow = {"src_ip": "10.0.0.66", "dst_ip": "198.51.100.10", "dst_port": 443, **extra}
    await db.save_flow(flow)
    if "uid" not in flow:
        async with db.pool.acquire() as conn:
            flow["uid"] = str(await conn.fetchval("SELECT flow_id FROM flows ORDER BY created_at DESC LIMIT 1"))
    return await db.save_alert({"flow_id": flow["uid"], "timestamp": datetime.now(timezone.utc),
                                "threat_type": "c2_beacon", "severity": "high", "confidence": 0.9})


class Provider:
    def __init__(self):
        self.blocked = {}

    def protected(self):
        return set()

    async def block(self, ip, ttl_s):
        self.blocked[str(ip)] = ttl_s

    async def unblock(self, ip):
        self.blocked.pop(str(ip), None)


def test_block_lifecycle_is_recorded(monkeypatch):
    provider = Provider()
    monkeypatch.setattr(ar, "get_provider", lambda: provider)
    monkeypatch.setenv("RESPONSE_BLOCK_TTL_S", "3600")

    async def scenario(db):
        engine = ar.ActiveResponseEngine(db)

        async def rows():
            async with db.pool.acquire() as conn:
                return await conn.fetch("SELECT *, EXTRACT(EPOCH FROM expires_at - executed_at)::int AS ttl "
                                        "FROM response_audit ORDER BY created_at")

        alert = await new_alert(db)
        for _ in range(2):  # one pending entry per target
            await engine.queue_action(alert, ar.BLOCK_IP, "198.51.100.10")
        first, = await rows()
        outcomes = await asyncio.gather(*(engine.approve(first["audit_id"], f"analyst{i}") for i in range(4)),
                                        return_exceptions=True)
        assert sum(isinstance(o, ar.ActionConflict) for o in outcomes) == 3, outcomes
        first, = await rows()
        assert first["status"] == "executed" and first["ttl"] == 3600 == provider.blocked["198.51.100.10"]
        assert first["approved_by"].startswith("analyst") and first["approved_at"]

        # A second approved block of the same address: one undo ends both
        await engine.queue_action(alert, ar.BLOCK_IP, "198.51.100.10")
        second = (await rows())[1]
        await engine.approve(second["audit_id"], "analyst9")
        assert await engine.revoke(first["audit_id"], "lead") == "unblocked"
        assert [(r["status"], r["revoked_by"]) for r in await rows()] == [("revoked", "lead")] * 2
        assert not provider.blocked

        # Pending entries go stale
        await engine.queue_action(alert, ar.BLOCK_IP, "198.51.100.11")
        async with db.pool.acquire() as conn:
            await conn.execute("UPDATE response_audit SET expires_at = NOW() WHERE status = 'pending'")
        with pytest.raises(ar.ActionConflict):
            await engine.approve((await rows())[2]["audit_id"], "analyst9")
    with_db(scenario)


def test_api_input_is_checked_and_stored(monkeypatch):
    import httpx
    from unittest.mock import MagicMock
    from api import main
    from api.auth import get_current_user
    monkeypatch.setitem(main.app.dependency_overrides, get_current_user, lambda: {"sub": "kim", "roles": ["analyst", "tier3"]})
    monkeypatch.setattr(main.app.state, "redis", MagicMock())

    async def scenario(db):
        monkeypatch.setattr(main, "db", db)
        monkeypatch.setattr(main.app.state, "db", db)
        alert = await new_alert(db, uid=str(uuid.uuid4()), ja4="t13d_a_b", sni="cdn.example")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(main.app), base_url="http://test") as api:
            rule = {"name": "r", "justification": "j"}
            for bad in ({}, {"sni_pattern": "["}, {"sni_pattern": "(?P<a>x)"}, {"dst_port": 70000}, {"threat_type": "x"}):
                assert (await api.post("/api/suppression", json=rule | bad)).status_code == 422, bad
            assert (await api.get("/api/suppression")).json() == []  # the refused ones left nothing behind
            assert (await api.patch("/api/suppression/1/toggle")).status_code == 422

            assert (await api.patch(f"/api/triage/{alert}", json={"verdict": "unsure", "notes": "a\0"})).status_code == 422
            claimed = {"verdict": "unsure", "analyst_id": "someone else"}
            assert (await api.patch(f"/api/triage/{alert}", json=claimed)).status_code == 200
            shown = (await api.get(f"/api/alerts/{alert}")).json()
            assert shown["sub_scores"]["beacon_prob"] is None
            assert (await api.post("/analyst/review", json={"alert_id": alert, "status": "odd", "notes": ""})).status_code == 422
            assert (await api.post("/analyst/review", json={"alert_id": alert, "status": "escalated", "label": 1,
                                                            "notes": "n"})).status_code == 200
            assert (await api.post("/analyst/suppress", json=rule | {"dst_port": 443})).status_code == 200
        async with db.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT analyst_id, ja4_hash FROM alerts JOIN flows USING (flow_id)")
        assert tuple(row) == ("kim", "t13d_a_b")
        assert [r["analyst_label"] for r in await db.get_analyst_feedback(days=7)] == [1]
    with_db(scenario)


def test_silent_sensors_are_listed():
    from sensors.manager import SensorManager

    async def scenario(db):
        manager = SensorManager(db)
        sensor = await manager.register_sensor("tap1", "eth0", "lab")
        assert await manager.get_dead_sensors() == []
        async with db.pool.acquire() as conn:
            await conn.execute("UPDATE sensors SET last_heartbeat = NOW() - INTERVAL '5 minutes'")
        assert [str(s["sensor_id"]) for s in await manager.get_dead_sensors()] == [sensor]
        assert await manager.get_dead_sensors(threshold_seconds=600) == []
    with_db(scenario)
