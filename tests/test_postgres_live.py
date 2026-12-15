"""
The SQL against a real PostgreSQL. Needs an empty database with pipeline/schema.sql
loaded, and PHANTOMFLOW_PG_TEST set to its URL. CI provides one.
"""
import asyncio
import os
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
                await conn.execute("TRUNCATE response_audit, analyst_reviews, alerts, flows, suppression_rules CASCADE")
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
