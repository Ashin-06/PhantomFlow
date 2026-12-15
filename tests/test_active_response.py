"""Active response: target checks, the approval rules, and the nft calls. Nothing here touches a firewall."""
import asyncio
import ipaddress
import sys
import uuid
from contextlib import asynccontextmanager

import pytest

from pipeline import active_response as ar

IP = ipaddress.ip_address("203.0.113.9")


@pytest.mark.parametrize("value", [
    "", "10.0.0.0/8", "evil.example.com", "203.0.113.9; nft flush ruleset", "203.0.113.9 }", "203.0.113.9\nflush ruleset",
    "fe80::1%eth0", "2001:db8::1%} ; flush ruleset", "010.0.0.1", "0x7f000001", "2130706433",
])
def test_only_single_plain_addresses_are_accepted(value):
    with pytest.raises(ar.InvalidTarget):
        ar.parse_ip(value)


def test_mapped_ipv6_is_checked_as_ipv4():
    assert ar.parse_ip("::ffff:127.0.0.1") == ipaddress.ip_address("127.0.0.1")


@pytest.mark.parametrize("value", ["10.0.0.5", "x'); alert(1);//", "localhost", "a b.example", "-x.example", ""])
def test_sinkhole_needs_a_domain_name(value):
    with pytest.raises(ar.InvalidTarget):
        ar.parse_target(ar.SINKHOLE_DOMAIN, value)


def test_victims_are_not_the_block_target():
    assert ar.suspect_address("port_scan", "10.0.0.99", "10.0.0.5") == "10.0.0.99"
    assert ar.suspect_address("c2_beacon", "10.0.0.66", "198.51.100.10") == "198.51.100.10"


@pytest.mark.parametrize("value", [
    "127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "::", "169.254.169.254", "fe80::1", "224.0.0.251", "ff02::1",
    "255.255.255.255", "240.0.0.1", "192.0.2.1", "10.20.30.40", "2001:db8:1::5",
])
def test_protected_addresses_are_refused(monkeypatch, value):
    monkeypatch.setenv("RESPONSE_ALLOWLIST", "10.20.0.0/16, 2001:db8:1::/48")
    with pytest.raises(ar.ProtectedTarget):
        ar.check_not_protected(ar.parse_ip(value), {ipaddress.ip_address("192.0.2.1")})


def test_own_address_is_refused(monkeypatch):
    monkeypatch.setattr(ar, "_is_own_address", lambda ip: ip == IP)
    with pytest.raises(ar.ProtectedTarget, match="this host"):
        ar.check_not_protected(IP)


def test_ordinary_address_passes():
    ar.check_not_protected(IP)


def test_bad_allowlist_disables_blocking(monkeypatch):
    monkeypatch.setenv("RESPONSE_ALLOWLIST", "10.0.0.0/8, 192.168.1.x")
    with pytest.raises(ar.ProviderUnavailable):
        ar.check_not_protected(IP)


def test_gateways_are_read_from_the_routing_tables(tmp_path):
    hop = int.from_bytes(ipaddress.ip_address("192.168.1.1").packed, sys.byteorder)
    v4, v6 = tmp_path / "route", tmp_path / "ipv6_route"
    v4.write_text(f"Iface\tDestination\tGateway\tFlags\neth0\t00000000\t{hop:08X}\t0003\neth0\t0001A8C0\t00000000\t0001\n")
    v6.write_text(f"{'0' * 32} 00 {'0' * 32} 00 20010db8000000000000000000000001 00000400 0 0 3 eth0\n")
    assert ar.gateways(str(v4), str(v6)) == {ipaddress.ip_address("192.168.1.1"), ipaddress.ip_address("2001:db8::1")}


def test_off_by_default(monkeypatch):
    monkeypatch.delenv("RESPONSE_PROVIDER", raising=False)
    with pytest.raises(ar.ProviderUnavailable, match="Enforcement is off"):
        ar.get_provider()
    monkeypatch.setenv("RESPONSE_PROVIDER", "mock")
    with pytest.raises(ar.ProviderUnavailable, match="Unknown"):
        ar.get_provider()


# ── The nft command ──
def nft_provider(results):
    provider = object.__new__(ar.NftablesProvider)
    provider.calls = []

    async def fake_nft(*args, script=""):
        provider.calls.append((args, script))
        return results.pop(0)
    provider._nft = fake_nft
    return provider


def test_nft_block_sets_a_timeout_and_reads_it_back():
    provider = nft_provider([(0, ""), (0, "")])
    asyncio.run(provider.block(IP, 600))
    assert "add element inet phantomflow blocked4 { 203.0.113.9 timeout 600s }" in provider.calls[0][1]
    assert provider.calls[1][0][:2] == ("get", "element")


@pytest.mark.parametrize("results", [[(1, "denied")], [(0, ""), (1, "no such element")]])
def test_unconfirmed_block_is_a_failure(results):
    with pytest.raises(ar.ProviderFailed):
        asyncio.run(nft_provider(results).block(IP, 600))


# ── Approval rules, on a one-row stand-in for the database ──
class FakeDb:
    def __init__(self, **row):
        self.row = {"audit_id": uuid.uuid4(), "status": "pending", "approved_by": None, "is_expired": False,
                    "action": ar.BLOCK_IP, "target_ip": IP, **row}
        self.writes = []

    @asynccontextmanager
    async def transaction(self):
        yield self

    async def fetchrow(self, *_):
        return dict(self.row)

    async def execute(self, sql, *args):
        self.writes.append(sql)
        if "approved_by = $1" in sql:
            self.row["approved_by"] = args[0]
        for status in ("executed", "failed", "revoked"):
            if f"SET status = '{status}'" in sql:
                self.row["status"] = status


class FakeProvider:
    def __init__(self, fail=False):
        self.fail, self.blocked = fail, set()

    def protected(self):
        return set()

    async def block(self, ip, ttl_s):
        if self.fail:
            raise ar.ProviderFailed("nft rejected the block")
        self.blocked.add(ip)

    async def unblock(self, ip):
        self.blocked.discard(ip)


def approve(monkeypatch, db, provider):
    monkeypatch.setattr(ar, "get_provider", lambda: provider)
    return asyncio.run(ar.ActiveResponseEngine(db).approve(db.row["audit_id"], "t3-analyst"))


def test_approve_then_undo(monkeypatch):
    db, provider = FakeDb(), FakeProvider()
    assert approve(monkeypatch, db, provider) == str(IP)
    assert db.row["status"] == "executed" and db.row["approved_by"] == "t3-analyst" and provider.blocked == {IP}
    assert asyncio.run(ar.ActiveResponseEngine(db).revoke(db.row["audit_id"], "t3-analyst")) == "unblocked"
    assert db.row["status"] == "revoked" and not provider.blocked


def test_failed_block_is_never_recorded_as_executed(monkeypatch):
    db = FakeDb()
    with pytest.raises(ar.ProviderFailed):
        approve(monkeypatch, db, FakeProvider(fail=True))
    assert db.row["status"] == "failed" and db.row["approved_by"] == "t3-analyst"


def test_protected_target_is_recorded_as_failed(monkeypatch):
    db, provider = FakeDb(target_ip=ipaddress.ip_address("127.0.0.1")), FakeProvider()
    with pytest.raises(ar.ProtectedTarget):
        approve(monkeypatch, db, provider)
    assert db.row["status"] == "failed" and not provider.blocked


def test_block_is_removed_when_the_audit_log_cannot_be_written(monkeypatch):
    db, provider = FakeDb(), FakeProvider()
    execute = db.execute

    async def broken(sql, *args):
        if "status = 'executed'" in sql:
            raise OSError("database went away")
        await execute(sql, *args)
    db.execute = broken
    with pytest.raises(OSError):
        approve(monkeypatch, db, provider)
    assert not provider.blocked and db.row["status"] == "failed"


@pytest.mark.parametrize("row,error", [
    ({"status": "executed"}, ar.ActionConflict),
    ({"status": "revoked"}, ar.ActionConflict),
    ({"approved_by": "someone"}, ar.ActionConflict),
    ({"is_expired": True}, ar.ActionConflict),
    ({"action": ar.ISOLATE_HOST}, ar.ProviderUnavailable),
    ({"action": ar.SINKHOLE_DOMAIN, "target_ip": None}, ar.ProviderUnavailable),
])
def test_what_cannot_be_approved(monkeypatch, row, error):
    db, provider = FakeDb(**row), FakeProvider()
    with pytest.raises(error):
        approve(monkeypatch, db, provider)
    assert not db.writes and not provider.blocked
