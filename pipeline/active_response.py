# pipeline/active_response.py
"""
Human-in-the-loop active response.

PhantomFlow never blocks on its own. The pipeline and analysts queue actions, and
a tier3 analyst approves them. Enforcement is off unless RESPONSE_PROVIDER names a
provider. An action is recorded as "executed" only after the provider has read the
block back from the firewall.

Every call that changes the firewall leaves a row in response_audit with the
approving analyst and the time.
"""

import asyncio
import ipaddress
import logging
import os
import re
import shutil
import socket
import sys
from typing import Protocol

log = logging.getLogger(__name__)

BLOCK_IP = "block_ip"
SINKHOLE_DOMAIN = "sinkhole_domain"
ISOLATE_HOST = "isolate_host"

# In these the source is the attacker. In the others the far end of the flow is.
SOURCE_IS_ATTACKER = {"port_scan", "brute_force", "lateral_movement", "ransomware"}

_DOMAIN = re.compile(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")


class ResponseError(Exception):
    """Base for failures the API reports to the analyst."""


class InvalidTarget(ResponseError):
    """The target is not a plain address or domain name."""


class ProtectedTarget(ResponseError):
    """Blocking this address could cut off the sensor or the network."""


class ProviderUnavailable(ResponseError):
    """No usable enforcement provider for this action. Nothing was changed."""


class ActionConflict(ResponseError):
    """The audit row is not in a state that allows this."""


class ActionNotFound(ResponseError):
    """No such audit row."""


class ProviderFailed(ResponseError):
    """The firewall did not confirm the change."""


def parse_ip(value: str):
    """Strict address parsing: one host address, no scope id, IPv4-mapped IPv6 unwrapped."""
    # ip_address() accepts any text after "%", so a scope id could smuggle in other input.
    if "%" in value:
        raise InvalidTarget("Addresses with a scope id are not accepted")
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise InvalidTarget("Target must be a single IPv4 or IPv6 address") from None
    return getattr(ip, "ipv4_mapped", None) or ip


def parse_target(action: str, value: str) -> str:
    if action != SINKHOLE_DOMAIN:
        return str(parse_ip(value))
    domain = value.strip().rstrip(".").lower()
    if not _DOMAIN.fullmatch(domain) or domain.rsplit(".", 1)[1].isdigit():
        raise InvalidTarget("Target must be a domain name")
    return domain


def suspect_address(threat_type: str, src: str, dst: str) -> str:
    """The address to block for an alert: never the victim of a scan or a brute force."""
    return src if threat_type in SOURCE_IS_ATTACKER else dst


# ── Addresses that are never blocked ──────────────────────────────────────────
def allowlist() -> list:
    """RESPONSE_ALLOWLIST: comma-separated addresses or CIDRs. A typo disables enforcement."""
    try:
        return [ipaddress.ip_network(part.strip(), strict=False)
                for part in os.getenv("RESPONSE_ALLOWLIST", "").split(",") if part.strip()]
    except ValueError as e:
        raise ProviderUnavailable(f"RESPONSE_ALLOWLIST is invalid: {e}") from None


def _is_own_address(ip) -> bool:
    """Only an address of this host can be bound."""
    family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False


def gateways(route4="/proc/net/route", route6="/proc/net/ipv6_route") -> set:
    """Next hops in the Linux routing tables."""
    found = set()
    with open(route4) as f:
        for line in f.readlines()[1:]:
            hop = int(line.split()[2], 16)
            found.add(ipaddress.IPv4Address(hop.to_bytes(4, sys.byteorder)))
    if os.path.exists(route6):  # absent when IPv6 is disabled
        with open(route6) as f:
            found.update(ipaddress.IPv6Address(int(line.split()[4], 16)) for line in f)
    return {ip for ip in found if int(ip)}


def check_not_protected(ip, gateway_addresses=()) -> None:
    reason = None
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        reason = "a loopback, unspecified or link-local address"
    elif ip.is_multicast or (ip.version == 4 and ip.is_reserved):
        reason = "a multicast or reserved address"
    elif ip in gateway_addresses:
        reason = "a gateway of this host"
    elif any(ip in net for net in allowlist()):
        reason = "in RESPONSE_ALLOWLIST"
    elif _is_own_address(ip):
        reason = "an address of this host"
    if reason:
        raise ProtectedTarget(f"Refused: {ip} is {reason}")


# ── Providers ─────────────────────────────────────────────────────────────────
class EnforcementProvider(Protocol):
    """Each method raises ProviderFailed unless the firewall confirmed the change."""

    def protected(self) -> set: ...
    async def block(self, ip, ttl_s: int) -> None: ...
    async def unblock(self, ip) -> None: ...


class NftablesProvider:
    """
    Linux nftables. Blocked addresses live in two sets in their own `inet phantomflow`
    table, so other rules are never touched. The kernel removes each entry when its
    timeout ends, even if PhantomFlow is not running.
    """

    TIMEOUT_S = 10
    # One transaction: creates what is missing, rebuilds the rules, keeps the set entries.
    SETUP = "\n".join(
        ["add table inet phantomflow",
         "add set inet phantomflow blocked4 { type ipv4_addr; flags timeout; }",
         "add set inet phantomflow blocked6 { type ipv6_addr; flags timeout; }"]
        + [line for hook in ("input", "forward", "output") for line in (
            f"add chain inet phantomflow {hook} {{ type filter hook {hook} priority -10; policy accept; }}",
            f"flush chain inet phantomflow {hook}",
            *(f"add rule inet phantomflow {hook} {family} {side} @{name} counter drop"
              for family, name in (("ip", "blocked4"), ("ip6", "blocked6")) for side in ("saddr", "daddr")),
        )]) + "\n"

    def __init__(self):
        if not sys.platform.startswith("linux"):
            raise ProviderUnavailable("The nftables provider needs Linux")
        self.nft = shutil.which("nft", path=os.defpath + ":/usr/sbin:/sbin")
        if not self.nft:
            raise ProviderUnavailable("The nft command is not installed")

    def protected(self) -> set:
        return gateways()

    async def _nft(self, *args: str, script: str = "") -> tuple:
        # An argument list and stdin: no shell is involved.
        proc = await asyncio.create_subprocess_exec(
            self.nft, *args, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(script.encode()), self.TIMEOUT_S)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise ProviderFailed("nft timed out") from None
        return proc.returncode, out.decode(errors="replace").strip()[:500]

    @staticmethod
    def _element(ip) -> str:
        return f"element inet phantomflow blocked{ip.version} {{ {ip}"

    async def block(self, ip, ttl_s: int) -> None:
        element = self._element(ip)
        # add + delete + add restarts the timeout of an address that is already blocked
        code, out = await self._nft("-f", "-", script=(
            f"{self.SETUP}add {element} }}\ndelete {element} }}\nadd {element} timeout {int(ttl_s)}s }}\n"))
        if code:
            raise ProviderFailed(f"nft rejected the block: {out}")
        code, out = await self._nft("get", "element", "inet", "phantomflow", f"blocked{ip.version}", f"{{ {ip} }}")
        if code:
            raise ProviderFailed(f"The block is missing from the firewall: {out}")

    async def unblock(self, ip) -> None:
        element = self._element(ip)
        # add first, so that an entry that already expired is not an error
        code, out = await self._nft("-f", "-", script=f"{self.SETUP}add {element} }}\ndelete {element} }}\n")
        if code:
            raise ProviderFailed(f"nft rejected the unblock: {out}")


PROVIDERS = {"nftables": NftablesProvider}


def get_provider() -> EnforcementProvider:
    name = os.getenv("RESPONSE_PROVIDER", "").strip().lower()
    if not name:
        raise ProviderUnavailable("Enforcement is off: RESPONSE_PROVIDER is not set. Nothing was blocked")
    if name not in PROVIDERS:
        raise ProviderUnavailable(f"Unknown RESPONSE_PROVIDER: {name}")
    return PROVIDERS[name]()


def block_ttl_s() -> int:
    raw = os.getenv("RESPONSE_BLOCK_TTL_S", "86400")
    if not raw.isdecimal() or not 1 <= int(raw) <= 30 * 86400:
        raise ProviderUnavailable("RESPONSE_BLOCK_TTL_S must be between 1 and 2592000 seconds")
    return int(raw)


# ── Queue, approve, undo ──────────────────────────────────────────────────────
class ActiveResponseEngine:
    def __init__(self, db_layer):
        self.db = db_layer

    async def queue_action(self, alert_id: str, action: str, target: str) -> str:
        """Queue an action for approval. The same target is not queued twice. Returns the clean target."""
        target = parse_target(action, target)
        ip, domain = (None, target) if action == SINKHOLE_DOMAIN else (target, None)
        async with self.db.transaction() as conn:
            await conn.execute("""
                INSERT INTO response_audit (alert_id, action, target_ip, target_domain, status, expires_at)
                SELECT $1::uuid, $2::varchar, $3::inet, $4::text, 'pending', NOW() + INTERVAL '24 hours'
                WHERE NOT EXISTS (
                    SELECT 1 FROM response_audit
                    WHERE action = $2::varchar AND status = 'pending' AND expires_at > NOW()
                      AND target_ip IS NOT DISTINCT FROM $3::inet
                      AND target_domain IS NOT DISTINCT FROM $4::text)
            """, alert_id, action, ip, domain)
        return target

    async def _audit_row(self, conn, audit_id):
        row = await conn.fetchrow(
            "SELECT *, expires_at <= NOW() AS is_expired FROM response_audit WHERE audit_id = $1::uuid FOR UPDATE",
            audit_id)
        if not row:
            raise ActionNotFound("Response action not found")
        return row

    async def approve(self, audit_id: str, analyst: str) -> str:
        """Record the approval, apply the block, then record what the firewall confirmed."""
        provider, ttl = get_provider(), block_ttl_s()
        # The approval is committed first: if this process dies, the log still shows who approved it.
        async with self.db.transaction() as conn:
            row = await self._audit_row(conn, audit_id)
            if row["status"] != "pending" or row["approved_by"] or row["is_expired"]:
                raise ActionConflict("This action is no longer waiting for approval")
            if row["action"] != BLOCK_IP:
                raise ProviderUnavailable(f"No enforcement provider supports {row['action']}. Nothing was changed")
            await conn.execute("UPDATE response_audit SET approved_by = $1, approved_at = NOW() WHERE audit_id = $2",
                               analyst, row["audit_id"])

        target, blocked = str(row["target_ip"]), False
        ip = parse_ip(target)
        try:
            async with self.db.transaction() as conn:
                # One change per address at a time, also across API workers
                await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", target)
                if (await self._audit_row(conn, audit_id))["status"] != "pending":
                    raise ActionConflict("This action was undone while it was being approved")
                check_not_protected(ip, provider.protected())
                await provider.block(ip, ttl)
                blocked = True
                await conn.execute("""
                    UPDATE response_audit SET status = 'executed', executed_at = NOW(),
                           expires_at = NOW() + make_interval(secs => $2) WHERE audit_id = $1
                """, row["audit_id"], ttl)
        except Exception as e:
            log.error("Block of %s approved by %s failed: %s", target, analyst, e)
            if blocked:  # the audit log could not be updated, so the block must not stay
                await provider.unblock(ip)
            async with self.db.transaction() as conn:
                await conn.execute("UPDATE response_audit SET status = 'failed', error_detail = $2 "
                                   "WHERE audit_id = $1 AND status = 'pending'", row["audit_id"], str(e)[:500])
            raise
        log.warning("Blocked %s for %ss, approved by %s", target, ttl, analyst)
        return target

    async def revoke(self, audit_id: str, analyst: str) -> str:
        """Reject a pending action, or undo a block. Returns "rejected" or "unblocked"."""
        async with self.db.transaction() as conn:
            row = await self._audit_row(conn, audit_id)
            if row["status"] == "pending" and not row["approved_by"]:
                await conn.execute("""UPDATE response_audit SET status = 'revoked', revoked_by = $1, revoked_at = NOW()
                                      WHERE audit_id = $2""", analyst, row["audit_id"])
                return "rejected"
        # "pending" with an approver: the process died between approval and result, so the block may exist
        status = "expired" if row["status"] == "executed" and row["is_expired"] else row["status"]
        if status not in ("executed", "pending"):
            raise ActionConflict(f"Nothing to undo: this action is {status}")
        provider, target = get_provider(), str(row["target_ip"])
        async with self.db.transaction() as conn:
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext($1))", target)
            await provider.unblock(parse_ip(target))
            # The firewall holds one entry per address, so this ends every open block of it
            await conn.execute("""
                UPDATE response_audit SET status = 'revoked', revoked_by = $1, revoked_at = NOW()
                WHERE audit_id = $2 OR (status = 'executed' AND action = 'block_ip' AND target_ip = $3::inet
                                        AND expires_at > NOW())
            """, analyst, row["audit_id"], target)
        log.warning("Unblocked %s, undone by %s", target, analyst)
        return "unblocked"
