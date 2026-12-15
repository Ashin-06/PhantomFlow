# api/routes/response.py
"""
Active Response API routes.
Any analyst can queue an action. A tier3 analyst approves, rejects or undoes it.
"""
import logging
from typing import Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from api.auth import get_current_user, require_role
from pipeline import active_response as ar

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/response", tags=["response"])

STATUS_CODES = {
    ar.InvalidTarget: 422,
    ar.ProtectedTarget: 409,
    ar.ActionConflict: 409,
    ar.ActionNotFound: 404,
    ar.ProviderUnavailable: 501,
    ar.ProviderFailed: 502,
}


class RespondRequest(BaseModel):
    action: Literal["block_ip", "sinkhole_domain", "isolate_host"]
    target: Optional[str] = None  # default: the suspect address, or the SNI or DNS name for a sinkhole
    auto_execute: Literal[False] = False  # approval is always a separate step


class RespondResponse(BaseModel):
    alert_id: str
    action: str
    target: str
    status: str
    message: str


def http_error(e: ar.ResponseError) -> HTTPException:
    return HTTPException(STATUS_CODES[type(e)], str(e))


@router.post("/{alert_id}", response_model=RespondResponse)
async def queue_response(alert_id: UUID, body: RespondRequest, request: Request,
                         user: dict = Depends(get_current_user)):
    """Queue a response action for an alert. Nothing is changed until a tier3 analyst approves it."""
    db = request.app.state.db
    async with db.pool.acquire() as conn:
        alert = await conn.fetchrow("""
            SELECT a.threat_type, host(f.src_ip) AS src, host(f.dst_ip) AS dst, f.sni, f.dns_query
            FROM alerts a LEFT JOIN flows f ON a.flow_id = f.flow_id
            WHERE a.alert_id = $1
        """, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    target = body.target
    if not target and body.action == ar.SINKHOLE_DOMAIN:
        target = alert["sni"] or alert["dns_query"]
    elif not target:
        target = ar.suspect_address(alert["threat_type"], alert["src"], alert["dst"])
    if not target:
        raise HTTPException(422, "This alert has no domain name; give a target")

    try:
        target = await ar.ActiveResponseEngine(db).queue_action(alert_id, body.action, target)
    except ar.ResponseError as e:
        raise http_error(e)
    async with db.pool.acquire() as conn:
        await conn.execute("""
            UPDATE alerts SET analyst_status = 'confirmed_tp', analyst_id = $2, reviewed_at = NOW()
            WHERE alert_id = $1
        """, alert_id, user["sub"])

    return RespondResponse(
        alert_id=str(alert_id), action=body.action, target=target, status="pending",
        message=f"Action '{body.action}' queued for review; no network change has been made (target: {target})")


@router.get("/queue")
async def list_response_queue(request: Request):
    """List the latest response actions. Entries whose time has passed show as expired."""
    async with request.app.state.db.pool.acquire() as conn:
        rows = await conn.fetch("""
            SELECT audit_id, alert_id, action, COALESCE(host(target_ip), target_domain) AS target_ip,
                   approved_by, revoked_by, error_detail, created_at, approved_at, executed_at, revoked_at, expires_at,
                   CASE WHEN expires_at <= NOW() AND (status = 'executed' OR (status = 'pending' AND approved_by IS NULL))
                        THEN 'expired' ELSE status END AS status
            FROM response_audit ORDER BY created_at DESC LIMIT 100
        """)
    return [{k: v.isoformat() if hasattr(v, "isoformat") else str(v) if isinstance(v, UUID) else v
             for k, v in dict(r).items()} for r in rows]


@router.patch("/queue/{audit_id}/approve")
async def approve_action(audit_id: UUID, request: Request, user: dict = Depends(require_role("tier3"))):
    """Apply a queued block. Reports success only when the firewall confirmed it."""
    try:
        target = await ar.ActiveResponseEngine(request.app.state.db).approve(audit_id, user["sub"])
    except ar.ResponseError as e:
        raise http_error(e)
    return {"audit_id": str(audit_id), "status": "executed", "target": target}


@router.patch("/queue/{audit_id}/revoke")
async def revoke_action(audit_id: UUID, request: Request, user: dict = Depends(require_role("tier3"))):
    """Reject a pending action, or undo a block."""
    try:
        result = await ar.ActiveResponseEngine(request.app.state.db).revoke(audit_id, user["sub"])
    except ar.ResponseError as e:
        raise http_error(e)
    return {"audit_id": str(audit_id), "status": "revoked", "result": result}
