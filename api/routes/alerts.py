from fastapi import APIRouter, Query, HTTPException, Depends, Request
from typing import Optional, List
from api.models import PhantomFlowAlert, AlertListResponse, ThreatType, Severity
import json
from uuid import UUID
from api.auth import require_role

router = APIRouter(prefix="/api/alerts", tags=["alerts"])

def get_db(request: Request):
    return request.app.state.db

def _to_alert(r) -> PhantomFlowAlert:
    shap = r["shap_values"] or {}
    return PhantomFlowAlert(
        alert_id=str(r["alert_id"]),
        flow_id=str(r["flow_id"]),
        timestamp=r["timestamp"].timestamp(),
        threat_type=r["threat_type"],
        alert_severity=r["severity"],
        confidence=r["confidence"],
        sub_scores={k: r[k] for k in ("beacon_prob", "dns_tunnel_prob", "exfil_score")},
        src=str(r["src"]),
        dst=str(r["dst"]),
        dport=r["dport"] or 0,
        sni=r["sni"],
        explanation=r["explanation"] or "",
        shap_values=json.loads(shap) if isinstance(shap, str) else shap,
        mitre_ttps=r["mitre_ttps"] or [],
        analyst_status=r["analyst_status"] or "unreviewed",
    )


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    request: Request,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=10_000_000),
    severity: Optional[Severity] = None,
    threat_type: Optional[ThreatType] = None,
    src: Optional[str] = None,
    min_confidence: float = Query(0.0, ge=0.0, le=1.0),
    status: str = Query("unreviewed"),
):
    """List alerts with filtering from PostgreSQL (asyncpg)."""
    db = get_db(request)
    
    query_parts = ["SELECT * FROM alerts WHERE 1=1"]
    args = []
    
    if severity:
        args.append(severity.value)
        query_parts.append(f"AND severity = ${len(args)}")
    if threat_type:
        args.append(threat_type.value)
        query_parts.append(f"AND threat_type = ${len(args)}")
    if src:
        args.append(src)
        # Using a join with flows for src IP filtering in a real prod schema
        # For simplicity in this endpoint with the raw SQL, we assume alerts table has src. 
        # Actually in our schema.sql, 'alerts' doesn't have 'src', it references 'flow_id'.
        # Let's do a proper join
        query_parts[0] = "SELECT a.*, f.src_ip as src, f.dst_ip as dst, f.dst_port as dport, f.sni FROM alerts a JOIN flows f ON a.flow_id = f.flow_id WHERE 1=1"
        query_parts.append(f"AND f.src_ip::text LIKE '%' || ${len(args)} || '%'")
    else:
        query_parts[0] = "SELECT a.*, f.src_ip as src, f.dst_ip as dst, f.dst_port as dport, f.sni FROM alerts a JOIN flows f ON a.flow_id = f.flow_id WHERE 1=1"

    if min_confidence > 0:
        args.append(min_confidence)
        query_parts.append(f"AND a.confidence >= ${len(args)}")
        
    if status != "all":
        args.append(status)
        query_parts.append(f"AND a.analyst_status = ${len(args)}")
        
    # Get total count
    count_query = "SELECT COUNT(*) FROM alerts a JOIN flows f ON a.flow_id = f.flow_id WHERE" + " ".join(query_parts).split("WHERE")[1]
    
    # Add pagination to main query
    query_parts.append(f"ORDER BY a.timestamp DESC LIMIT {limit} OFFSET {offset}")
    full_query = " ".join(query_parts)

    async with db.pool.acquire() as conn:
        total = await conn.fetchval(count_query, *args)
        rows = await conn.fetch(full_query, *args)

    alerts = [_to_alert(r) for r in rows]

    return AlertListResponse(alerts=alerts, total=total)


@router.post("/reset", dependencies=[Depends(require_role("admin"))])
async def reset_database(request: Request):
    """Clear database and flush Redis cache (Clean Slate)."""
    db = get_db(request)
    redis_client = getattr(request.app.state, "redis", None)
    
    # 1. Truncate PostgreSQL tables
    if db and db.pool:
        try:
            async with db.pool.acquire() as conn:
                # The audit rows are the only way to undo a live block from here
                if await conn.fetchval("SELECT EXISTS (SELECT 1 FROM response_audit "
                                       "WHERE status = 'executed' AND expires_at > NOW())"):
                    raise HTTPException(status_code=409, detail="Undo the active blocks before a reset")
                await conn.execute("TRUNCATE TABLE response_audit, analyst_reviews, alerts, flows CASCADE;")
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Database truncation failed: {e}")
            
    # 2. Flush Redis
    if redis_client:
        try:
            redis_client.flushdb()
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Redis flush failed: {e}")
            
    return {"status": "success", "message": "Database and Redis reset successfully."}


@router.get("/{alert_id}", response_model=PhantomFlowAlert)
async def get_alert(request: Request, alert_id: UUID):
    """Get a specific alert by ID."""
    db = get_db(request)
    async with db.pool.acquire() as conn:
        r = await conn.fetchrow("""
            SELECT a.*, f.src_ip as src, f.dst_ip as dst, f.dst_port as dport, f.sni 
            FROM alerts a JOIN flows f ON a.flow_id = f.flow_id 
            WHERE a.alert_id = $1::uuid
        """, alert_id)
        
    if not r:
        raise HTTPException(status_code=404, detail="Alert not found")
        
    return _to_alert(r)


