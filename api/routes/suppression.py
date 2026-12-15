# api/routes/suppression.py
"""
Suppression Rules API router.
Allows analysts to view, create, toggle, and delete alert suppression rules.
"""
from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel, Field, model_validator
import asyncpg
from typing import Optional, List
from uuid import UUID
from datetime import datetime
import ipaddress
import re
from api.auth import get_current_user
from api.models import ThreatType

router = APIRouter(prefix="/api/suppression", tags=["suppression"])

class SuppressionRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: Optional[str] = None
    src_ip_cidr: Optional[str] = None
    dst_ip_cidr: Optional[str] = None
    dst_port: Optional[int] = Field(None, ge=1, le=65535)
    sni_pattern: Optional[str] = Field(None, max_length=500)
    threat_type: Optional[ThreatType] = None
    expires_at: Optional[datetime] = None
    justification: str = Field(min_length=1)
    ticket_reference: Optional[str] = Field(None, max_length=50)

    @model_validator(mode="after")
    def check_rule(self):
        if not (clean_cidr(self.src_ip_cidr) or clean_cidr(self.dst_ip_cidr)
                or self.dst_port or self.sni_pattern or self.threat_type):
            raise ValueError("Give at least one condition: an empty rule would hide every alert")
        if self.sni_pattern:
            try:
                re.compile(self.sni_pattern)
            except re.error as e:
                raise ValueError(f"sni_pattern is not a valid regular expression: {e}")
        return self

class SuppressionRuleResponse(BaseModel):
    rule_id: str
    name: str
    description: Optional[str] = None
    src_ip_cidr: Optional[str] = None
    dst_ip_cidr: Optional[str] = None
    dst_port: Optional[int] = None
    sni_pattern: Optional[str] = None
    threat_type: Optional[str] = None
    created_by: str
    created_at: datetime
    expires_at: Optional[datetime] = None
    is_active: bool
    justification: str
    ticket_reference: Optional[str] = None

def clean_cidr(ip_str: Optional[str]) -> Optional[str]:
    if not ip_str or ip_str.strip() == "":
        return None
    ip_str = ip_str.strip()
    try:
        if '/' not in ip_str:
            ip = ipaddress.ip_address(ip_str)
            return f"{ip_str}/32" if ip.version == 4 else f"{ip_str}/128"
        # Validate CIDR
        return str(ipaddress.ip_network(ip_str, strict=False))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid IP or CIDR block: {e}")

@router.get("", response_model=List[SuppressionRuleResponse])
async def list_suppression_rules(request: Request):
    """List all suppression rules from PostgreSQL."""
    db = request.app.state.db
    async with db.pool.acquire() as conn:
        rows = await conn.fetch("SELECT * FROM suppression_rules ORDER BY created_at DESC")
    
    rules = []
    for r in rows:
        d = dict(r)
        # Convert objects to standard python types if necessary
        rules.append(SuppressionRuleResponse(
            rule_id=str(d["rule_id"]),
            name=d["name"],
            description=d.get("description"),
            src_ip_cidr=str(d["src_ip_cidr"]) if d.get("src_ip_cidr") else None,
            dst_ip_cidr=str(d["dst_ip_cidr"]) if d.get("dst_ip_cidr") else None,
            dst_port=d.get("dst_port"),
            sni_pattern=d.get("sni_pattern"),
            threat_type=d.get("threat_type"),
            created_by=d["created_by"],
            created_at=d["created_at"],
            expires_at=d.get("expires_at"),
            is_active=d["is_active"],
            justification=d["justification"],
            ticket_reference=d.get("ticket_reference")
        ))
    return rules

@router.post("", response_model=SuppressionRuleResponse)
async def create_suppression_rule(body: SuppressionRuleCreate, request: Request, user: dict = Depends(get_current_user)):
    """Create a new suppression rule."""
    db = request.app.state.db
    redis_client = getattr(request.app.state, "redis", None)
    
    src_cidr = clean_cidr(body.src_ip_cidr)
    dst_cidr = clean_cidr(body.dst_ip_cidr)
    threat_type = body.threat_type.value if body.threat_type else None
    created_by = user.get("sub", "analyst")
    
    # One transaction: a pattern PostgreSQL refuses must not leave the rule behind
    try:
        async with db.transaction() as conn:
            row = await conn.fetchrow("""
                INSERT INTO suppression_rules (
                    name, description, src_ip_cidr, dst_ip_cidr, dst_port,
                    sni_pattern, threat_type, expires_at, created_by,
                    justification, ticket_reference, is_active
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, TRUE)
                RETURNING *
            """,
                body.name,
                body.description,
                src_cidr,
                dst_cidr,
                body.dst_port,
                body.sni_pattern,
                threat_type,
                body.expires_at,
                created_by,
                body.justification,
                body.ticket_reference
            )
        
            # Retroactively suppress any matching unreviewed alerts
            await conn.execute("""
                UPDATE alerts a
                SET analyst_status = 'suppressed', reviewed_at = NOW(),
                    analyst_notes = $1
                FROM flows f
                WHERE a.flow_id = f.flow_id
                  AND a.analyst_status = 'unreviewed'
                  AND ($2::cidr IS NULL OR f.src_ip <<= $2::cidr)
                  AND ($3::cidr IS NULL OR f.dst_ip <<= $3::cidr)
                  AND ($4::integer IS NULL OR f.dst_port = $4::integer)
                  AND ($5::text IS NULL OR f.sni ~ $5::text)
                  AND ($6::text IS NULL OR a.threat_type = $6::text)
            """,
                f"Auto-suppressed by rule: {body.name}",
                src_cidr,
                dst_cidr,
                body.dst_port,
                body.sni_pattern,
                threat_type
            )
    except asyncpg.InvalidRegularExpressionError as e:
        raise HTTPException(status_code=422, detail=f"PostgreSQL refused sni_pattern: {e}")

    # Broadcast to Redis to reload rules in running orchestrators
    if redis_client:
        try:
            redis_client.publish("suppression:reload", "reload")
        except Exception:
            pass

    d = dict(row)
    return SuppressionRuleResponse(
        rule_id=str(d["rule_id"]),
        name=d["name"],
        description=d.get("description"),
        src_ip_cidr=str(d["src_ip_cidr"]) if d.get("src_ip_cidr") else None,
        dst_ip_cidr=str(d["dst_ip_cidr"]) if d.get("dst_ip_cidr") else None,
        dst_port=d.get("dst_port"),
        sni_pattern=d.get("sni_pattern"),
        threat_type=d.get("threat_type"),
        created_by=d["created_by"],
        created_at=d["created_at"],
        expires_at=d.get("expires_at"),
        is_active=d["is_active"],
        justification=d["justification"],
        ticket_reference=d.get("ticket_reference")
    )

@router.patch("/{rule_id}/toggle", response_model=SuppressionRuleResponse)
async def toggle_suppression_rule(rule_id: UUID, request: Request, user: dict = Depends(get_current_user)):
    """Toggle a suppression rule active/inactive."""
    db = request.app.state.db
    redis_client = getattr(request.app.state, "redis", None)
    
    async with db.pool.acquire() as conn:
        # Check rule exists
        exists = await conn.fetchval("SELECT 1 FROM suppression_rules WHERE rule_id = $1::uuid", rule_id)
        if not exists:
            raise HTTPException(status_code=404, detail="Rule not found")
        
        row = await conn.fetchrow("""
            UPDATE suppression_rules 
            SET is_active = NOT is_active 
            WHERE rule_id = $1::uuid
            RETURNING *
        """, rule_id)
        
    if redis_client:
        try:
            redis_client.publish("suppression:reload", "reload")
        except Exception:
            pass

    d = dict(row)
    return SuppressionRuleResponse(
        rule_id=str(d["rule_id"]),
        name=d["name"],
        description=d.get("description"),
        src_ip_cidr=str(d["src_ip_cidr"]) if d.get("src_ip_cidr") else None,
        dst_ip_cidr=str(d["dst_ip_cidr"]) if d.get("dst_ip_cidr") else None,
        dst_port=d.get("dst_port"),
        sni_pattern=d.get("sni_pattern"),
        threat_type=d.get("threat_type"),
        created_by=d["created_by"],
        created_at=d["created_at"],
        expires_at=d.get("expires_at"),
        is_active=d["is_active"],
        justification=d["justification"],
        ticket_reference=d.get("ticket_reference")
    )

@router.delete("/{rule_id}")
async def delete_suppression_rule(rule_id: UUID, request: Request, user: dict = Depends(get_current_user)):
    """Delete a suppression rule."""
    db = request.app.state.db
    redis_client = getattr(request.app.state, "redis", None)
    
    async with db.pool.acquire() as conn:
        exists = await conn.fetchval("SELECT 1 FROM suppression_rules WHERE rule_id = $1::uuid", rule_id)
        if not exists:
            raise HTTPException(status_code=404, detail="Rule not found")
        
        await conn.execute("DELETE FROM suppression_rules WHERE rule_id = $1::uuid", rule_id)
        
    if redis_client:
        try:
            redis_client.publish("suppression:reload", "reload")
        except Exception:
            pass

    return {"status": "success", "message": f"Rule {rule_id} successfully deleted"}
