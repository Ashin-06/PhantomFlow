# api/routes/analyst.py
"""
Analyst workflow routes.
Allows Tier 1/2 analysts to label alerts, trigger suppression rules,
and escalate to Tier 3.
"""

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from typing import Literal, Optional
from uuid import UUID
from api.auth import require_role
from api.routes import suppression
from pipeline.db_layer import Database

router = APIRouter(prefix="/analyst", tags=["Analyst Workflow"])

def get_db(request: Request):
    return request.app.state.db

class AnalystReview(BaseModel):
    alert_id: UUID
    status: Literal["confirmed_tp", "false_positive", "escalated"]
    label: Optional[int] = Field(None, ge=0, le=3)   # 0=benign, 1=c2, 2=dns, 3=exfil
    notes: str


@router.post("/review")
async def submit_review(
    review: AnalystReview,
    token: dict = Depends(require_role("analyst")),
    db: Database = Depends(get_db)
):
    """Submits an analyst review. With a label, it is also kept for retraining."""
    analyst_id = token.get("sub")
    
    async with db.transaction() as conn:
        # Update alert status
        result = await conn.execute("""
            UPDATE alerts 
            SET analyst_status = $1, analyst_id = $2, analyst_notes = $3, reviewed_at = NOW()
            WHERE alert_id = $4::uuid
        """, review.status, analyst_id, review.notes, review.alert_id)
        if result == "UPDATE 0":
            raise HTTPException(status_code=404, detail="Alert not found")
        
        # Save explicit label for ML retraining (Active Learning loop)
        if review.label is not None:
            alert = await conn.fetchrow("SELECT flow_id FROM alerts WHERE alert_id = $1::uuid", review.alert_id)
            if alert:
                await conn.execute("""
                    INSERT INTO analyst_reviews (alert_id, flow_id, analyst_id, analyst_label, analyst_notes)
                    VALUES ($1::uuid, $2::uuid, $3, $4, $5)
                """, review.alert_id, alert["flow_id"], analyst_id, review.label, review.notes)
                
    return {"status": "success", "msg": "Review submitted"}


@router.post("/suppress")
async def create_suppression_rule(rule: suppression.SuppressionRuleCreate, request: Request,
                                  token: dict = Depends(require_role("tier3"))):
    """Same as POST /api/suppression, for tier3 only."""
    created = await suppression.create_suppression_rule(rule, request, token)
    return {"status": "success", "rule_id": created.rule_id}


@router.get("/metrics/false_positives")
async def get_fp_metrics(token: dict = Depends(require_role("admin")), db: Database = Depends(get_db)):
    """Admin endpoint to see FP rates by threat type."""
    async with db.transaction() as conn:
        rows = await conn.fetch("""
            SELECT threat_type, 
                   COUNT(*) as total_alerts,
                   SUM(CASE WHEN analyst_status = 'false_positive' THEN 1 ELSE 0 END) as fp_count
            FROM alerts
            WHERE reviewed_at > NOW() - INTERVAL '30 days'
            GROUP BY threat_type
        """)
    
    results = []
    for r in rows:
        fp_rate = (r["fp_count"] / r["total_alerts"]) * 100 if r["total_alerts"] > 0 else 0
        results.append({
            "threat_type": r["threat_type"],
            "total_alerts": r["total_alerts"],
            "false_positives": r["fp_count"],
            "fp_rate_pct": round(fp_rate, 2)
        })
        
    return {"metrics": results}
