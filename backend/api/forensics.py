"""
Forensic Intelligence, GeoLocation & Threat Attribution API Routes (SIH PS 26106).
"""

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, File, HTTPException, Query, UploadFile, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from api.dependencies import TokenDep
from forensics.attribution import (
    add_trusted_entry,
    build_attribution_graph,
    create_case,
    generate_forensic_report,
    get_analysis_by_id,
    get_dashboard_summary,
    get_forensics_policy,
    list_analyses,
    list_cases,
    list_custody_events,
    remove_trusted_entry,
    run_forensic_analysis,
    scan_inbox_emails,
    update_case,
    update_forensics_policy,
    verify_custody_chain,
)

logger = logging.getLogger(__name__)
router = APIRouter()


class ForensicAnalyzeRequest(BaseModel):
    raw_email: Optional[str] = None
    subject: str = ""
    body: str = ""
    sender: str = ""
    raw_headers: str = ""
    html_body: Optional[str] = None
    message_id: Optional[str] = None


class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=200)
    severity: str = Field(default="high")
    campaign_id: Optional[str] = None
    summary: str = ""
    analysis_ids: List[str] = []


class CaseUpdateRequest(BaseModel):
    status: Optional[str] = None
    notes: Optional[str] = None


class PolicyUpdateRequest(BaseModel):
    retention_days: Optional[int] = None
    mask_pii_default: Optional[bool] = None
    auto_alert_threshold: Optional[float] = None
    allow_live_geo_lookup: Optional[bool] = None
    trusted_senders: Optional[List[str]] = None
    trusted_domains: Optional[List[str]] = None


class TrustedEntryRequest(BaseModel):
    entry_type: str = Field(..., pattern="^(sender|domain)$")
    value: str = Field(..., min_length=2, max_length=255)


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
async def analyze_email_forensics(token: TokenDep, request: ForensicAnalyzeRequest):
    if not any([request.raw_email, request.raw_headers, request.body, request.subject]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide raw_email (.eml) or headers/subject/body for forensic analysis",
        )
    return await run_forensic_analysis(
        raw_email=request.raw_email,
        subject=request.subject,
        body=request.body,
        sender=request.sender,
        raw_headers=request.raw_headers,
        html_body=request.html_body,
        message_id=request.message_id,
        actor=token,
        persist=True,
    )


@router.post("/analyze-eml", status_code=status.HTTP_201_CREATED)
async def analyze_uploaded_eml(token: TokenDep, file: UploadFile = File(...)):
    content = await file.read()
    raw_text = content.decode("utf-8", errors="replace")
    return await run_forensic_analysis(
        raw_email=raw_text,
        actor=token,
        persist=True,
    )


@router.post("/scan-inbox")
async def scan_connected_inbox(token: TokenDep, limit: int = Query(default=100, ge=1, le=250)):
    return await scan_inbox_emails(limit=limit, actor=token)


@router.get("/dashboard")
async def forensics_dashboard(token: TokenDep):
    return await get_dashboard_summary()


@router.get("/analyses")
async def get_analyses(
    token: TokenDep,
    limit: int = Query(default=100, ge=1, le=300),
    classification: Optional[str] = Query(default=None),
):
    items = await list_analyses(limit=limit, classification=classification)
    return {"analyses": items}


@router.get("/analyses/{analysis_id}")
async def get_analysis_detail(token: TokenDep, analysis_id: str):
    item = await get_analysis_by_id(analysis_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Forensic analysis not found")
    return item


@router.get("/graph")
async def get_attribution_graph(token: TokenDep, limit: int = Query(default=80, ge=5, le=300)):
    return await build_attribution_graph(limit=limit)


@router.get("/cases")
async def get_cases(token: TokenDep):
    return {"cases": await list_cases()}


@router.post("/cases", status_code=status.HTTP_201_CREATED)
async def post_case(token: TokenDep, request: CaseCreateRequest):
    return await create_case(
        title=request.title,
        severity=request.severity,
        campaign_id=request.campaign_id,
        summary=request.summary,
        analysis_ids=request.analysis_ids,
        actor=token,
    )


@router.patch("/cases/{case_id}")
async def patch_case(token: TokenDep, case_id: str, request: CaseUpdateRequest):
    updated = await update_case(
        case_id=case_id,
        status_val=request.status,
        notes=request.notes,
        actor=token,
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return updated


@router.get("/reports/{analysis_id}")
async def export_report(
    token: TokenDep,
    analysis_id: str,
    mask_pii: Optional[bool] = Query(default=None),
    format: str = Query(default="json"),
):
    res = await generate_forensic_report(
        analysis_id=analysis_id,
        mask_pii=mask_pii,
        report_format=format,
        actor=token,
    )
    if not res:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis not found")
    if format == "html":
        return HTMLResponse(content=res["html"])
    return res["report"]


@router.get("/custody")
async def get_custody_log(token: TokenDep, limit: int = Query(default=50, ge=1, le=200)):
    events = await list_custody_events(limit=limit)
    verification = await verify_custody_chain()
    return {"events": events, "verification": verification}


@router.get("/custody/verify")
async def verify_custody(token: TokenDep):
    return await verify_custody_chain()


@router.get("/policy")
async def get_policy(token: TokenDep):
    return await get_forensics_policy()


@router.put("/policy")
async def put_policy(token: TokenDep, request: PolicyUpdateRequest):
    return await update_forensics_policy(request.model_dump(exclude_none=True))


@router.post("/trusted")
async def post_trusted_entry(token: TokenDep, request: TrustedEntryRequest):
    return await add_trusted_entry(request.entry_type, request.value, actor=token)


@router.delete("/trusted")
async def delete_trusted_entry(
    token: TokenDep,
    entry_type: str = Query(..., pattern="^(sender|domain)$"),
    value: str = Query(..., min_length=2, max_length=255),
):
    return await remove_trusted_entry(entry_type, value)

