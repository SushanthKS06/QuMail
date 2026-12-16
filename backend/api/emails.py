import logging
from datetime import datetime
from typing import List, Optional
from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, UploadFile, status, Form, File
from pydantic import BaseModel, EmailStr, Field

from api.dependencies import TokenDep
from crypto_engine import encrypt_email, decrypt_email
from email_service import send_email, fetch_emails, get_email_by_id
from policy_engine import validate_send_request, check_recipient_capability
from qkd_client import request_key, KeyRequestError
from utils.sanitizer import sanitize_html

logger = logging.getLogger(__name__)
router = APIRouter()


class AttachmentMeta(BaseModel):
    id: str
    filename: str
    size: int
    content_type: str


class EmailSummary(BaseModel):
    message_id: str
    from_address: str = Field(alias="from")
    to: List[str]
    subject: str
    preview: str
    received_at: datetime
    security_level: int
    has_attachments: bool
    is_read: bool
    ai_security_score: Optional[float] = 0.0
    ai_security_reasons: List[str] = []
    ai_classification: Optional[str] = "legitimate"


class EmailDetail(BaseModel):
    message_id: str
    from_address: str = Field(alias="from")
    to: List[str]
    cc: List[str] = []
    subject: str
    body: str
    html_body: Optional[str] = None
    attachments: List[AttachmentMeta] = []
    received_at: datetime
    security_level: int
    key_id: Optional[str] = None
    decryption_status: str = "success"
    ai_security_score: Optional[float] = 0.0
    ai_security_reasons: List[str] = []
    ai_classification: Optional[str] = "legitimate"
    forensic_analysis_id: Optional[str] = None
    origin_ip: Optional[str] = None
    origin_country: Optional[str] = None
    auth_summary: Optional[dict] = None


class SendEmailRequest(BaseModel):
    to: List[EmailStr]
    cc: List[EmailStr] = []
    subject: str
    body: str
    security_level: int = Field(default=2, ge=1, le=4)
    attachments: List[str] = []


class SendEmailResponse(BaseModel):
    success: bool
    message_id: Optional[str] = None
    key_id: Optional[str] = None
    security_level_used: int
    error: Optional[str] = None


class EmailListResponse(BaseModel):
    emails: List[EmailSummary]
    total: int
    has_more: bool


class DraftRequest(BaseModel):
    to: List[str] = []
    cc: List[str] = []
    subject: str = ""
    body: str = ""
    security_level: int = 2


class DraftResponse(BaseModel):
    draft_id: str
    saved_at: datetime


async def _persist_unscanned_inbox_batch(items: list, actor: str) -> None:
    try:
        from forensics.attribution import get_analysis_by_id, run_forensic_analysis
        for item in items:
            dedup_id = item.get("rfc_message_id") or item["message_id"]
            if await get_analysis_by_id(dedup_id):
                continue
            await run_forensic_analysis(
                subject=item.get("subject", ""),
                body=item.get("body", "") or item.get("preview", ""),
                sender=item.get("from", ""),
                raw_headers=item.get("raw_headers", ""),
                message_id=dedup_id,
                actor=actor,
                persist=True,
            )
    except Exception as exc:
        logger.debug("Background inbox forensic persist error: %s", exc)


@router.get("", response_model=EmailListResponse)
async def list_emails(
    token: TokenDep,
    background_tasks: BackgroundTasks,
    folder: str = Query(default="INBOX"),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=50),
    decrypt: bool = Query(default=True),
):
    try:
        offset = (page - 1) * limit
        
        emails, total = await fetch_emails(
            folder=folder,
            offset=offset,
            limit=limit,
        )

        # Load trusted allowlist & cached forensic scores in one fast query
        from extensions.ai_sentinel import ai_sentinel
        from forensics.attribution import get_forensics_policy
        from forensics.header_analyzer import analyze_headers
        from storage.database import get_db

        policy = await get_forensics_policy()
        db = await get_db()
        cur = await db.execute("SELECT message_id, classification, risk_score FROM forensic_analyses")
        cached_forensics = {r["message_id"]: r for r in await cur.fetchall() if r["message_id"]}
        unscanned_for_bg = []

        email_summaries = []
        for email in emails:
            if decrypt and email.get("encrypted"):
                try:
                    decrypted = await decrypt_email(email)
                    if decrypted.get("html_body"):
                        decrypted["html_body"] = sanitize_html(decrypted["html_body"])
                    email.update(decrypted)
                except Exception as e:
                    logger.warning("Failed to decrypt email %s: %s", email["message_id"], e)
                    email["preview"] = "[Encrypted - Unable to decrypt]"

            dedup_id = email.get("rfc_message_id") or email["message_id"]
            cached = cached_forensics.get(dedup_id)
            if cached:
                email["ai_security_score"] = cached["risk_score"]
                email["ai_classification"] = cached["classification"]
            else:
                try:
                    hdr = analyze_headers(email["raw_headers"]) if email.get("raw_headers") else {"header_risk_score": 0.0, "authentication": {}}
                    analysis = ai_sentinel.analyze_forensic(
                        subject=email.get("subject", ""),
                        body=email.get("body", "") or email.get("preview", ""),
                        sender=email.get("from", ""),
                        header_risk_score=hdr.get("header_risk_score", 0.0),
                        auth_info=hdr.get("authentication"),
                        trusted_senders=policy.get("trusted_senders", []),
                        trusted_domains=policy.get("trusted_domains", []),
                    )
                    email["ai_security_score"] = analysis["score"]
                    email["ai_security_reasons"] = analysis["reasons"]
                    email["ai_classification"] = analysis["classification"]
                    if folder.upper() == "INBOX":
                        unscanned_for_bg.append(email)
                except Exception as ai_err:
                    logger.warning(f"AI Sentinel failed for {email['message_id']}: {ai_err}")
            
            email_summaries.append(EmailSummary(
                message_id=email["message_id"],
                **{"from": email["from"]},
                to=email["to"],
                subject=email.get("subject", "(No Subject)"),
                preview=email.get("preview", "")[:200],
                received_at=email["received_at"],
                security_level=email.get("security_level", 4),
                has_attachments=len(email.get("attachments", [])) > 0,
                is_read=email.get("is_read", False),
                ai_security_score=email.get("ai_security_score", 0.0),
                ai_security_reasons=email.get("ai_security_reasons", []),
                ai_classification=email.get("ai_classification", "legitimate"),
            ))
        
        if unscanned_for_bg:
            background_tasks.add_task(_persist_unscanned_inbox_batch, unscanned_for_bg, token)

        return EmailListResponse(
            emails=email_summaries,
            total=total,
            has_more=(offset + limit) < total,
        )
        
    except Exception as e:
        logger.exception("Failed to fetch emails: %s", e)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e),
        )


@router.get("/{message_id}", response_model=EmailDetail)
async def get_email(token: TokenDep, message_id: str, folder: str = Query(default="INBOX")):
    try:
        email = await get_email_by_id(message_id, folder)
        
        if not email:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Email not found",
            )
        
        decryption_status = "success"
        if email.get("encrypted"):
            try:
                decrypted = await decrypt_email(email)
                # Sanitize HTML content after decryption
                if decrypted.get("html_body"):
                    decrypted["html_body"] = sanitize_html(decrypted["html_body"])
                email.update(decrypted)
            except Exception as e:
                logger.warning("Decryption failed for %s: %s", message_id, e)
                email["body"] = "[Encrypted - Unable to decrypt]"
                decryption_status = f"failed: {str(e)}"
        elif email.get("html_body"):
            # Sanitize unencrypted HTML too
            email["html_body"] = sanitize_html(email["html_body"])
        
        # AI Sentinel & Forensic Pipeline (Detail View)
        forensic_id = None
        origin_ip = None
        origin_country = None
        auth_summary = None
        try:
            from forensics.attribution import get_analysis_by_id, run_forensic_analysis
            dedup_id = email.get("rfc_message_id") or message_id
            forensic_res = await get_analysis_by_id(dedup_id)
            if not forensic_res:
                forensic_res = await run_forensic_analysis(
                    subject=email.get("subject", ""),
                    body=email.get("body", "") or email.get("preview", ""),
                    sender=email.get("from", ""),
                    raw_headers=email.get("raw_headers", ""),
                    html_body=email.get("html_body"),
                    attachments=email.get("attachments", []),
                    message_id=dedup_id,
                    actor=token,
                    persist=True,
                )
            email["ai_security_score"] = forensic_res["detection"]["score"]
            email["ai_security_reasons"] = forensic_res["detection"]["reasons"]
            email["ai_classification"] = forensic_res["detection"]["classification"]
            forensic_id = forensic_res["id"]
            if forensic_res.get("origin_geo"):
                origin_ip = forensic_res["origin_geo"].get("ip")
                origin_country = forensic_res["origin_geo"].get("country")
            auth_summary = forensic_res["header_analysis"]["authentication"]
        except Exception as ai_err:
            logger.warning(f"Forensic pipeline failed for {message_id}: {ai_err}")
        
        return EmailDetail(
            message_id=email["message_id"],
            **{"from": email["from"]},
            to=email["to"],
            cc=email.get("cc", []),
            subject=email.get("subject", "(No Subject)"),
            body=email.get("body", ""),
            html_body=email.get("html_body"),
            attachments=[
                AttachmentMeta(
                    id=att.get("id", str(i)),
                    filename=att["filename"],
                    size=att["size"],
                    content_type=att["content_type"],
                )
                for i, att in enumerate(email.get("attachments", []))
            ],
            received_at=email["received_at"],
            security_level=email.get("security_level", 4),
            key_id=email.get("key_id"),
            decryption_status=decryption_status,
            ai_security_score=email.get("ai_security_score", 0.0),
            ai_security_reasons=email.get("ai_security_reasons", []),
            ai_classification=email.get("ai_classification", "legitimate"),
            forensic_analysis_id=forensic_id,
            origin_ip=origin_ip,
            origin_country=origin_country,
            auth_summary=auth_summary,
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Failed to get email: %s", e)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e),
        )


from fastapi import Form, File

@router.post("/send", response_model=SendEmailResponse)
async def send_email_endpoint(
    token: TokenDep,
    background_tasks: BackgroundTasks,
    to: List[str] = Form(...),
    cc: List[str] = Form([]),
    subject: str = Form(...),
    body: str = Form(...),
    security_level: int = Form(2),
    attachments: List[UploadFile] = File(None),
    drive_file_ids: List[str] = Form([]),
):
    try:
        # FastAPI might receive list of strings as specific format depending on frontend
        # Usually Form parameters for lists might come as `to` or `to[]`. 
        # For simplicity, we assume frontend sends them correctly or we might need to parse JSON string if complex.
        # But standard FormData with same key works for simple lists in FastAPI.
        
        # If 'to' comes as a single string of comma-separated emails, split it.
        # Or if frontend appends multiple 'to' fields.
        # Let's handle list input carefully. If to is ["a,b"], split it.
        final_to = []
        for r in to:
            final_to.extend([e.strip() for e in r.split(',') if e.strip()])
            
        final_cc = []
        for r in cc:
            final_cc.extend([e.strip() for e in r.split(',') if e.strip()])

        validation = await validate_send_request(
            recipients=final_to + final_cc,
            security_level=security_level,
            body_size=len(body.encode()),
        )
        
        if not validation["valid"]:
            return SendEmailResponse(
                success=False,
                security_level_used=security_level,
                error=validation["error"],
            )
        
        actual_level = validation.get("adjusted_level", security_level)
        
        # Process attachments
        processed_attachments = []
        if attachments:
            for file in attachments:
                content = await file.read()
                processed_attachments.append({
                    "filename": file.filename,
                    "content": content,
                    "content_type": file.content_type
                })

        # Process QuDrive tandem attachments
        if drive_file_ids:
            from drive.vault import qudrive_vault
            flat_drive_ids = []
            for entry in drive_file_ids:
                flat_drive_ids.extend([fid.strip() for fid in entry.split(",") if fid.strip()])
            for fid in flat_drive_ids:
                drive_file = await qudrive_vault.download_file(file_id=fid, owner_email=token)
                processed_attachments.append({
                    "filename": drive_file["filename"],
                    "content": drive_file["content"],
                    "content_type": drive_file["mime_type"],
                })
        
        if actual_level == 4:
            encrypted_body = body
            key_id = None
            final_attachments = processed_attachments
        else:
            encrypted_result = await encrypt_email(
                body=body,
                security_level=actual_level,
                recipients=final_to,
                attachments=processed_attachments if processed_attachments else None,
            )
            encrypted_body = encrypted_result["ciphertext"]
            key_id = encrypted_result.get("key_id")
            final_attachments = encrypted_result.get("attachments", processed_attachments)
        
        message_id = await send_email(
            to=final_to,
            cc=final_cc,
            subject=subject,
            body=encrypted_body,
            security_level=actual_level,
            key_id=key_id,
            attachments=final_attachments,
        )
        
        logger.info(
            "Email sent: %s, security_level=%d, key_id=%s, attachments=%d",
            message_id, actual_level, key_id, len(processed_attachments)
        )
        
        return SendEmailResponse(
            success=True,
            message_id=message_id,
            key_id=key_id,
            security_level_used=actual_level,
        )
        
    except KeyRequestError as e:
        logger.error("Key request failed: %s", e)
        return SendEmailResponse(
            success=False,
            security_level_used=security_level,
            error=f"Insufficient key material: {e}",
        )
    except Exception as e:
        logger.exception("Failed to send email: %s", e)
        return SendEmailResponse(
            success=False,
            security_level_used=security_level,
            error=str(e),
        )


@router.post("/draft", response_model=DraftResponse)
async def save_draft(token: TokenDep, request: DraftRequest):
    from storage.database import save_email_draft
    
    draft_id = str(uuid4())
    saved_at = datetime.utcnow()
    
    await save_email_draft(
        draft_id=draft_id,
        to=request.to,
        cc=request.cc,
        subject=request.subject,
        body=request.body,
        security_level=request.security_level,
    )
    
    return DraftResponse(draft_id=draft_id, saved_at=saved_at)


@router.delete("/{message_id}")
async def delete_email(token: TokenDep, message_id: str):
    from email_service import delete_email as do_delete
    
    try:
        await do_delete(message_id)
        return {"success": True, "message_id": message_id}
    except Exception as e:
        logger.exception("Failed to delete email: %s", e)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(e),
        )


@router.get("/{message_id}/attachment/{attachment_id}")
async def get_attachment(token: TokenDep, message_id: str, attachment_id: str):
    from email_service import get_attachment_content
    from crypto_engine import decrypt_attachment
    
    try:
        email = await get_email_by_id(message_id)
        if not email:
            raise HTTPException(status_code=404, detail="Email not found")
        
        attachment = await get_attachment_content(message_id, attachment_id)
        if not attachment:
            raise HTTPException(status_code=404, detail="Attachment not found")
        
        if email.get("encrypted") and email.get("security_level", 4) < 4:
            decrypted = await decrypt_attachment(
                attachment["content"],
                email.get("key_id"),
                email.get("security_level"),
            )
            attachment["content"] = decrypted
        
        from fastapi.responses import Response
        return Response(
            content=attachment["content"],
            media_type=attachment["content_type"],
            headers={
                "Content-Disposition": f'attachment; filename="{attachment["filename"]}"'
            },
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Failed to get attachment: %s", e)
        raise HTTPException(status_code=500, detail=str(e))
