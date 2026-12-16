"""
QuDrive API Routes: Quantum-Secure Cloud Storage integrated with QuMail.
"""

import logging
from typing import List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from api.dependencies import TokenDep
from crypto_engine import decrypt_attachment
from drive.vault import (
    DriveAccessError,
    DriveError,
    DriveIntegrityError,
    DriveNotFoundError,
    qudrive_vault,
)
from email_service import get_attachment_content, get_email_by_id

logger = logging.getLogger(__name__)
router = APIRouter()


class FolderCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    parent_id: Optional[str] = None


class FolderRenameRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)


class FileUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, max_length=255)
    folder_id: Optional[str] = None
    move_to_root: bool = False


class ShareCreateRequest(BaseModel):
    recipient_email: Optional[str] = None
    expires_in_hours: Optional[int] = Field(default=72, ge=1, le=8760)
    max_downloads: Optional[int] = Field(default=None, ge=1, le=1000)
    access_code: Optional[str] = Field(default=None, max_length=128)


class SaveAttachmentRequest(BaseModel):
    message_id: str
    attachment_id: str
    folder_id: Optional[str] = None
    security_level: int = Field(default=3, ge=1, le=3)


def _handle_drive_error(exc: Exception) -> HTTPException:
    if isinstance(exc, DriveNotFoundError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, DriveAccessError):
        return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if isinstance(exc, DriveIntegrityError):
        return HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))
    if isinstance(exc, DriveError):
        return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))


@router.get("/stats")
async def get_drive_stats(token: TokenDep):
    return await qudrive_vault.get_storage_stats(owner_email=token)


@router.get("/google-status")
async def get_google_drive_status(token: TokenDep):
    from drive.gdrive_storage import get_google_drive_connection
    return await get_google_drive_connection()


@router.get("/folders")
async def list_folders(
    token: TokenDep,
    parent_id: Optional[str] = Query(default=None),
    all_folders: bool = Query(default=False),
):
    if all_folders:
        folders = await qudrive_vault.list_all_folders(owner_email=token)
    else:
        folders = await qudrive_vault.list_folders(owner_email=token, parent_id=parent_id)
    return {"folders": folders}


@router.post("/folders", status_code=status.HTTP_201_CREATED)
async def create_folder(token: TokenDep, request: FolderCreateRequest):
    try:
        return await qudrive_vault.create_folder(
            name=request.name,
            owner_email=token,
            parent_id=request.parent_id,
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.patch("/folders/{folder_id}")
async def rename_folder(token: TokenDep, folder_id: str, request: FolderRenameRequest):
    try:
        return await qudrive_vault.rename_folder(
            folder_id=folder_id,
            new_name=request.name,
            owner_email=token,
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.delete("/folders/{folder_id}")
async def delete_folder(token: TokenDep, folder_id: str):
    try:
        await qudrive_vault.delete_folder(folder_id=folder_id, owner_email=token)
        return {"success": True, "folder_id": folder_id}
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.get("/files")
async def list_files(
    token: TokenDep,
    folder_id: Optional[str] = Query(default=None),
    trashed: bool = Query(default=False),
    search: Optional[str] = Query(default=None),
):
    files = await qudrive_vault.list_files(
        owner_email=token,
        folder_id=folder_id,
        trashed=trashed,
        search=search,
    )
    return {"files": files}


@router.post("/files/upload", status_code=status.HTTP_201_CREATED)
async def upload_file(
    token: TokenDep,
    file: UploadFile = File(...),
    security_level: int = Form(default=3),
    folder_id: Optional[str] = Form(default=None),
):
    try:
        content = await file.read()
        return await qudrive_vault.upload_file(
            filename=file.filename or "untitled.bin",
            data=content,
            owner_email=token,
            security_level=security_level,
            folder_id=folder_id or None,
            mime_type=file.content_type,
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.get("/files/{file_id}")
async def get_file_detail(token: TokenDep, file_id: str):
    try:
        return await qudrive_vault.get_file_metadata(file_id=file_id, owner_email=token)
    except Exception as exc:
        raise _handle_drive_error(exc)


def _safe_disposition_filename(filename: str) -> str:
    return filename.replace('"', "_").replace("\r", "").replace("\n", "")


@router.get("/files/{file_id}/download")
async def download_file(token: TokenDep, file_id: str):
    try:
        result = await qudrive_vault.download_file(file_id=file_id, owner_email=token)
        safe_name = _safe_disposition_filename(result["filename"])
        return Response(
            content=result["content"],
            media_type=result["mime_type"],
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-QuDrive-Integrity": "verified" if result["integrity_verified"] else "failed",
                "X-QuDrive-PQC-Signature": "valid" if result["pqc_signature_valid"] else "invalid",
                "X-QuDrive-SHA256": result["plaintext_hash"],
            },
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.get("/files/{file_id}/verify")
async def verify_file(token: TokenDep, file_id: str):
    try:
        return await qudrive_vault.verify_file(file_id=file_id, owner_email=token)
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.patch("/files/{file_id}")
async def update_file(token: TokenDep, file_id: str, request: FileUpdateRequest):
    try:
        return await qudrive_vault.update_file(
            file_id=file_id,
            owner_email=token,
            new_name=request.name,
            folder_id=request.folder_id,
            move_to_root=request.move_to_root,
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.delete("/files/{file_id}")
async def delete_file(
    token: TokenDep,
    file_id: str,
    permanent: bool = Query(default=False),
):
    try:
        if permanent:
            await qudrive_vault.delete_file_permanently(file_id=file_id, owner_email=token)
        else:
            await qudrive_vault.trash_file(file_id=file_id, owner_email=token)
        return {"success": True, "file_id": file_id, "permanent": permanent}
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.post("/files/{file_id}/restore")
async def restore_file(token: TokenDep, file_id: str):
    try:
        return await qudrive_vault.restore_file(file_id=file_id, owner_email=token)
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.post("/files/{file_id}/share", status_code=status.HTTP_201_CREATED)
async def create_share(token: TokenDep, file_id: str, request: ShareCreateRequest):
    try:
        return await qudrive_vault.create_share(
            file_id=file_id,
            owner_email=token,
            recipient_email=request.recipient_email,
            expires_in_hours=request.expires_in_hours,
            max_downloads=request.max_downloads,
            access_code=request.access_code or None,
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.get("/shares")
async def list_shares(token: TokenDep, file_id: Optional[str] = Query(default=None)):
    shares = await qudrive_vault.list_shares(owner_email=token, file_id=file_id)
    return {"shares": shares}


@router.delete("/shares/{share_id}")
async def revoke_share(token: TokenDep, share_id: str):
    try:
        await qudrive_vault.revoke_share(share_id=share_id, owner_email=token)
        return {"success": True, "share_id": share_id}
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.get("/shares/{share_token}/download")
async def download_shared_file(
    share_token: str,
    access_code: Optional[str] = Query(default=None),
):
    try:
        result = await qudrive_vault.access_shared_file(
            share_token=share_token,
            access_code=access_code,
        )
        safe_name = _safe_disposition_filename(result["filename"])
        return Response(
            content=result["content"],
            media_type=result["mime_type"],
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-QuDrive-Integrity": "verified",
                "X-QuDrive-SHA256": result["plaintext_hash"],
            },
        )
    except Exception as exc:
        raise _handle_drive_error(exc)


@router.post("/from-email-attachment", status_code=status.HTTP_201_CREATED)
async def save_email_attachment_to_drive(token: TokenDep, request: SaveAttachmentRequest):
    """Tandem QuMail -> QuDrive: decrypt an email attachment and archive it quantum-encrypted in QuDrive."""
    email_data = await get_email_by_id(request.message_id)
    if not email_data:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")

    attachment = await get_attachment_content(request.message_id, request.attachment_id)
    if not attachment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found")

    content = attachment["content"]
    if email_data.get("encrypted") and email_data.get("security_level", 4) < 4:
        content = await decrypt_attachment(
            content,
            email_data.get("key_id"),
            email_data.get("security_level"),
        )

    try:
        return await qudrive_vault.upload_file(
            filename=attachment.get("filename", "email_attachment.bin"),
            data=content,
            owner_email=token,
            security_level=request.security_level,
            folder_id=request.folder_id,
            mime_type=attachment.get("content_type"),
            source_email_id=request.message_id,
        )
    except Exception as exc:
        raise _handle_drive_error(exc)

