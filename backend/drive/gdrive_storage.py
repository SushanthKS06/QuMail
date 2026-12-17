"""
Google Drive Encrypted Storage Adapter for QuDrive.

Stores ONLY quantum-encrypted chunks (.qbin) and wrapped OTP envelopes (.qotp.enc)
inside a dedicated `QuDrive Quantum Vault` folder in the user's Google Drive.
Google Drive never sees plaintext filenames or plaintext contents.
"""

import json
import logging
from typing import Any, Dict, Optional

import httpx

logger = logging.getLogger(__name__)

GDRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
GDRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
VAULT_FOLDER_NAME = "QuDrive Quantum Vault"
DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file"


class GoogleDriveError(Exception):
    """Base error for Google Drive storage operations."""


class GoogleDriveScopeError(GoogleDriveError):
    """Raised when the connected Google token does not yet include drive.file scope."""


async def check_drive_scope(access_token: str) -> bool:
    """Verify via Google tokeninfo whether the active OAuth token includes drive.file scope."""
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                "https://oauth2.googleapis.com/tokeninfo",
                params={"access_token": access_token},
            )
            if resp.status_code != 200:
                return False
            scopes = resp.json().get("scope", "")
            return DRIVE_FILE_SCOPE in scopes or "https://www.googleapis.com/auth/drive" in scopes
    except Exception as exc:
        logger.warning("Failed to inspect Google token scopes: %s", exc)
        return False


async def ensure_vault_folder(access_token: str) -> str:
    """Find or create the `QuDrive Quantum Vault` folder in Google Drive root."""
    headers = {"Authorization": f"Bearer {access_token}"}
    query = (
        f"name = '{VAULT_FOLDER_NAME}' and "
        "mimeType = 'application/vnd.google-apps.folder' and trashed = false"
    )

    async with httpx.AsyncClient(timeout=15.0) as client:
        search_resp = await client.get(
            f"{GDRIVE_API_BASE}/files",
            headers=headers,
            params={"q": query, "fields": "files(id, name)", "spaces": "drive"},
        )
        if search_resp.status_code == 403:
            raise GoogleDriveScopeError(
                "Google Drive permission is missing on your current sign-in. "
                "Please re-authorize Gmail to grant Google Drive access."
            )
        if search_resp.status_code != 200:
            raise GoogleDriveError(f"Google Drive folder lookup failed: {search_resp.text}")

        files = search_resp.json().get("files", [])
        if files:
            return files[0]["id"]

        create_resp = await client.post(
            f"{GDRIVE_API_BASE}/files",
            headers={**headers, "Content-Type": "application/json"},
            json={
                "name": VAULT_FOLDER_NAME,
                "mimeType": "application/vnd.google-apps.folder",
            },
            params={"fields": "id"},
        )
        if create_resp.status_code == 403:
            raise GoogleDriveScopeError(
                "Google Drive permission is missing. Please re-authorize Gmail to grant Google Drive access."
            )
        if create_resp.status_code not in (200, 201):
            raise GoogleDriveError(f"Failed to create Google Drive vault folder: {create_resp.text}")
        return create_resp.json()["id"]


async def upload_encrypted_blob(
    access_token: str,
    blob_name: str,
    data: bytes,
    parent_folder_id: str,
) -> str:
    """Upload an opaque quantum-encrypted binary blob to Google Drive via multipart upload."""
    boundary = "qudrive_quantum_boundary_7f9a"
    metadata = json.dumps({
        "name": blob_name,
        "parents": [parent_folder_id],
        "mimeType": "application/octet-stream",
    })

    body = (
        f"--{boundary}\r\n"
        "Content-Type: application/json; charset=UTF-8\r\n\r\n"
        f"{metadata}\r\n"
        f"--{boundary}\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + data + f"\r\n--{boundary}--\r\n".encode("utf-8")

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": f"multipart/related; boundary={boundary}",
    }

    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(
            f"{GDRIVE_UPLOAD_BASE}/files?uploadType=multipart&fields=id",
            headers=headers,
            content=body,
        )
        if resp.status_code == 403:
            raise GoogleDriveScopeError(
                "Google Drive permission missing. Re-authorize Gmail to grant Google Drive access."
            )
        if resp.status_code not in (200, 201):
            raise GoogleDriveError(f"Google Drive upload failed ({resp.status_code}): {resp.text}")
        return resp.json()["id"]


async def download_encrypted_blob(access_token: str, gdrive_file_id: str) -> bytes:
    """Download a quantum-encrypted binary blob from Google Drive."""
    headers = {"Authorization": f"Bearer {access_token}"}
    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.get(
            f"{GDRIVE_API_BASE}/files/{gdrive_file_id}",
            headers=headers,
            params={"alt": "media"},
        )
        if resp.status_code == 403:
            raise GoogleDriveScopeError("Google Drive permission missing for download.")
        if resp.status_code == 404:
            raise GoogleDriveError(f"Encrypted blob {gdrive_file_id} not found in Google Drive.")
        if resp.status_code != 200:
            raise GoogleDriveError(f"Google Drive download failed ({resp.status_code}): {resp.text}")
        return resp.content


async def delete_encrypted_blob(access_token: str, gdrive_file_id: str) -> None:
    """Permanently delete a quantum-encrypted blob from Google Drive."""
    headers = {"Authorization": f"Bearer {access_token}"}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.delete(
            f"{GDRIVE_API_BASE}/files/{gdrive_file_id}",
            headers=headers,
        )
        if resp.status_code not in (200, 204, 404):
            logger.warning("Google Drive delete failed for %s: %s", gdrive_file_id, resp.text)


async def get_google_drive_connection() -> Dict[str, Any]:
    """Return active Google Drive connection & scope readiness for the primary Gmail account."""
    from email_service.oauth2 import get_valid_token
    from storage.database import get_stored_accounts

    accounts = await get_stored_accounts()
    gmail_accounts = [a for a in accounts if a.get("provider") == "gmail"]
    if not gmail_accounts:
        return {
            "gmail_connected": False,
            "gdrive_authorized": False,
            "email": None,
            "folder_name": VAULT_FOLDER_NAME,
            "needs_reauth": False,
        }

    email_addr = gmail_accounts[0]["email"]
    try:
        token = await get_valid_token(email_addr)
        has_scope = await check_drive_scope(token)
        folder_id: Optional[str] = None
        if has_scope:
            try:
                folder_id = await ensure_vault_folder(token)
            except Exception as exc:
                logger.warning("Folder ensure check failed: %s", exc)
        return {
            "gmail_connected": True,
            "gdrive_authorized": has_scope,
            "email": email_addr,
            "folder_name": VAULT_FOLDER_NAME,
            "folder_id": folder_id,
            "needs_reauth": not has_scope,
        }
    except Exception as exc:
        logger.warning("Google Drive status check failed for %s: %s", email_addr, exc)
        return {
            "gmail_connected": True,
            "gdrive_authorized": False,
            "email": email_addr,
            "folder_name": VAULT_FOLDER_NAME,
            "folder_id": None,
            "needs_reauth": True,
        }

