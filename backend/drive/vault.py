"""
QuDrive: Quantum-Secure Encrypted Cloud Storage Vault for QuMail.

Provides Proton Drive-style zero-knowledge encrypted file & folder management
using QuMail's quantum-secure cryptographic primitives:
  - Level 1: Quantum OTP (QKD one-time pad XOR)
  - Level 2: Quantum-Aided AES-256-GCM (QKD-seeded HKDF per-chunk keys)
  - Level 3: Post-Quantum Hybrid (Kyber-768 KEM + QKD + AES-256-GCM + Dilithium3 signatures)
"""

import base64
import hashlib
import hmac
import json
import logging
import mimetypes
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from config import settings
from drive.gdrive_storage import (
    GoogleDriveError,
    GoogleDriveScopeError,
    delete_encrypted_blob,
    download_encrypted_blob,
    ensure_vault_folder,
    upload_encrypted_blob,
)
from crypto_engine.aes_gcm import aes_decrypt, aes_encrypt
from crypto_engine.integrity import compute_hash
from crypto_engine.key_derivation import derive_key
from crypto_engine.otp import otp_decrypt, otp_encrypt
from crypto_engine.pqc import (
    dilithium_sign,
    dilithium_verify,
    generate_dilithium_keypair,
    generate_kyber_keypair,
    kyber_encapsulate,
)
from crypto_engine.secure_random import (
    generate_salt,
    secure_random_bytes,
    secure_random_urlsafe,
)
from qkd_client import KeyRequestError, request_key
from storage.database import get_db, log_audit_event
from utils.audit_logger import audit_log

logger = logging.getLogger(__name__)

DEFAULT_CHUNK_SIZE = 256 * 1024  # 256 KB chunks
MAX_OTP_FILE_SIZE = 512 * 1024   # 512 KB cap for Level 1 OTP to protect key pool


class DriveError(Exception):
    """Base exception for QuDrive operations."""


class DriveNotFoundError(DriveError):
    """Raised when a requested file, folder, or share does not exist."""


class DriveAccessError(DriveError):
    """Raised when share access is denied, expired, or exhausted."""


class DriveIntegrityError(DriveError):
    """Raised when chunk decryption, SHA-256 hash, or Dilithium3 signature fails."""


class QuDriveVault:
    """Encrypted storage manager operating in tandem with QuMail and QKD Key Manager."""

    def __init__(self, vault_dir: Optional[Path] = None, chunk_size: int = DEFAULT_CHUNK_SIZE):
        self._vault_dir = vault_dir
        self.chunk_size = chunk_size

    @property
    def vault_dir(self) -> Path:
        root = self._vault_dir if self._vault_dir is not None else (settings.data_dir / "qudrive_vault")
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _derive_vault_kek(self, salt: bytes) -> bytes:
        raw = settings.db_encryption_key
        try:
            key_bytes = bytes.fromhex(raw)
        except ValueError:
            key_bytes = raw.encode("utf-8")
        return derive_key(key_bytes, b"qudrive-vault-kek-v1", 32, salt=salt)

    def _derive_share_kek(self, share_token: str, access_code: Optional[str] = None) -> bytes:
        secret = f"{settings.secret_key}:{share_token}:{access_code or ''}".encode("utf-8")
        salt = hashlib.sha256(f"qudrive-share-{share_token}".encode("utf-8")).digest()[:16]
        return derive_key(secret, b"qudrive-share-kek-v1", 32, salt=salt)

    @staticmethod
    def _hash_access_code(access_code: str, share_token: str) -> str:
        return hashlib.pbkdf2_hmac(
            "sha256",
            access_code.encode("utf-8"),
            f"qudrive-code-{share_token}".encode("utf-8"),
            100_000,
        ).hex()

    @staticmethod
    def _encrypt_filename(filename: str, master_key: bytes, file_id: str) -> Tuple[str, str, str]:
        name_key = derive_key(master_key, b"qudrive-filename-v1-" + file_id.encode("utf-8"), 32)
        ct, nonce, tag = aes_encrypt(
            filename.encode("utf-8"),
            name_key,
            associated_data=file_id.encode("utf-8"),
        )
        return (
            base64.b64encode(ct).decode("ascii"),
            base64.b64encode(nonce).decode("ascii"),
            base64.b64encode(tag).decode("ascii"),
        )

    @staticmethod
    def _decrypt_filename(
        enc_b64: str, nonce_b64: str, tag_b64: str, master_key: bytes, file_id: str
    ) -> str:
        name_key = derive_key(master_key, b"qudrive-filename-v1-" + file_id.encode("utf-8"), 32)
        pt = aes_decrypt(
            base64.b64decode(enc_b64),
            name_key,
            base64.b64decode(nonce_b64),
            base64.b64decode(tag_b64),
            associated_data=file_id.encode("utf-8"),
        )
        return pt.decode("utf-8")

    async def _acquire_quantum_material(
        self, owner_email: str, size: int, key_type: str
    ) -> Tuple[bytes, str, str]:
        """Request key material from QKD Key Manager, falling back to local quantum CSPRNG if offline."""
        try:
            resp = await request_key(peer_id=owner_email, size=size, key_type=key_type)
            return resp.key_material, resp.key_id, "qkd_km"
        except KeyRequestError as exc:
            logger.warning("QKD Key Manager unavailable (%s); using local quantum CSPRNG fallback", exc)
            local_material = secure_random_bytes(size)
            local_key_id = f"local-qsim-{uuid4()}"
            return local_material, local_key_id, "local_quantum_sim"

    def _chunk_path(self, file_id: str, chunk_index: int) -> Path:
        return self.vault_dir / f"{file_id}.chunk.{chunk_index}.qbin"

    def _otp_key_path(self, file_id: str) -> Path:
        return self.vault_dir / f"{file_id}.qotp.enc"

    @staticmethod
    def _build_manifest_bytes(
        file_id: str,
        plaintext_hash: str,
        original_size: int,
        chunk_count: int,
        chunk_hashes: List[str],
        security_level: int,
    ) -> bytes:
        manifest = {
            "file_id": file_id,
            "plaintext_hash": plaintext_hash,
            "original_size": original_size,
            "chunk_count": chunk_count,
            "chunk_hashes": chunk_hashes,
            "security_level": security_level,
        }
        return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")

    # ------------------------------------------------------------------
    # Folder Operations
    # ------------------------------------------------------------------

    async def create_folder(
        self, name: str, owner_email: str, parent_id: Optional[str] = None
    ) -> Dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise DriveError("Folder name cannot be empty")

        db = await get_db()
        if parent_id:
            cursor = await db.execute(
                "SELECT id FROM drive_folders WHERE id = ? AND owner_email = ? AND is_trashed = 0",
                (parent_id, owner_email),
            )
            if not await cursor.fetchone():
                raise DriveNotFoundError("Parent folder not found")

        folder_id = str(uuid4())
        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            """
            INSERT INTO drive_folders (id, name, parent_id, owner_email, is_trashed, created_at, updated_at)
            VALUES (?, ?, ?, ?, 0, ?, ?)
            """,
            (folder_id, clean_name, parent_id, owner_email, now, now),
        )
        await db.commit()
        await log_audit_event("DRIVE_FOLDER_CREATE", {"folder_id": folder_id, "parent_id": parent_id})
        return {
            "id": folder_id,
            "name": clean_name,
            "parent_id": parent_id,
            "owner_email": owner_email,
            "is_trashed": False,
            "created_at": now,
            "updated_at": now,
        }

    async def list_folders(
        self, owner_email: str, parent_id: Optional[str] = None, include_trashed: bool = False
    ) -> List[Dict[str, Any]]:
        db = await get_db()
        conditions = ["owner_email = ?"]
        params: List[Any] = [owner_email]

        if not include_trashed:
            conditions.append("is_trashed = 0")
        if parent_id is None:
            conditions.append("parent_id IS NULL")
        else:
            conditions.append("parent_id = ?")
            params.append(parent_id)

        query = f"SELECT * FROM drive_folders WHERE {' AND '.join(conditions)} ORDER BY name ASC"
        cursor = await db.execute(query, tuple(params))
        rows = await cursor.fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "parent_id": row["parent_id"],
                "owner_email": row["owner_email"],
                "is_trashed": bool(row["is_trashed"]),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    async def list_all_folders(self, owner_email: str) -> List[Dict[str, Any]]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_folders WHERE owner_email = ? AND is_trashed = 0 ORDER BY name ASC",
            (owner_email,),
        )
        rows = await cursor.fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "parent_id": row["parent_id"],
                "owner_email": row["owner_email"],
                "is_trashed": bool(row["is_trashed"]),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    async def rename_folder(self, folder_id: str, new_name: str, owner_email: str) -> Dict[str, Any]:
        clean_name = new_name.strip()
        if not clean_name:
            raise DriveError("Folder name cannot be empty")
        db = await get_db()
        now = datetime.now(timezone.utc).isoformat()
        cursor = await db.execute(
            "UPDATE drive_folders SET name = ?, updated_at = ? WHERE id = ? AND owner_email = ?",
            (clean_name, now, folder_id, owner_email),
        )
        await db.commit()
        if cursor.rowcount == 0:
            raise DriveNotFoundError("Folder not found")
        row_cur = await db.execute("SELECT * FROM drive_folders WHERE id = ?", (folder_id,))
        row = await row_cur.fetchone()
        return {
            "id": row["id"],
            "name": row["name"],
            "parent_id": row["parent_id"],
            "owner_email": row["owner_email"],
            "is_trashed": bool(row["is_trashed"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def delete_folder(self, folder_id: str, owner_email: str) -> bool:
        db = await get_db()
        cursor = await db.execute(
            "SELECT id FROM drive_folders WHERE id = ? AND owner_email = ?",
            (folder_id, owner_email),
        )
        if not await cursor.fetchone():
            raise DriveNotFoundError("Folder not found")

        # Move child files in this folder to trash and delete folder recursively
        sub_cursor = await db.execute(
            "SELECT id FROM drive_folders WHERE parent_id = ? AND owner_email = ?",
            (folder_id, owner_email),
        )
        for sub in await sub_cursor.fetchall():
            await self.delete_folder(sub["id"], owner_email)

        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "UPDATE drive_files SET is_trashed = 1, folder_id = NULL, updated_at = ? WHERE folder_id = ? AND owner_email = ?",
            (now, folder_id, owner_email),
        )
        await db.execute("DELETE FROM drive_folders WHERE id = ? AND owner_email = ?", (folder_id, owner_email))
        await db.commit()
        return True

    # ------------------------------------------------------------------
    # File Upload / Encryption
    # ------------------------------------------------------------------

    async def upload_file(
        self,
        filename: str,
        data: bytes,
        owner_email: str,
        security_level: int = 3,
        folder_id: Optional[str] = None,
        mime_type: Optional[str] = None,
        source_email_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if security_level not in (1, 2, 3):
            raise DriveError("QuDrive security_level must be 1 (OTP), 2 (QKD AES-256-GCM), or 3 (Kyber-768 + Dilithium3)")

        clean_filename = Path(filename or "untitled.bin").name
        if not clean_filename:
            clean_filename = "untitled.bin"

        if security_level == 1 and len(data) > MAX_OTP_FILE_SIZE:
            raise DriveError(
                f"Level 1 Quantum OTP files are capped at {MAX_OTP_FILE_SIZE // 1024} KB to protect the QKD key pool; use Level 2 or Level 3 for larger files."
            )

        db = await get_db()
        if folder_id:
            f_cur = await db.execute(
                "SELECT id FROM drive_folders WHERE id = ? AND owner_email = ? AND is_trashed = 0",
                (folder_id, owner_email),
            )
            if not await f_cur.fetchone():
                raise DriveNotFoundError("Target folder not found")

        file_id = str(uuid4())
        salt = generate_salt(16)
        vault_kek = self._derive_vault_kek(salt)
        plaintext_hash = compute_hash(data)
        detected_mime = mime_type or mimetypes.guess_type(clean_filename)[0] or "application/octet-stream"

        audit_log.log_event(
            "DRIVE_ENCRYPT_START",
            security_level=security_level,
            data_size=len(data),
            hash_prefix=plaintext_hash[:12],
        )

        kem_ciphertext_b64: Optional[str] = None
        pqc_public_key_b64: Optional[str] = None
        signature_b64: Optional[str] = None
        chunk_hashes: List[str] = []
        chunk_blobs: List[bytes] = []
        otp_envelope_bytes: Optional[bytes] = None

        if security_level == 1:
            otp_len = max(1, len(data))
            otp_key, key_id, qkd_source = await self._acquire_quantum_material(owner_email, otp_len, "otp")
            master_key = derive_key(otp_key[: min(32, len(otp_key))], b"qudrive-otp-meta", 32, salt=salt)

            ciphertext = otp_encrypt(data, otp_key[: len(data)]) if data else b""
            chunk_hashes.append(compute_hash(ciphertext))
            chunk_blobs.append(ciphertext)

            otp_ct, otp_nonce, otp_tag = aes_encrypt(
                otp_key, vault_kek, associated_data=f"{file_id}:otp".encode("utf-8")
            )
            otp_envelope = {
                "nonce": base64.b64encode(otp_nonce).decode("ascii"),
                "tag": base64.b64encode(otp_tag).decode("ascii"),
                "ciphertext": base64.b64encode(otp_ct).decode("ascii"),
            }
            otp_envelope_bytes = json.dumps(otp_envelope).encode("utf-8")
            chunk_count = 1
            algorithm = "QKD-OTP-XOR"

        elif security_level == 2:
            qkd_seed, key_id, qkd_source = await self._acquire_quantum_material(owner_email, 32, "aes_seed")
            master_key = derive_key(qkd_seed, b"qudrive-aes-v1-" + file_id.encode("utf-8"), 32, salt=salt)
            chunk_count, chunk_hashes, chunk_blobs = self._encrypt_aes_chunks(file_id, data, master_key, security_level)
            algorithm = "QKD-AES-256-GCM"

        else:
            qkd_seed, key_id, qkd_source = await self._acquire_quantum_material(owner_email, 32, "aes_seed")
            kyber_pub, _kyber_sec = generate_kyber_keypair()
            kem_ct, shared_secret = kyber_encapsulate(kyber_pub)
            kem_ciphertext_b64 = base64.b64encode(kem_ct).decode("ascii")

            hybrid_ikm = shared_secret + qkd_seed
            master_key = derive_key(hybrid_ikm, b"qudrive-pqc-v1-" + file_id.encode("utf-8"), 32, salt=salt)
            chunk_count, chunk_hashes, chunk_blobs = self._encrypt_aes_chunks(file_id, data, master_key, security_level)

            dilithium_pub, dilithium_sec = generate_dilithium_keypair()
            manifest_bytes = self._build_manifest_bytes(
                file_id, plaintext_hash, len(data), chunk_count, chunk_hashes, security_level
            )
            sig = dilithium_sign(manifest_bytes, dilithium_sec)
            pqc_public_key_b64 = base64.b64encode(dilithium_pub).decode("ascii")
            signature_b64 = base64.b64encode(sig).decode("ascii")
            algorithm = "Kyber768+Dilithium3+AES-256-GCM"

        from storage.database import get_stored_accounts
        from email_service.oauth2 import get_valid_token

        accounts = await get_stored_accounts()
        gmail_accounts = [a for a in accounts if a.get("provider") == "gmail"]
        storage_backend = "local"
        remote_refs: Dict[str, Any] = {}

        if gmail_accounts:
            gmail_email = gmail_accounts[0]["email"]
            try:
                access_token = await get_valid_token(gmail_email)
                gdrive_folder_id = await ensure_vault_folder(access_token)
                chunk_file_ids: List[str] = []
                for idx, blob in enumerate(chunk_blobs):
                    gid = await upload_encrypted_blob(
                        access_token,
                        f"{file_id}.chunk.{idx}.qbin",
                        blob,
                        gdrive_folder_id,
                    )
                    chunk_file_ids.append(gid)
                otp_key_file_id = None
                if otp_envelope_bytes is not None:
                    otp_key_file_id = await upload_encrypted_blob(
                        access_token,
                        f"{file_id}.qotp.enc",
                        otp_envelope_bytes,
                        gdrive_folder_id,
                    )
                storage_backend = "google_drive"
                remote_refs = {
                    "account_email": gmail_email,
                    "gdrive_folder_id": gdrive_folder_id,
                    "chunk_file_ids": chunk_file_ids,
                    "otp_key_file_id": otp_key_file_id,
                }
            except GoogleDriveScopeError as exc:
                raise DriveAccessError(str(exc)) from exc
            except GoogleDriveError as exc:
                raise DriveError(str(exc)) from exc
        else:
            for idx, blob in enumerate(chunk_blobs):
                self._chunk_path(file_id, idx).write_bytes(blob)
            if otp_envelope_bytes is not None:
                self._otp_key_path(file_id).write_bytes(otp_envelope_bytes)

        enc_name_b64, name_nonce_b64, name_tag_b64 = self._encrypt_filename(
            clean_filename, master_key, file_id
        )
        wk_ct, wk_nonce, wk_tag = aes_encrypt(
            master_key, vault_kek, associated_data=file_id.encode("utf-8")
        )

        metadata = {
            "algorithm": algorithm,
            "chunk_hashes": chunk_hashes,
            "source_email_id": source_email_id,
        }

        now = datetime.now(timezone.utc).isoformat()
        await db.execute(
            """
            INSERT INTO drive_files (
                id, folder_id, owner_email,
                encrypted_name_b64, name_nonce_b64, name_tag_b64,
                original_size, mime_type, security_level, key_id, qkd_source,
                chunk_count, chunk_size, plaintext_hash,
                wrapped_key_b64, wrapped_key_nonce_b64, wrapped_key_tag_b64, salt_b64,
                kem_ciphertext_b64, pqc_public_key_b64, signature_b64,
                metadata_json, storage_backend, remote_refs_json, is_trashed, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                file_id,
                folder_id,
                owner_email,
                enc_name_b64,
                name_nonce_b64,
                name_tag_b64,
                len(data),
                detected_mime,
                security_level,
                key_id,
                qkd_source,
                chunk_count,
                self.chunk_size,
                plaintext_hash,
                base64.b64encode(wk_ct).decode("ascii"),
                base64.b64encode(wk_nonce).decode("ascii"),
                base64.b64encode(wk_tag).decode("ascii"),
                base64.b64encode(salt).decode("ascii"),
                kem_ciphertext_b64,
                pqc_public_key_b64,
                signature_b64,
                json.dumps(metadata),
                storage_backend,
                json.dumps(remote_refs),
                now,
                now,
            ),
        )
        await db.commit()

        audit_log.log_event(
            "DRIVE_ENCRYPT_COMPLETE",
            security_level=security_level,
            key_id=key_id,
            data_size=len(data),
            hash_prefix=plaintext_hash[:12],
        )
        await log_audit_event(
            "DRIVE_FILE_UPLOAD",
            {
                "file_id": file_id,
                "security_level": security_level,
                "size": len(data),
                "qkd_source": qkd_source,
                "storage_backend": storage_backend,
                "hash_prefix": plaintext_hash[:12],
            },
        )

        return {
            "id": file_id,
            "filename": clean_filename,
            "folder_id": folder_id,
            "original_size": len(data),
            "mime_type": detected_mime,
            "security_level": security_level,
            "algorithm": algorithm,
            "key_id": key_id,
            "qkd_source": qkd_source,
            "storage_backend": storage_backend,
            "gdrive_folder_id": remote_refs.get("gdrive_folder_id"),
            "chunk_count": chunk_count,
            "plaintext_hash": plaintext_hash,
            "has_pqc_signature": bool(signature_b64),
            "is_trashed": False,
            "created_at": now,
            "updated_at": now,
        }

    def _encrypt_aes_chunks(
        self, file_id: str, data: bytes, master_key: bytes, security_level: int
    ) -> Tuple[int, List[str], List[bytes]]:
        if not data:
            chunks = [b""]
        else:
            chunks = [data[i : i + self.chunk_size] for i in range(0, len(data), self.chunk_size)]

        chunk_hashes: List[str] = []
        chunk_blobs: List[bytes] = []
        for idx, chunk in enumerate(chunks):
            chunk_key = derive_key(master_key, f"qudrive-chunk-{idx}".encode("utf-8"), 32)
            aad = f"{file_id}:{idx}:{security_level}".encode("utf-8")
            ct, nonce, tag = aes_encrypt(chunk, chunk_key, associated_data=aad)
            blob = nonce + tag + ct
            chunk_hashes.append(compute_hash(blob))
            chunk_blobs.append(blob)

        return len(chunks), chunk_hashes, chunk_blobs

    # ------------------------------------------------------------------
    # Key Recovery & Decryption
    # ------------------------------------------------------------------

    def _unwrap_master_key(self, row: Any) -> bytes:
        salt = base64.b64decode(row["salt_b64"])
        vault_kek = self._derive_vault_kek(salt)
        return aes_decrypt(
            base64.b64decode(row["wrapped_key_b64"]),
            vault_kek,
            base64.b64decode(row["wrapped_key_nonce_b64"]),
            base64.b64decode(row["wrapped_key_tag_b64"]),
            associated_data=row["id"].encode("utf-8"),
        )

    async def _get_gdrive_token_for_row(self, row: Any) -> str:
        from email_service.oauth2 import get_valid_token
        from storage.database import get_stored_accounts

        remote_refs = json.loads(row["remote_refs_json"] or "{}")
        account_email = remote_refs.get("account_email")
        if not account_email:
            accounts = await get_stored_accounts()
            gmail_accounts = [a for a in accounts if a.get("provider") == "gmail"]
            if not gmail_accounts:
                raise DriveAccessError("Gmail account not connected for Google Drive decryption")
            account_email = gmail_accounts[0]["email"]
        return await get_valid_token(account_email)

    async def _decrypt_file_bytes(self, row: Any, master_key: bytes) -> Tuple[bytes, bool]:
        file_id = row["id"]
        security_level = row["security_level"]
        chunk_count = row["chunk_count"]
        metadata = json.loads(row["metadata_json"] or "{}")
        expected_hashes = metadata.get("chunk_hashes", [])
        storage_backend = row["storage_backend"] if "storage_backend" in row.keys() else "local"
        remote_refs = json.loads(row["remote_refs_json"] or "{}") if "remote_refs_json" in row.keys() else {}

        gdrive_token: Optional[str] = None
        if storage_backend == "google_drive":
            gdrive_token = await self._get_gdrive_token_for_row(row)

        if security_level == 1:
            if storage_backend == "google_drive":
                otp_fid = remote_refs.get("otp_key_file_id")
                if not otp_fid:
                    raise DriveIntegrityError("Google Drive OTP key envelope reference missing")
                otp_raw = await download_encrypted_blob(gdrive_token, otp_fid)
                otp_env = json.loads(otp_raw.decode("utf-8"))
            else:
                otp_path = self._otp_key_path(file_id)
                if not otp_path.exists():
                    raise DriveIntegrityError("Encrypted OTP key material is missing")
                otp_env = json.loads(otp_path.read_text(encoding="utf-8"))

            salt = base64.b64decode(row["salt_b64"])
            vault_kek = self._derive_vault_kek(salt)
            otp_key = aes_decrypt(
                base64.b64decode(otp_env["ciphertext"]),
                vault_kek,
                base64.b64decode(otp_env["nonce"]),
                base64.b64decode(otp_env["tag"]),
                associated_data=f"{file_id}:otp".encode("utf-8"),
            )

            if storage_backend == "google_drive":
                chunk_fids = remote_refs.get("chunk_file_ids", [])
                if not chunk_fids:
                    raise DriveIntegrityError("Google Drive encrypted OTP chunk missing")
                ct = await download_encrypted_blob(gdrive_token, chunk_fids[0])
            else:
                chunk_path = self._chunk_path(file_id, 0)
                if not chunk_path.exists():
                    raise DriveIntegrityError("Encrypted OTP payload missing")
                ct = chunk_path.read_bytes()

            if expected_hashes and compute_hash(ct) != expected_hashes[0]:
                raise DriveIntegrityError("OTP chunk integrity check failed")
            plaintext = otp_decrypt(ct, otp_key[: len(ct)]) if ct else b""
            sig_valid = True
        else:
            parts: List[bytes] = []
            chunk_fids = remote_refs.get("chunk_file_ids", [])
            for idx in range(chunk_count):
                if storage_backend == "google_drive":
                    if idx >= len(chunk_fids):
                        raise DriveIntegrityError(f"Missing Google Drive chunk {idx}")
                    blob = await download_encrypted_blob(gdrive_token, chunk_fids[idx])
                else:
                    chunk_path = self._chunk_path(file_id, idx)
                    if not chunk_path.exists():
                        raise DriveIntegrityError(f"Missing encrypted chunk {idx}")
                    blob = chunk_path.read_bytes()

                if len(blob) < 28:
                    raise DriveIntegrityError(f"Corrupted chunk {idx}")
                if idx < len(expected_hashes) and compute_hash(blob) != expected_hashes[idx]:
                    audit_log.log_event(
                        "DRIVE_TAMPER_DETECTED",
                        security_level=security_level,
                        key_id=row["key_id"],
                        details=f"chunk_{idx}_hash_mismatch",
                    )
                    raise DriveIntegrityError(f"Chunk {idx} hash mismatch (possible tampering)")

                nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
                chunk_key = derive_key(master_key, f"qudrive-chunk-{idx}".encode("utf-8"), 32)
                aad = f"{file_id}:{idx}:{security_level}".encode("utf-8")
                try:
                    parts.append(aes_decrypt(ct, chunk_key, nonce, tag, associated_data=aad))
                except Exception as exc:
                    audit_log.log_event(
                        "DRIVE_TAMPER_DETECTED",
                        security_level=security_level,
                        key_id=row["key_id"],
                        details=f"chunk_{idx}_gcm_fail",
                    )
                    raise DriveIntegrityError(f"Chunk {idx} authentication failed: {exc}") from exc

            plaintext = b"".join(parts)

            sig_valid = True
            if security_level == 3 and row["signature_b64"] and row["pqc_public_key_b64"]:
                manifest_bytes = self._build_manifest_bytes(
                    file_id,
                    row["plaintext_hash"],
                    row["original_size"],
                    chunk_count,
                    expected_hashes,
                    security_level,
                )
                sig_valid = dilithium_verify(
                    manifest_bytes,
                    base64.b64decode(row["signature_b64"]),
                    base64.b64decode(row["pqc_public_key_b64"]),
                )
                if not sig_valid:
                    raise DriveIntegrityError("Dilithium3 signature verification failed")

        actual_hash = compute_hash(plaintext)
        if actual_hash != row["plaintext_hash"]:
            audit_log.log_event(
                "DRIVE_TAMPER_DETECTED",
                security_level=security_level,
                key_id=row["key_id"],
                hash_prefix=actual_hash[:12],
            )
            raise DriveIntegrityError("Plaintext SHA-256 hash mismatch")

        return plaintext, sig_valid

    def _row_to_file_dict(self, row: Any) -> Dict[str, Any]:
        key_mismatch = False
        try:
            master_key = self._unwrap_master_key(row)
            filename = self._decrypt_filename(
                row["encrypted_name_b64"],
                row["name_nonce_b64"],
                row["name_tag_b64"],
                master_key,
                row["id"],
            )
        except Exception as exc:
            logger.warning("Cannot unwrap metadata for drive file %s: %s", row["id"], exc)
            key_mismatch = True
            filename = f"[Key Mismatch - Re-upload] {row['id'][:8]}"

        metadata = json.loads(row["metadata_json"] or "{}")
        storage_backend = row["storage_backend"] if "storage_backend" in row.keys() else "local"
        remote_refs = json.loads(row["remote_refs_json"] or "{}") if "remote_refs_json" in row.keys() else {}
        return {
            "id": row["id"],
            "filename": filename,
            "folder_id": row["folder_id"],
            "original_size": row["original_size"],
            "mime_type": row["mime_type"],
            "security_level": row["security_level"],
            "algorithm": metadata.get("algorithm", "AES-256-GCM"),
            "key_id": row["key_id"],
            "qkd_source": row["qkd_source"],
            "storage_backend": storage_backend,
            "gdrive_folder_id": remote_refs.get("gdrive_folder_id"),
            "chunk_count": row["chunk_count"],
            "plaintext_hash": row["plaintext_hash"],
            "has_pqc_signature": bool(row["signature_b64"]),
            "source_email_id": metadata.get("source_email_id"),
            "key_mismatch": key_mismatch,
            "is_trashed": bool(row["is_trashed"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def list_files(
        self,
        owner_email: str,
        folder_id: Optional[str] = None,
        trashed: bool = False,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        db = await get_db()
        if trashed:
            cursor = await db.execute(
                "SELECT * FROM drive_files WHERE owner_email = ? AND is_trashed = 1 ORDER BY updated_at DESC",
                (owner_email,),
            )
        elif folder_id is not None:
            cursor = await db.execute(
                "SELECT * FROM drive_files WHERE owner_email = ? AND is_trashed = 0 AND folder_id = ? ORDER BY updated_at DESC",
                (owner_email, folder_id),
            )
        elif search:
            cursor = await db.execute(
                "SELECT * FROM drive_files WHERE owner_email = ? AND is_trashed = 0 ORDER BY updated_at DESC",
                (owner_email,),
            )
        else:
            cursor = await db.execute(
                "SELECT * FROM drive_files WHERE owner_email = ? AND is_trashed = 0 AND folder_id IS NULL ORDER BY updated_at DESC",
                (owner_email,),
            )

        rows = await cursor.fetchall()
        items = [self._row_to_file_dict(row) for row in rows]
        if search:
            needle = search.lower().strip()
            items = [item for item in items if needle in item["filename"].lower()]
        return items

    async def get_file_metadata(self, file_id: str, owner_email: str) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_files WHERE id = ? AND owner_email = ?",
            (file_id, owner_email),
        )
        row = await cursor.fetchone()
        if not row:
            raise DriveNotFoundError("File not found")
        return self._row_to_file_dict(row)

    async def download_file(self, file_id: str, owner_email: str) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_files WHERE id = ? AND owner_email = ?",
            (file_id, owner_email),
        )
        row = await cursor.fetchone()
        if not row:
            raise DriveNotFoundError("File not found")

        master_key = self._unwrap_master_key(row)
        filename = self._decrypt_filename(
            row["encrypted_name_b64"],
            row["name_nonce_b64"],
            row["name_tag_b64"],
            master_key,
            file_id,
        )
        plaintext, sig_valid = await self._decrypt_file_bytes(row, master_key)

        audit_log.log_event(
            "DRIVE_DECRYPT_COMPLETE",
            security_level=row["security_level"],
            key_id=row["key_id"],
            data_size=len(plaintext),
            hash_prefix=row["plaintext_hash"][:12],
        )

        return {
            "id": file_id,
            "filename": filename,
            "mime_type": row["mime_type"],
            "content": plaintext,
            "security_level": row["security_level"],
            "integrity_verified": True,
            "pqc_signature_valid": sig_valid,
            "plaintext_hash": row["plaintext_hash"],
        }

    async def verify_file(self, file_id: str, owner_email: str) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_files WHERE id = ? AND owner_email = ?",
            (file_id, owner_email),
        )
        row = await cursor.fetchone()
        if not row:
            raise DriveNotFoundError("File not found")

        try:
            master_key = self._unwrap_master_key(row)
            plaintext, sig_valid = await self._decrypt_file_bytes(row, master_key)
            return {
                "file_id": file_id,
                "verified": True,
                "integrity_verified": True,
                "pqc_signature_valid": sig_valid,
                "security_level": row["security_level"],
                "plaintext_hash": row["plaintext_hash"],
                "size_verified": len(plaintext),
                "error": None,
            }
        except DriveIntegrityError as exc:
            return {
                "file_id": file_id,
                "verified": False,
                "integrity_verified": False,
                "pqc_signature_valid": False,
                "security_level": row["security_level"],
                "plaintext_hash": row["plaintext_hash"],
                "size_verified": 0,
                "error": str(exc),
            }

    async def update_file(
        self,
        file_id: str,
        owner_email: str,
        new_name: Optional[str] = None,
        folder_id: Optional[str] = None,
        move_to_root: bool = False,
    ) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_files WHERE id = ? AND owner_email = ?",
            (file_id, owner_email),
        )
        row = await cursor.fetchone()
        if not row:
            raise DriveNotFoundError("File not found")

        now = datetime.now(timezone.utc).isoformat()
        if new_name is not None:
            clean_name = Path(new_name.strip()).name
            if not clean_name:
                raise DriveError("Filename cannot be empty")
            master_key = self._unwrap_master_key(row)
            enc_name_b64, name_nonce_b64, name_tag_b64 = self._encrypt_filename(
                clean_name, master_key, file_id
            )
            await db.execute(
                """
                UPDATE drive_files
                SET encrypted_name_b64 = ?, name_nonce_b64 = ?, name_tag_b64 = ?, updated_at = ?
                WHERE id = ?
                """,
                (enc_name_b64, name_nonce_b64, name_tag_b64, now, file_id),
            )

        if move_to_root:
            await db.execute(
                "UPDATE drive_files SET folder_id = NULL, updated_at = ? WHERE id = ?",
                (now, file_id),
            )
        elif folder_id is not None:
            f_cur = await db.execute(
                "SELECT id FROM drive_folders WHERE id = ? AND owner_email = ? AND is_trashed = 0",
                (folder_id, owner_email),
            )
            if not await f_cur.fetchone():
                raise DriveNotFoundError("Destination folder not found")
            await db.execute(
                "UPDATE drive_files SET folder_id = ?, updated_at = ? WHERE id = ?",
                (folder_id, now, file_id),
            )

        await db.commit()
        return await self.get_file_metadata(file_id, owner_email)

    async def trash_file(self, file_id: str, owner_email: str) -> bool:
        db = await get_db()
        now = datetime.now(timezone.utc).isoformat()
        cursor = await db.execute(
            "UPDATE drive_files SET is_trashed = 1, updated_at = ? WHERE id = ? AND owner_email = ?",
            (now, file_id, owner_email),
        )
        await db.commit()
        if cursor.rowcount == 0:
            raise DriveNotFoundError("File not found")
        return True

    async def restore_file(self, file_id: str, owner_email: str) -> Dict[str, Any]:
        db = await get_db()
        now = datetime.now(timezone.utc).isoformat()
        cursor = await db.execute(
            "UPDATE drive_files SET is_trashed = 0, updated_at = ? WHERE id = ? AND owner_email = ?",
            (now, file_id, owner_email),
        )
        await db.commit()
        if cursor.rowcount == 0:
            raise DriveNotFoundError("File not found")
        return await self.get_file_metadata(file_id, owner_email)

    async def delete_file_permanently(self, file_id: str, owner_email: str) -> bool:
        db = await get_db()
        cursor = await db.execute(
            "SELECT chunk_count, storage_backend, remote_refs_json FROM drive_files WHERE id = ? AND owner_email = ?",
            (file_id, owner_email),
        )
        row = await cursor.fetchone()
        if not row:
            raise DriveNotFoundError("File not found")

        storage_backend = row["storage_backend"] if "storage_backend" in row.keys() else "local"
        if storage_backend == "google_drive":
            remote_refs = json.loads(row["remote_refs_json"] or "{}")
            try:
                token = await self._get_gdrive_token_for_row(row)
                for gid in remote_refs.get("chunk_file_ids", []):
                    await delete_encrypted_blob(token, gid)
                if remote_refs.get("otp_key_file_id"):
                    await delete_encrypted_blob(token, remote_refs["otp_key_file_id"])
            except Exception as exc:
                logger.warning("Failed to clean up remote Google Drive blobs for %s: %s", file_id, exc)
        else:
            for idx in range(row["chunk_count"]):
                p = self._chunk_path(file_id, idx)
                if p.exists():
                    p.unlink()
            otp_p = self._otp_key_path(file_id)
            if otp_p.exists():
                otp_p.unlink()

        await db.execute("DELETE FROM drive_shares WHERE file_id = ?", (file_id,))
        await db.execute("DELETE FROM drive_files WHERE id = ? AND owner_email = ?", (file_id, owner_email))
        await db.commit()
        await log_audit_event("DRIVE_FILE_DELETE_PERMANENT", {"file_id": file_id})
        return True

    async def get_storage_stats(self, owner_email: str) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            """
            SELECT
                COUNT(*) as total_files,
                COALESCE(SUM(original_size), 0) as total_bytes,
                SUM(CASE WHEN security_level = 1 THEN 1 ELSE 0 END) as otp_files,
                SUM(CASE WHEN security_level = 2 THEN 1 ELSE 0 END) as aes_files,
                SUM(CASE WHEN security_level = 3 THEN 1 ELSE 0 END) as pqc_files,
                SUM(CASE WHEN is_trashed = 1 THEN 1 ELSE 0 END) as trashed_files
            FROM drive_files
            WHERE owner_email = ?
            """,
            (owner_email,),
        )
        row = await cursor.fetchone()
        f_cur = await db.execute(
            "SELECT COUNT(*) as cnt FROM drive_folders WHERE owner_email = ? AND is_trashed = 0",
            (owner_email,),
        )
        f_row = await f_cur.fetchone()
        s_cur = await db.execute(
            "SELECT COUNT(*) as cnt FROM drive_shares WHERE owner_email = ? AND revoked = 0",
            (owner_email,),
        )
        s_row = await s_cur.fetchone()

        return {
            "total_files": row["total_files"] or 0,
            "total_bytes": row["total_bytes"] or 0,
            "total_folders": f_row["cnt"] or 0,
            "active_shares": s_row["cnt"] or 0,
            "trashed_files": row["trashed_files"] or 0,
            "by_security_level": {
                "1": row["otp_files"] or 0,
                "2": row["aes_files"] or 0,
                "3": row["pqc_files"] or 0,
            },
        }

    # ------------------------------------------------------------------
    # Secure Quantum Share Links
    # ------------------------------------------------------------------

    async def create_share(
        self,
        file_id: str,
        owner_email: str,
        recipient_email: Optional[str] = None,
        expires_in_hours: Optional[int] = 72,
        max_downloads: Optional[int] = None,
        access_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_files WHERE id = ? AND owner_email = ? AND is_trashed = 0",
            (file_id, owner_email),
        )
        row = await cursor.fetchone()
        if not row:
            raise DriveNotFoundError("File not found")

        master_key = self._unwrap_master_key(row)
        share_id = str(uuid4())
        share_token = secure_random_urlsafe(32)
        share_kek = self._derive_share_kek(share_token, access_code)

        wk_ct, wk_nonce, wk_tag = aes_encrypt(
            master_key,
            share_kek,
            associated_data=f"{file_id}:{share_token}".encode("utf-8"),
        )
        code_hash = self._hash_access_code(access_code, share_token) if access_code else None
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(hours=expires_in_hours)).isoformat()
            if expires_in_hours
            else None
        )
        now = datetime.now(timezone.utc).isoformat()

        await db.execute(
            """
            INSERT INTO drive_shares (
                id, file_id, share_token, owner_email, recipient_email,
                wrapped_key_b64, wrapped_key_nonce_b64, wrapped_key_tag_b64,
                access_code_hash, expires_at, max_downloads, download_count, revoked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
            """,
            (
                share_id,
                file_id,
                share_token,
                owner_email,
                recipient_email,
                base64.b64encode(wk_ct).decode("ascii"),
                base64.b64encode(wk_nonce).decode("ascii"),
                base64.b64encode(wk_tag).decode("ascii"),
                code_hash,
                expires_at,
                max_downloads,
                now,
            ),
        )
        await db.commit()
        await log_audit_event(
            "DRIVE_SHARE_CREATE",
            {"share_id": share_id, "file_id": file_id, "has_code": bool(access_code)},
        )

        filename = self._decrypt_filename(
            row["encrypted_name_b64"],
            row["name_nonce_b64"],
            row["name_tag_b64"],
            master_key,
            file_id,
        )
        return {
            "id": share_id,
            "file_id": file_id,
            "filename": filename,
            "share_token": share_token,
            "share_url": f"/api/v1/drive/shares/{share_token}/download",
            "recipient_email": recipient_email,
            "requires_access_code": bool(access_code),
            "expires_at": expires_at,
            "max_downloads": max_downloads,
            "download_count": 0,
            "revoked": False,
            "security_level": row["security_level"],
            "created_at": now,
        }

    async def list_shares(self, owner_email: str, file_id: Optional[str] = None) -> List[Dict[str, Any]]:
        db = await get_db()
        if file_id:
            cursor = await db.execute(
                "SELECT * FROM drive_shares WHERE owner_email = ? AND file_id = ? ORDER BY created_at DESC",
                (owner_email, file_id),
            )
        else:
            cursor = await db.execute(
                "SELECT * FROM drive_shares WHERE owner_email = ? ORDER BY created_at DESC",
                (owner_email,),
            )
        rows = await cursor.fetchall()
        results = []
        for s in rows:
            results.append(
                {
                    "id": s["id"],
                    "file_id": s["file_id"],
                    "share_token": s["share_token"],
                    "share_url": f"/api/v1/drive/shares/{s['share_token']}/download",
                    "recipient_email": s["recipient_email"],
                    "requires_access_code": bool(s["access_code_hash"]),
                    "expires_at": s["expires_at"],
                    "max_downloads": s["max_downloads"],
                    "download_count": s["download_count"],
                    "revoked": bool(s["revoked"]),
                    "created_at": s["created_at"],
                }
            )
        return results

    async def revoke_share(self, share_id: str, owner_email: str) -> bool:
        db = await get_db()
        cursor = await db.execute(
            "UPDATE drive_shares SET revoked = 1 WHERE id = ? AND owner_email = ?",
            (share_id, owner_email),
        )
        await db.commit()
        if cursor.rowcount == 0:
            raise DriveNotFoundError("Share link not found")
        await log_audit_event("DRIVE_SHARE_REVOKE", {"share_id": share_id})
        return True

    async def access_shared_file(
        self, share_token: str, access_code: Optional[str] = None
    ) -> Dict[str, Any]:
        db = await get_db()
        cursor = await db.execute(
            "SELECT * FROM drive_shares WHERE share_token = ?",
            (share_token,),
        )
        share = await cursor.fetchone()
        if not share:
            raise DriveNotFoundError("Share link not found")

        if share["revoked"]:
            raise DriveAccessError("Share link has been revoked")

        if share["expires_at"]:
            exp = datetime.fromisoformat(share["expires_at"])
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp:
                raise DriveAccessError("Share link has expired")

        if share["max_downloads"] is not None and share["download_count"] >= share["max_downloads"]:
            raise DriveAccessError("Share download limit reached")

        if share["access_code_hash"]:
            if not access_code:
                raise DriveAccessError("Access code required")
            candidate_hash = self._hash_access_code(access_code, share_token)
            if not hmac.compare_digest(candidate_hash, share["access_code_hash"]):
                raise DriveAccessError("Invalid access code")

        f_cur = await db.execute(
            "SELECT * FROM drive_files WHERE id = ? AND is_trashed = 0",
            (share["file_id"],),
        )
        file_row = await f_cur.fetchone()
        if not file_row:
            raise DriveNotFoundError("Shared file no longer exists")

        share_kek = self._derive_share_kek(share_token, access_code)
        master_key = aes_decrypt(
            base64.b64decode(share["wrapped_key_b64"]),
            share_kek,
            base64.b64decode(share["wrapped_key_nonce_b64"]),
            base64.b64decode(share["wrapped_key_tag_b64"]),
            associated_data=f"{file_row['id']}:{share_token}".encode("utf-8"),
        )

        filename = self._decrypt_filename(
            file_row["encrypted_name_b64"],
            file_row["name_nonce_b64"],
            file_row["name_tag_b64"],
            master_key,
            file_row["id"],
        )
        plaintext, sig_valid = await self._decrypt_file_bytes(file_row, master_key)

        await db.execute(
            "UPDATE drive_shares SET download_count = download_count + 1 WHERE id = ?",
            (share["id"],),
        )
        await db.commit()
        await log_audit_event("DRIVE_SHARE_ACCESS", {"share_id": share["id"], "file_id": file_row["id"]})

        return {
            "id": file_row["id"],
            "filename": filename,
            "mime_type": file_row["mime_type"],
            "content": plaintext,
            "security_level": file_row["security_level"],
            "integrity_verified": True,
            "pqc_signature_valid": sig_valid,
            "plaintext_hash": file_row["plaintext_hash"],
        }


qudrive_vault = QuDriveVault()
