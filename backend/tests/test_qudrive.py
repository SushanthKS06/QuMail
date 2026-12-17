import asyncio
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import storage.database as db_mod
from config import settings
from drive.vault import (
    DriveAccessError,
    DriveError,
    DriveIntegrityError,
    DriveNotFoundError,
    QuDriveVault,
)


@pytest.fixture
def isolated_drive(tmp_path, monkeypatch):
    """Provide an isolated SQLite DB and vault directory per test."""
    test_db_path = tmp_path / "test_qudrive.db"
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    db_mod._db_connection = None

    async def _init():
        await db_mod.init_database()

    asyncio.run(_init())
    vault = QuDriveVault(vault_dir=tmp_path / "qudrive_vault", chunk_size=1024)
    yield vault, test_db_path

    async def _close():
        if db_mod._db_connection is not None:
            await db_mod._db_connection.close()
            db_mod._db_connection = None

    asyncio.run(_close())


class TestQuDriveVault:
    @pytest.mark.asyncio
    async def test_folder_lifecycle(self, isolated_drive):
        vault, _ = isolated_drive
        owner = "alice@qumail.com"

        root = await vault.create_folder("Confidential Docs", owner)
        child = await vault.create_folder("Contracts", owner, parent_id=root["id"])
        assert child["parent_id"] == root["id"]

        renamed = await vault.rename_folder(child["id"], "Signed Contracts", owner)
        assert renamed["name"] == "Signed Contracts"

        uploaded = await vault.upload_file(
            "nda.txt", b"secret NDA text", owner, security_level=2, folder_id=child["id"]
        )
        assert uploaded["folder_id"] == child["id"]

        # Deleting folder recursively deletes subfolders and trashes files
        await vault.delete_folder(root["id"], owner)
        folders = await vault.list_all_folders(owner)
        assert folders == []
        trashed = await vault.list_files(owner, trashed=True)
        assert len(trashed) == 1
        assert trashed[0]["filename"] == "nda.txt"

    @pytest.mark.asyncio
    async def test_level1_otp_encrypt_decrypt_and_zero_plaintext_on_disk(self, isolated_drive):
        vault, _ = isolated_drive
        owner = "alice@qumail.com"
        secret_name = "nuclear-launch-codes.txt"
        payload = b"TOP_SECRET_QUANTUM_OTP_PAYLOAD_12345"

        meta = await vault.upload_file(secret_name, payload, owner, security_level=1)
        assert meta["security_level"] == 1
        assert meta["algorithm"] == "QKD-OTP-XOR"

        # Ensure neither plaintext filename nor payload appears raw on disk
        for path in vault.vault_dir.iterdir():
            raw = path.read_bytes()
            assert payload not in raw
            assert secret_name.encode() not in raw

        dl = await vault.download_file(meta["id"], owner)
        assert dl["filename"] == secret_name
        assert dl["content"] == payload
        assert dl["integrity_verified"] is True

    @pytest.mark.asyncio
    async def test_level1_otp_size_guard(self, isolated_drive):
        vault, _ = isolated_drive
        with pytest.raises(DriveError, match="Level 1 Quantum OTP"):
            await vault.upload_file("huge.bin", b"A" * (600 * 1024), "alice@qumail.com", security_level=1)

    @pytest.mark.asyncio
    async def test_level2_multichunk_aes_gcm(self, isolated_drive):
        vault, _ = isolated_drive
        owner = "bob@qumail.com"
        payload = os.urandom(3500)  # > 3 chunks with chunk_size=1024

        meta = await vault.upload_file("telemetry.bin", payload, owner, security_level=2)
        assert meta["chunk_count"] == 4
        assert meta["algorithm"] == "QKD-AES-256-GCM"

        dl = await vault.download_file(meta["id"], owner)
        assert dl["content"] == payload
        assert dl["integrity_verified"] is True

    @pytest.mark.asyncio
    async def test_level3_pqc_signature_and_tamper_detection(self, isolated_drive):
        vault, _ = isolated_drive
        owner = "carol@qumail.com"
        payload = b"Post-quantum signed blueprint " * 120  # 3600 bytes

        meta = await vault.upload_file("blueprint.pdf", payload, owner, security_level=3)
        assert meta["has_pqc_signature"] is True
        assert "Kyber768" in meta["algorithm"]

        check_ok = await vault.verify_file(meta["id"], owner)
        assert check_ok["verified"] is True
        assert check_ok["pqc_signature_valid"] is True

        # Tamper with chunk 1 on disk
        chunk_file = vault._chunk_path(meta["id"], 1)
        tampered = bytearray(chunk_file.read_bytes())
        tampered[-1] ^= 0xFF
        chunk_file.write_bytes(bytes(tampered))

        check_bad = await vault.verify_file(meta["id"], owner)
        assert check_bad["verified"] is False
        assert "tampering" in check_bad["error"].lower() or "mismatch" in check_bad["error"].lower()

        with pytest.raises(DriveIntegrityError):
            await vault.download_file(meta["id"], owner)

    @pytest.mark.asyncio
    async def test_share_links_access_code_limits_and_revocation(self, isolated_drive):
        vault, _ = isolated_drive
        owner = "alice@qumail.com"
        meta = await vault.upload_file("report.docx", b"Q4 Quantum Audit", owner, security_level=3)

        # Share protected with access code and max_downloads=1
        share = await vault.create_share(
            meta["id"],
            owner,
            recipient_email="auditor@partner.org",
            expires_in_hours=24,
            max_downloads=1,
            access_code="qu-9911",
        )
        token = share["share_token"]

        with pytest.raises(DriveAccessError, match="Access code required"):
            await vault.access_shared_file(token)

        with pytest.raises(DriveAccessError, match="Invalid access code"):
            await vault.access_shared_file(token, access_code="wrong")

        accessed = await vault.access_shared_file(token, access_code="qu-9911")
        assert accessed["content"] == b"Q4 Quantum Audit"
        assert accessed["filename"] == "report.docx"

        # Second download hits max_downloads=1
        with pytest.raises(DriveAccessError, match="download limit"):
            await vault.access_shared_file(token, access_code="qu-9911")

        # Second share -> revoke test
        share2 = await vault.create_share(meta["id"], owner)
        await vault.revoke_share(share2["id"], owner)
        with pytest.raises(DriveAccessError, match="revoked"):
            await vault.access_shared_file(share2["share_token"])

    @pytest.mark.asyncio
    async def test_rename_move_trash_restore_and_permanent_delete(self, isolated_drive):
        vault, _ = isolated_drive
        owner = "alice@qumail.com"
        folder = await vault.create_folder("Archive", owner)
        meta = await vault.upload_file("draft.txt", b"hello", owner, security_level=2)

        updated = await vault.update_file(meta["id"], owner, new_name="final.txt", folder_id=folder["id"])
        assert updated["filename"] == "final.txt"
        assert updated["folder_id"] == folder["id"]

        await vault.trash_file(meta["id"], owner)
        assert len(await vault.list_files(owner, folder_id=folder["id"])) == 0
        assert len(await vault.list_files(owner, trashed=True)) == 1

        await vault.restore_file(meta["id"], owner)
        assert len(await vault.list_files(owner, folder_id=folder["id"])) == 1

        await vault.delete_file_permanently(meta["id"], owner)
        assert not vault._chunk_path(meta["id"], 0).exists()
        with pytest.raises(DriveNotFoundError):
            await vault.get_file_metadata(meta["id"], owner)

    @pytest.mark.asyncio
    async def test_key_mismatch_file_does_not_crash_listing(self, isolated_drive, monkeypatch):
        vault, _ = isolated_drive
        owner = "alice@qumail.com"
        await vault.upload_file("legacy.pdf", b"old data", owner, security_level=2)

        # Simulate DB_ENCRYPTION_KEY rotation
        monkeypatch.setattr(settings, "db_encryption_key", "ff" * 32)
        files = await vault.list_files(owner)
        assert len(files) == 1
        assert files[0]["key_mismatch"] is True
        assert "Key Mismatch" in files[0]["filename"]

    @pytest.mark.asyncio
    async def test_google_drive_backend_upload_download_share_and_delete(self, isolated_drive):
        from drive.gdrive_storage import GoogleDriveScopeError

        vault, _ = isolated_drive
        owner = "me@gmail.com"
        remote_store = {}
        counter = {"n": 0}

        async def fake_ensure_folder(token):
            return "gdrive-folder-123"

        async def fake_upload(token, blob_name, data, parent_id):
            counter["n"] += 1
            fid = f"gd-blob-{counter['n']}"
            remote_store[fid] = data
            return fid

        async def fake_download(token, fid):
            return remote_store[fid]

        async def fake_delete(token, fid):
            remote_store.pop(fid, None)

        with patch(
            "storage.database.get_stored_accounts",
            new=AsyncMock(return_value=[{"email": owner, "provider": "gmail"}]),
        ), patch(
            "email_service.oauth2.get_valid_token",
            new=AsyncMock(return_value="ya29.fake-token"),
        ), patch("drive.vault.ensure_vault_folder", side_effect=fake_ensure_folder), patch(
            "drive.vault.upload_encrypted_blob", side_effect=fake_upload
        ), patch("drive.vault.download_encrypted_blob", side_effect=fake_download), patch(
            "drive.vault.delete_encrypted_blob", side_effect=fake_delete
        ):
            payload = b"GOOGLE-DRIVE-QUANTUM-ENCRYPTED-CONTENT" * 60
            meta = await vault.upload_file("cloud_secret.pdf", payload, owner, security_level=3)
            assert meta["storage_backend"] == "google_drive"
            assert meta["gdrive_folder_id"] == "gdrive-folder-123"
            # Zero chunk files should be stored on local disk when Google Drive is used
            assert list(vault.vault_dir.iterdir()) == []
            assert len(remote_store) == meta["chunk_count"]
            for blob in remote_store.values():
                assert payload[:20] not in blob

            dl = await vault.download_file(meta["id"], owner)
            assert dl["content"] == payload
            assert dl["pqc_signature_valid"] is True

            share = await vault.create_share(meta["id"], owner)
            shared = await vault.access_shared_file(share["share_token"])
            assert shared["content"] == payload

            await vault.delete_file_permanently(meta["id"], owner)
            assert remote_store == {}

            # Verify missing drive.file scope raises DriveAccessError
            with patch(
                "drive.vault.ensure_vault_folder",
                side_effect=GoogleDriveScopeError("Google Drive permission missing"),
            ):
                with pytest.raises(DriveAccessError, match="Google Drive permission"):
                    await vault.upload_file("blocked.txt", b"data", owner, security_level=2)


class TestQuDriveAPIRoutes:
    @pytest.fixture
    def api_client(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings, "data_dir", tmp_path)
        db_mod._db_connection = None
        from main import app

        with TestClient(app) as client:
            resp = client.post("/api/v1/auth/token", json={"app_secret": settings.api_token})
            token = resp.json()["access_token"]
            yield client, token

        db_mod._db_connection = None

    def test_drive_routes_require_auth(self, api_client):
        client, _ = api_client
        resp = client.get("/api/v1/drive/files")
        assert resp.status_code in (401, 403)

    def test_full_api_upload_verify_share_download_and_email_tandem(self, api_client):
        client, token = api_client
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Create folder
        f_resp = client.post("/api/v1/drive/folders", headers=headers, json={"name": "Vault"})
        assert f_resp.status_code == 201
        folder_id = f_resp.json()["id"]

        # 2. Upload file (Level 3 PQC)
        up_resp = client.post(
            "/api/v1/drive/files/upload",
            headers=headers,
            data={"security_level": "3", "folder_id": folder_id},
            files={"file": ("secret_plan.txt", b"Quantum Drive API Payload", "text/plain")},
        )
        assert up_resp.status_code == 201
        file_id = up_resp.json()["id"]

        # 3. Verify integrity & Dilithium signature
        v_resp = client.get(f"/api/v1/drive/files/{file_id}/verify", headers=headers)
        assert v_resp.status_code == 200
        assert v_resp.json()["verified"] is True
        assert v_resp.json()["pqc_signature_valid"] is True

        # 4. Download file
        dl_resp = client.get(f"/api/v1/drive/files/{file_id}/download", headers=headers)
        assert dl_resp.status_code == 200
        assert dl_resp.content == b"Quantum Drive API Payload"
        assert dl_resp.headers["x-qudrive-integrity"] == "verified"

        # 5. Create share & download via share token
        s_resp = client.post(
            f"/api/v1/drive/files/{file_id}/share",
            headers=headers,
            json={"expires_in_hours": 12, "max_downloads": 2, "access_code": "sec-42"},
        )
        assert s_resp.status_code == 201
        share_url = s_resp.json()["share_url"]

        shared_dl = client.get(f"{share_url}?access_code=sec-42")
        assert shared_dl.status_code == 200
        assert shared_dl.content == b"Quantum Drive API Payload"

        # 6. Tandem Email -> QuDrive (save attachment from email to drive)
        mock_email = {
            "message_id": "msg-99",
            "encrypted": False,
            "security_level": 4,
            "attachments": [
                {
                    "id": "att-1",
                    "filename": "contract_signed.pdf",
                    "content_type": "application/pdf",
                    "content": b"%PDF-1.4 mock content",
                }
            ],
        }
        with patch("api.drive.get_email_by_id", new=AsyncMock(return_value=mock_email)), patch(
            "api.drive.get_attachment_content",
            new=AsyncMock(return_value=mock_email["attachments"][0]),
        ):
            save_resp = client.post(
                "/api/v1/drive/from-email-attachment",
                headers=headers,
                json={
                    "message_id": "msg-99",
                    "attachment_id": "att-1",
                    "folder_id": folder_id,
                    "security_level": 2,
                },
            )
            assert save_resp.status_code == 201
            saved_id = save_resp.json()["id"]
            assert save_resp.json()["filename"] == "contract_signed.pdf"

        # 7. Tandem QuDrive -> Email (attach drive file directly when sending email)
        with patch("api.emails.validate_send_request", new=AsyncMock(return_value={"valid": True, "adjusted_level": 4})), patch(
            "api.emails.send_email", new=AsyncMock(return_value="sent-msg-1")
        ) as mock_send:
            email_resp = client.post(
                "/api/v1/emails/send",
                headers=headers,
                data={
                    "to": ["peer@example.com"],
                    "subject": "Attached from QuDrive",
                    "body": "See attached quantum-vaulted file.",
                    "security_level": "4",
                    "drive_file_ids": [saved_id],
                },
            )
            assert email_resp.status_code == 200
            assert email_resp.json()["success"] is True
            sent_atts = mock_send.call_args.kwargs["attachments"]
            assert len(sent_atts) == 1
            assert sent_atts[0]["filename"] == "contract_signed.pdf"
            assert sent_atts[0]["content"] == b"%PDF-1.4 mock content"

        # 8. Stats check
        stats_resp = client.get("/api/v1/drive/stats", headers=headers)
        assert stats_resp.status_code == 200
        assert stats_resp.json()["total_files"] == 2

