"""
End-to-End Orchestration Tests:
Live Key Manager (subprocess HTTP) <-> QuMail Backend <-> QuDrive Vault <-> Email Tandem <-> SIH 26106 Forensics.
"""

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

ROOT = Path(__file__).parent.parent.parent
BACKEND_DIR = ROOT / "backend"
KM_DIR = ROOT / "key_manager"
sys.path.insert(0, str(BACKEND_DIR))

import storage.database as db_mod
from config import settings
from utils.audit_logger import audit_log


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestFullSystemOrchestration:
    def test_qkd_km_qudrive_email_and_forensics_orchestration(self, tmp_path, monkeypatch):
        km_port = _free_port()
        km_token = "e2e-orch-km-token"
        monkeypatch.setattr(settings, "data_dir", tmp_path)
        monkeypatch.setattr(settings, "km_url", f"http://127.0.0.1:{km_port}")
        monkeypatch.setattr(settings, "km_token", km_token)
        db_mod._db_connection = None
        audit_log.clear()

        env = os.environ.copy()
        env["HOST"] = "127.0.0.1"
        env["PORT"] = str(km_port)
        env["API_TOKEN"] = km_token
        env["PERSISTENCE_ENABLED"] = "false"
        env["AUDIT_ENABLED"] = "false"
        env["QUMAIL_DEV_MODE"] = "1"
        env["INITIAL_OTP_POOL_BYTES"] = "65536"
        env["INITIAL_AES_KEYS"] = "50"

        km_log_path = tmp_path / "km.log"
        km_log_file = open(km_log_path, "w", encoding="utf-8")
        km_proc = subprocess.Popen(
            [sys.executable, "main.py"],
            cwd=str(KM_DIR),
            env=env,
            stdout=km_log_file,
            stderr=subprocess.STDOUT,
        )

        try:
            # Wait for live Key Manager HTTP healthcheck
            ready = False
            for _ in range(40):
                try:
                    r = httpx.get(f"http://127.0.0.1:{km_port}/health", timeout=0.5)
                    if r.status_code == 200:
                        ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.25)
            assert ready, "Key Manager failed to become ready in time"

            from main import app as backend_app

            with TestClient(backend_app) as client:
                # 1. Authenticate
                tok_resp = client.post("/api/v1/auth/token", json={"app_secret": settings.api_token})
                assert tok_resp.status_code == 200
                headers = {"Authorization": f"Bearer {tok_resp.json()['access_token']}"}

                # 2. Check live Key Manager connectivity via Backend Security Status
                sec_resp = client.get("/api/v1/security/status", headers=headers)
                assert sec_resp.status_code == 200
                assert sec_resp.json()["km_connected"] is True

                # 3. Upload classified dossier to QuDrive using live QKD KM (Level 3 Kyber-768 + Dilithium3)
                secret_payload = b"CLASSIFIED-QKD-QUMAIL-DOSSIER-2026"
                up = client.post(
                    "/api/v1/drive/files/upload",
                    headers=headers,
                    data={"security_level": "3"},
                    files={"file": ("dossier.txt", secret_payload, "text/plain")},
                )
                assert up.status_code == 201
                drive_file = up.json()
                assert drive_file["qkd_source"] == "qkd_km"
                assert drive_file["has_pqc_signature"] is True

                # 4. Send QuMail email attaching the QuDrive file in tandem (Level 2 QKD AES)
                with patch(
                    "api.emails.validate_send_request",
                    new=AsyncMock(return_value={"valid": True, "adjusted_level": 2}),
                ), patch("api.emails.send_email", new=AsyncMock(return_value="e2e-msg-1")) as mock_send:
                    send_resp = client.post(
                        "/api/v1/emails/send",
                        headers=headers,
                        data={
                            "to": ["partner@aicte-india.org"],
                            "subject": "Quantum Vault Dossier",
                            "body": "Encrypted dossier attached via QuDrive.",
                            "security_level": "2",
                            "drive_file_ids": [drive_file["id"]],
                        },
                    )
                    assert send_resp.status_code == 200
                    assert send_resp.json()["success"] is True, f"send failed: {send_resp.json()} | km_log:\n{km_log_path.read_text()}"
                    assert len(mock_send.call_args.kwargs["attachments"]) == 1

                # 5. Simulate incoming suspicious BEC email inspected via Forensics Pipeline
                suspicious_eml = (
                    "From: CFO Executive <cfo.urgent@gmail.com>\r\n"
                    "Reply-To: wire.desk@offshore-pay.top\r\n"
                    "Return-Path: <mailer@194.26.135.42>\r\n"
                    "Subject: Urgent: Payment Diversion & Updated Invoice #4401\r\n"
                    "Authentication-Results: mx.qumail.com; spf=fail; dkim=fail; dmarc=fail\r\n"
                    "Received: from vps.ru ([194.26.135.42]) by mx.qumail.com with SMTP; Tue, 15 Dec 2026 16:00:00 +0000\r\n"
                    "\r\nPlease process wire transfer to the new beneficiary bank details payable today."
                )
                f_resp = client.post(
                    "/api/v1/forensics/analyze",
                    headers=headers,
                    json={"raw_email": suspicious_eml},
                )
                assert f_resp.status_code == 201
                analysis = f_resp.json()
                assert analysis["detection"]["is_safe"] is False
                assert analysis["origin_geo"]["ip"] == "194.26.135.42"
                assert analysis["origin_geo"]["country"] == "Russia"

                # 6. Escalate to Investigative Case & Verify Chain-of-Custody
                case_resp = client.post(
                    "/api/v1/forensics/cases",
                    headers=headers,
                    json={
                        "title": "Executive BEC Payment Diversion",
                        "severity": "critical",
                        "campaign_id": analysis["campaign_id"],
                    },
                )
                assert case_resp.status_code == 201
                case_id = case_resp.json()["id"]

                custody_resp = client.get("/api/v1/forensics/custody/verify", headers=headers)
                assert custody_resp.status_code == 200
                assert custody_resp.json()["valid"] is True
                assert custody_resp.json()["total_entries"] >= 2

                # 7. Export Masked Evidentiary Report
                rep_resp = client.get(
                    f"/api/v1/forensics/reports/{analysis['id']}?mask_pii=true&format=json",
                    headers=headers,
                )
                assert rep_resp.status_code == 200
                assert rep_resp.json()["privacy_masked"] is True
                assert rep_resp.json()["custody_verified"] is True

                # 8. Security Audit Invariant: verify audit_log never contains plaintext payload
                for ev in audit_log.get_recent_events(100):
                    assert "CLASSIFIED-QKD-QUMAIL-DOSSIER-2026" not in str(ev)

                assert case_id.startswith("CASE-")
        finally:
            km_proc.terminate()
            try:
                km_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                km_proc.kill()
            km_log_file.close()
            db_mod._db_connection = None
