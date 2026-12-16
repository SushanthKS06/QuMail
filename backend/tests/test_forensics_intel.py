import asyncio
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

import storage.database as db_mod
from config import settings
from forensics.attribution import (
    build_attribution_graph,
    create_case,
    generate_forensic_report,
    list_cases,
    run_forensic_analysis,
    update_case,
    verify_custody_chain,
)
from forensics.geo_intel import analyze_domain_intel, lookup_ip_intel


@pytest.fixture
def isolated_forensics(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    db_mod._db_connection = None

    async def _init():
        await db_mod.init_database()

    asyncio.run(_init())
    yield tmp_path

    async def _close():
        if db_mod._db_connection is not None:
            await db_mod._db_connection.close()
            db_mod._db_connection = None

    asyncio.run(_close())


class TestGeoAndDomainIntel:
    @pytest.mark.asyncio
    async def test_tor_and_institutional_ip_lookup(self):
        tor_geo = await lookup_ip_intel("185.220.101.5", allow_live=False)
        assert tor_geo is not None
        assert tor_geo["is_tor"] is True
        assert tor_geo["country_code"] == "DE"
        assert tor_geo["risk_score"] >= 80

        aicte_geo = await lookup_ip_intel("14.139.55.12", allow_live=False)
        assert aicte_geo is not None
        assert aicte_geo["country_code"] == "IN"
        assert aicte_geo["is_tor"] is False
        assert aicte_geo["risk_score"] <= 15

    @pytest.mark.asyncio
    async def test_domain_intel_lookalike_vs_trusted(self):
        bad_dom = await analyze_domain_intel("secure-paypal-verify99.tk", allow_live=False)
        assert bad_dom["domain_risk_score"] >= 60
        assert len(bad_dom["notes"]) >= 2

        good_dom = await analyze_domain_intel("aicte-india.org", allow_live=False)
        assert good_dom["domain_risk_score"] == 0
        assert good_dom["dmarc_record"] is not None


class TestAttributionGraphAndCustody:
    @pytest.mark.asyncio
    async def test_campaign_clustering_graph_and_cases(self, isolated_forensics):
        eml_1 = (
            "From: PayPal Billing <billing@paypa1-support.tk>\r\n"
            "Reply-To: collector@protonmail-drop.xyz\r\n"
            "Return-Path: <bounce@194.26.135.42>\r\n"
            "Subject: Urgent: Verify your PayPal account immediately\r\n"
            "Authentication-Results: mx.qumail.com; spf=fail; dkim=fail; dmarc=fail\r\n"
            "Received: from relay.tor-exit.de ([185.220.101.10]) by mx.qumail.com with SMTP; Tue, 15 Dec 2026 11:00:00 +0000\r\n"
            "\r\nClick http://185.220.101.10/verify to re-authenticate your password!"
        )
        eml_2 = (
            "From: Microsoft Support <help@micros0ft-alert.tk>\r\n"
            "Reply-To: collector@protonmail-drop.xyz\r\n"
            "Subject: Action Required: Password Expiration Notice\r\n"
            "Authentication-Results: mx.qumail.com; spf=fail; dmarc=fail\r\n"
            "Received: from relay.tor-exit.de ([185.220.101.10]) by mx.qumail.com with SMTP; Tue, 15 Dec 2026 11:15:00 +0000\r\n"
            "\r\nVerify your credentials at http://185.220.101.10/mfa"
        )

        res1 = await run_forensic_analysis(raw_email=eml_1, actor="soc@aicte.org")
        res2 = await run_forensic_analysis(raw_email=eml_2, actor="soc@aicte.org")

        assert res1["detection"]["is_safe"] is False
        assert res1["origin_geo"]["is_tor"] is True
        assert res1["attribution"]["attribution_type"] == "anonymized_infrastructure"
        assert res1["campaign_id"] is not None
        # Second email shares origin_ip & reply_to -> correlated into same campaign!
        assert res2["campaign_id"] == res1["campaign_id"]

        graph = await build_attribution_graph()
        node_types = {n["type"] for n in graph["nodes"]}
        assert {"sender", "domain", "ip", "asn", "reply_to", "campaign", "url_domain"}.issubset(node_types)
        assert len(graph["edges"]) >= 6

        case = await create_case(
            title="Tor Credential Harvesting Campaign",
            severity="critical",
            campaign_id=res1["campaign_id"],
            summary="Linked PayPal and Microsoft phishing via 185.220.101.10",
        )
        assert set(case["analysis_ids"]) == {res1["id"], res2["id"]}
        updated = await update_case(case["id"], status_val="investigating", notes="Escalated to CERT-In")
        assert updated["status"] == "investigating"
        assert len(await list_cases()) == 1

    @pytest.mark.asyncio
    async def test_custody_chain_tamper_detection_and_pii_masking(self, isolated_forensics):
        res = await run_forensic_analysis(
            subject="Urgent Wire Transfer",
            body="Update beneficiary bank details and routing number payable today.",
            sender="director@corp.com",
            raw_headers="Authentication-Results: mx.corp.com; spf=pass; dkim=pass\r\nReceived: from mail.corp.com ([54.10.20.30]) by mx.qumail.com with ESMTPS; Tue, 15 Dec 2026 12:00:00 +0000",
        )
        assert res["attribution"]["attribution_type"] == "compromised_account"

        # Masked report check
        masked_out = await generate_forensic_report(res["id"], mask_pii=True, report_format="html")
        assert masked_out is not None
        rep = masked_out["report"]
        assert rep["privacy_masked"] is True
        assert rep["sender"].startswith("di***@")
        assert rep["origin_geo"]["ip"].endswith(".xxx.xxx")
        assert "report_pqc_signature_b64" in rep
        assert "<html" in masked_out["html"].lower()

        # Verify chain of custody before tampering
        custody_ok = await verify_custody_chain()
        assert custody_ok["valid"] is True
        assert custody_ok["total_entries"] >= 2

        # Tamper with chain_of_custody entry 1
        db = await db_mod.get_db()
        await db.execute("UPDATE chain_of_custody SET action = 'TAMPERED' WHERE seq = 1")
        await db.commit()

        custody_bad = await verify_custody_chain()
        assert custody_bad["valid"] is False
        assert 1 in custody_bad["broken_sequences"]


class TestForensicsAPIRoutes:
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

    def test_forensics_api_end_to_end(self, api_client):
        client, token = api_client
        headers = {"Authorization": f"Bearer {token}"}

        # Analyze raw email via JSON endpoint
        analyze_resp = client.post(
            "/api/v1/forensics/analyze",
            headers=headers,
            json={
                "subject": "Urgent: Reset your MFA credentials",
                "sender": "Admin Support <admin@gmail.com>",
                "body": "Click http://45.141.12.9/login immediately to verify your password.",
                "raw_headers": (
                    "Reply-To: harvest@evil.tk\r\n"
                    "Authentication-Results: mx.qumail.com; spf=fail; dmarc=fail\r\n"
                    "Received: from proxy.md ([45.141.12.9]) by mx.qumail.com with SMTP; Tue, 15 Dec 2026 14:00:00 +0000"
                ),
            },
        )
        assert analyze_resp.status_code == 201
        data = analyze_resp.json()
        analysis_id = data["id"]
        assert data["origin_geo"]["country"] == "Moldova"
        assert data["detection"]["is_safe"] is False

        # Dashboard KPI check
        dash = client.get("/api/v1/forensics/dashboard", headers=headers)
        assert dash.status_code == 200
        assert dash.json()["kpis"]["total_scanned"] == 1
        assert dash.json()["kpis"]["threats_detected"] == 1
        assert dash.json()["custody_integrity"]["valid"] is True

        # Graph endpoint
        graph = client.get("/api/v1/forensics/graph", headers=headers)
        assert graph.status_code == 200
        assert len(graph.json()["nodes"]) >= 4

        # Export masked HTML report
        rep_resp = client.get(
            f"/api/v1/forensics/reports/{analysis_id}?mask_pii=true&format=html",
            headers=headers,
        )
        assert rep_resp.status_code == 200
        assert "Evidentiary Email Forensic Report" in rep_resp.text

        # Policy update
        pol_resp = client.put(
            "/api/v1/forensics/policy",
            headers=headers,
            json={"retention_days": 180, "mask_pii_default": True},
        )
        assert pol_resp.status_code == 200
        assert pol_resp.json()["retention_days"] == 180
        assert pol_resp.json()["mask_pii_default"] is True

    def test_scan_inbox_top_and_upcoming_emails_dedup(self, api_client):
        from unittest.mock import AsyncMock, patch

        client, token = api_client
        headers = {"Authorization": f"Bearer {token}"}

        mock_inbox = [
            {
                "message_id": "101",
                "rfc_message_id": "<phish-101@evil.tk>",
                "from": "PayPal Security <support@paypa1-verify.tk>",
                "subject": "Urgent: Verify your PayPal account",
                "preview": "Click http://185.220.101.10/login to verify your password immediately.",
                "raw_headers": (
                    "Authentication-Results: mx.gmail.com; spf=fail; dmarc=fail\r\n"
                    "Received: from relay.de ([185.220.101.10]) by mx.gmail.com with SMTP; Tue, 15 Dec 2026 15:00:00 +0000"
                ),
            },
            {
                "message_id": "102",
                "rfc_message_id": "<legit-102@aicte-india.org>",
                "from": "AICTE <info@aicte-india.org>",
                "subject": "Meeting Agenda",
                "preview": "Agenda for tomorrow 10 AM.",
                "raw_headers": (
                    "Authentication-Results: mx.gmail.com; spf=pass; dkim=pass; dmarc=pass\r\n"
                    "Received: from mail.aicte-india.org ([14.139.55.12]) by mx.gmail.com with ESMTPS; Tue, 15 Dec 2026 15:05:00 +0000"
                ),
            },
        ]

        with patch(
            "storage.database.get_stored_accounts",
            new=AsyncMock(return_value=[{"email": "me@gmail.com", "provider": "gmail"}]),
        ), patch(
            "email_service.imap_handler.fetch_emails",
            new=AsyncMock(return_value=(mock_inbox, 2)),
        ):
            r1 = client.post("/api/v1/forensics/scan-inbox?limit=15", headers=headers)
            assert r1.status_code == 200
            d1 = r1.json()
            assert d1["connected"] is True
            assert d1["scanned"] == 2
            assert d1["alerts"] == 1

            # Second scan with same emails should skip already-scanned ones
            r2 = client.post("/api/v1/forensics/scan-inbox?limit=15", headers=headers)
            assert r2.status_code == 200
            assert r2.json()["scanned"] == 0
            assert r2.json()["skipped"] == 2

            # Upcoming new email arrives -> only the new one is scanned
            mock_inbox.insert(
                0,
                {
                    "message_id": "103",
                    "rfc_message_id": "<bec-103@offshore.top>",
                    "from": "CEO <ceo.exec@gmail.com>",
                    "subject": "Urgent Wire Transfer",
                    "preview": "Process payment diversion for updated invoice and bank details payable today.",
                    "raw_headers": "Received: from vps.ru ([194.26.135.42]) by mx.gmail.com with SMTP; Tue, 15 Dec 2026 16:00:00 +0000",
                },
            )
            r3 = client.post("/api/v1/forensics/scan-inbox?limit=15", headers=headers)
            assert r3.status_code == 200
            assert r3.json()["scanned"] == 1
            assert r3.json()["alerts"] == 1

    def test_trusted_allowlist_and_100_email_scan(self, api_client):
        from unittest.mock import AsyncMock, patch

        client, token = api_client
        headers = {"Authorization": f"Bearer {token}"}

        # Create an alert first
        a_resp = client.post(
            "/api/v1/forensics/analyze",
            headers=headers,
            json={
                "subject": "Urgent: Invoice payment reminder",
                "sender": "Billing <billing@partnercorp.org>",
                "body": "Please review updated invoice and bank details.",
            },
        )
        assert a_resp.status_code == 201

        # Mark partnercorp.org as Never Unsafe -> reclassifies stored alert + prevents future flags
        t_resp = client.post(
            "/api/v1/forensics/trusted",
            headers=headers,
            json={"entry_type": "domain", "value": "partnercorp.org"},
        )
        assert t_resp.status_code == 200
        assert "partnercorp.org" in t_resp.json()["trusted_domains"]

        # Verify subsequent scan from partnercorp.org scores 0.0
        a2_resp = client.post(
            "/api/v1/forensics/analyze",
            headers=headers,
            json={
                "subject": "Urgent Wire Transfer",
                "sender": "Finance <pay@partnercorp.org>",
                "body": "Wire transfer needed immediately.",
            },
        )
        assert a2_resp.status_code == 201
        assert a2_resp.json()["detection"]["score"] == 0.0
        assert a2_resp.json()["detection"]["trusted_override"] is True

        # Batch scan of 100 emails
        hundred_emails = [
            {
                "message_id": str(200 + i),
                "rfc_message_id": f"<batch-{i}@example.org>",
                "from": f"Sender {i} <user{i}@aicte-india.org>",
                "subject": f"Newsletter #{i}",
                "preview": "Weekly engineering summary.",
                "raw_headers": "Authentication-Results: mx.gmail.com; spf=pass; dkim=pass; dmarc=pass",
            }
            for i in range(100)
        ]
        with patch(
            "storage.database.get_stored_accounts",
            new=AsyncMock(return_value=[{"email": "me@gmail.com", "provider": "gmail"}]),
        ), patch(
            "email_service.imap_handler.fetch_emails",
            new=AsyncMock(return_value=(hundred_emails, 100)),
        ):
            scan_resp = client.post("/api/v1/forensics/scan-inbox?limit=100", headers=headers)
            assert scan_resp.status_code == 200
            assert scan_resp.json()["scanned"] == 100
            assert scan_resp.json()["alerts"] == 0

