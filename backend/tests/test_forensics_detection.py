import sys
from pathlib import Path

backend_path = Path(__file__).parent.parent
sys.path.insert(0, str(backend_path))

from extensions.ai_sentinel import ai_sentinel
from forensics.header_analyzer import analyze_headers, parse_raw_email


class TestAISentinelV2:
    def test_legitimate_email(self):
        res = ai_sentinel.analyze_forensic(
            subject="Engineering Standup Agenda",
            body="Hi team, please review the architecture notes before tomorrow at 10 AM.",
            sender="colleague@aicte-india.org",
        )
        assert res["is_safe"] is True
        assert res["classification"] == "legitimate"
        assert res["score"] < 30

    def test_phishing_with_obfuscated_url_and_html_mismatch(self):
        html = '<p>Click <a href="http://185.220.101.44/login?token=abc">https://paypal.com/verify</a> now!</p>'
        res = ai_sentinel.analyze_forensic(
            subject="Urgent: Your PayPal account has been suspended",
            body="Security alert: verify your password immediately within 24 hours at http://185.220.101.44/login",
            sender="PayPal Security <support@paypa1-verify.tk>",
            html_body=html,
        )
        assert res["is_safe"] is False
        assert res["score"] >= 60
        assert res["classification"] in ("phishing", "impersonated")
        assert any(f["type"] == "anchor_href_mismatch" for f in res["url_findings"])
        assert any(f["type"] == "ip_literal_url" for f in res["url_findings"])
        assert len(res["spoofing_indicators"]) >= 1

    def test_bec_payment_diversion_and_dangerous_attachment(self):
        res = ai_sentinel.analyze_forensic(
            subject="Urgent: Updated Invoice & Wire Transfer Instructions",
            body=(
                "Keep this confidential. Please process payment diversion to our new beneficiary "
                "bank details and SWIFT routing number payable today for overdue invoice #9921."
            ),
            sender="CEO Office <ceo.director@gmail.com>",
            attachments=[{"filename": "updated_invoice.pdf.exe", "content_type": "application/octet-stream", "size": 45000}],
        )
        assert res["is_safe"] is False
        assert res["classification"] == "fraud_bec"
        assert len(res["bec_patterns"]) >= 1
        assert len(res["attachment_findings"]) == 1

    def test_verified_safe_domain_requires_valid_auth_and_never_false_flags(self):
        # Genuine Google security alert with SPF+DKIM+DMARC pass cannot be marked unsafe
        res_ok = ai_sentinel.analyze_forensic(
            subject="Security alert: New sign-in on your Google Account",
            body="Verify your account activity immediately if this was not you.",
            sender="Google <no-reply@accounts.google.com>",
            auth_info={"spf": "pass", "dkim": "pass", "dmarc": "pass", "spf_aligned": True, "dkim_aligned": True},
        )
        assert res_ok["is_safe"] is True
        assert res_ok["score"] == 0.0
        assert res_ok["classification"] == "legitimate"
        assert res_ok["trusted_override"] is True

        # Spoofed Google email failing SPF/DKIM MUST still be caught as unsafe!
        res_spoof = ai_sentinel.analyze_forensic(
            subject="Security alert: Verify your password immediately",
            body="Click http://185.220.101.10/google-login to confirm credentials.",
            sender="Google <no-reply@accounts.google.com>",
            header_risk_score=75.0,
            auth_info={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
        )
        assert res_spoof["is_safe"] is False
        assert res_spoof["trusted_override"] is False
        assert res_spoof["score"] >= 50

    def test_user_trusted_allowlist_never_unsafe(self):
        res = ai_sentinel.analyze_forensic(
            subject="Urgent: Invoice & Bank Details Update",
            body="Please process wire transfer for invoice #500.",
            sender="Finance Team <finance@trustedpartner.org>",
            trusted_domains=["trustedpartner.org"],
        )
        assert res["is_safe"] is True
        assert res["score"] == 0.0
        assert res["trusted_override"] is True


class TestHeaderAnalyzer:
    def test_valid_aligned_headers(self):
        raw = (
            "From: Alice <alice@aicte-india.org>\r\n"
            "To: bob@qumail.com\r\n"
            "Return-Path: <bounce@aicte-india.org>\r\n"
            "Message-ID: <12345@mail.aicte-india.org>\r\n"
            "DKIM-Signature: v=1; a=rsa-sha256; d=aicte-india.org; s=sel1;\r\n"
            "Authentication-Results: mx.qumail.com; spf=pass smtp.mailfrom=aicte-india.org; dkim=pass; dmarc=pass\r\n"
            "Received: from mail.aicte-india.org ([203.0.113.10]) by mx.qumail.com with ESMTPS; Tue, 15 Dec 2026 10:02:00 +0000\r\n"
            "Received: from client.aicte-india.org ([198.51.100.25]) by mail.aicte-india.org with ESMTPS; Tue, 15 Dec 2026 10:00:00 +0000\r\n"
            "\r\nHello Bob!"
        )
        parsed = parse_raw_email(raw)
        hdr = analyze_headers(parsed["message"])
        assert hdr["from_domain"] == "aicte-india.org"
        assert hdr["authentication"]["spf"] == "pass"
        assert hdr["authentication"]["dkim"] == "pass"
        assert hdr["authentication"]["dmarc"] == "pass"
        assert hdr["authentication"]["spf_aligned"] is True
        assert hdr["authentication"]["dkim_aligned"] is True
        assert hdr["originating_ip"] == "198.51.100.25"
        assert len(hdr["relay_hops"]) == 2
        assert hdr["relay_hops"][0]["hop"] == 1
        assert hdr["header_risk_score"] == 0

    def test_spoofed_headers_and_forged_hop_timestamp(self):
        raw = (
            "From: Microsoft Billing <billing@microsoft.com>\r\n"
            "Reply-To: attacker@evil-collector.xyz\r\n"
            "Return-Path: <mailer@compromised-host.ru>\r\n"
            "Message-ID: <fake@localhost.localdomain>\r\n"
            "X-Originating-IP: [185.220.101.9]\r\n"
            "Authentication-Results: mx.qumail.com; spf=fail smtp.mailfrom=compromised-host.ru; dkim=fail; dmarc=fail\r\n"
            "Received: from relay2.ru ([91.210.10.5]) by mx.qumail.com with SMTP; Tue, 15 Dec 2026 09:00:00 +0000\r\n"
            "Received: from origin.ru ([194.26.135.42]) by relay2.ru with SMTP; Tue, 15 Dec 2026 10:30:00 +0000\r\n"
            "\r\nVerify now!"
        )
        hdr = analyze_headers(raw)
        anomaly_types = {a["type"] for a in hdr["anomalies"]}
        assert "spf_failure" in anomaly_types
        assert "dkim_failure" in anomaly_types
        assert "dmarc_failure" in anomaly_types
        assert "reply_to_mismatch" in anomaly_types
        assert "return_path_mismatch" in anomaly_types
        assert "timestamp_regression" in anomaly_types
        assert "origin_ip_conflict" in anomaly_types
        assert hdr["originating_ip"] == "194.26.135.42"
        assert hdr["header_risk_score"] >= 80

