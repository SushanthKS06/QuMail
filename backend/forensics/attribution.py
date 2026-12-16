"""
Identity Correlation, Graph Attribution, Case Management & Chain-of-Custody (SIH PS 26106).

Orchestrates full email forensic ingestion, IOC clustering, graph correlation,
confidence-based actor/infrastructure attribution, PII masking compliance,
and tamper-evident Dilithium3-signed chain-of-custody records.
"""

import base64
import hashlib
import html
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from uuid import uuid4

from crypto_engine.pqc import dilithium_sign, dilithium_verify, generate_dilithium_keypair
from extensions.ai_sentinel import ai_sentinel
from forensics.geo_intel import analyze_domain_intel, lookup_ip_intel, trace_relay_geo
from forensics.header_analyzer import analyze_headers, parse_raw_email
from storage.database import get_db, get_settings, save_setting

logger = logging.getLogger(__name__)

# Process-level Dilithium3 signing keypair for chain-of-custody & forensic reports
_CUSTODY_PQC_KEYS: Optional[Tuple[bytes, bytes]] = None


def _get_custody_signing_keys() -> Tuple[bytes, bytes]:
    global _CUSTODY_PQC_KEYS
    if _CUSTODY_PQC_KEYS is None:
        _CUSTODY_PQC_KEYS = generate_dilithium_keypair()
    return _CUSTODY_PQC_KEYS


def _mask_email(addr: Optional[str]) -> Optional[str]:
    if not addr or "@" not in addr:
        return addr
    local, domain = addr.split("@", 1)
    if len(local) <= 2:
        return f"**@{domain}"
    return f"{local[:2]}***@{domain}"


def _mask_ip(ip_str: Optional[str]) -> Optional[str]:
    if not ip_str:
        return ip_str
    if "." in ip_str:
        parts = ip_str.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.xxx.xxx"
    if ":" in ip_str:
        return ip_str.split(":")[0] + ":****::****"
    return ip_str


async def get_forensics_policy() -> Dict[str, Any]:
    all_settings = await get_settings()
    policy = all_settings.get("forensics_policy", {})
    return {
        "retention_days": int(policy.get("retention_days", 90)),
        "mask_pii_default": bool(policy.get("mask_pii_default", False)),
        "auto_alert_threshold": float(policy.get("auto_alert_threshold", 55.0)),
        "allow_live_geo_lookup": bool(policy.get("allow_live_geo_lookup", False)),
        "trusted_senders": list(policy.get("trusted_senders", [])),
        "trusted_domains": list(policy.get("trusted_domains", [])),
    }


async def update_forensics_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    current = await get_forensics_policy()
    updated = {
        "retention_days": max(1, min(3650, int(policy.get("retention_days", current["retention_days"])))),
        "mask_pii_default": bool(policy.get("mask_pii_default", current["mask_pii_default"])),
        "auto_alert_threshold": max(10.0, min(95.0, float(policy.get("auto_alert_threshold", current["auto_alert_threshold"])))),
        "allow_live_geo_lookup": bool(policy.get("allow_live_geo_lookup", current["allow_live_geo_lookup"])),
        "trusted_senders": sorted({s.lower().strip() for s in policy.get("trusted_senders", current["trusted_senders"]) if s and s.strip()}),
        "trusted_domains": sorted({d.lower().strip().lstrip("@") for d in policy.get("trusted_domains", current["trusted_domains"]) if d and d.strip()}),
    }
    await save_setting("forensics_policy", updated)
    await record_custody_event("system", "POLICY_UPDATE", "forensics_policy", updated)
    return updated


async def add_trusted_entry(entry_type: str, value: str, actor: str = "analyst@qumail.com") -> Dict[str, Any]:
    """Mark a sender email or domain as 'Never Unsafe' and clear existing alerts for it."""
    clean = value.lower().strip().lstrip("@")
    if not clean:
        raise ValueError("Trusted sender or domain value cannot be empty")
    policy = await get_forensics_policy()
    key = "trusted_senders" if entry_type == "sender" else "trusted_domains"
    if clean not in policy[key]:
        policy[key].append(clean)
    updated = await update_forensics_policy(policy)

    # Re-mark existing stored alerts from this trusted sender/domain as legitimate
    db = await get_db()
    if entry_type == "sender":
        await db.execute(
            """
            UPDATE forensic_analyses
            SET classification = 'legitimate', risk_score = 0.0, attribution_type = 'legitimate_sender'
            WHERE lower(sender) LIKE ?
            """,
            (f"%{clean}%",),
        )
    else:
        await db.execute(
            """
            UPDATE forensic_analyses
            SET classification = 'legitimate', risk_score = 0.0, attribution_type = 'legitimate_sender'
            WHERE lower(sender_domain) = ?
            """,
            (clean,),
        )
    await db.commit()
    await record_custody_event(actor, "TRUSTED_ALLOWLIST_ADD", clean, {"type": entry_type})
    return updated


async def remove_trusted_entry(entry_type: str, value: str) -> Dict[str, Any]:
    clean = value.lower().strip().lstrip("@")
    policy = await get_forensics_policy()
    key = "trusted_senders" if entry_type == "sender" else "trusted_domains"
    policy[key] = [v for v in policy[key] if v != clean]
    return await update_forensics_policy(policy)


# ------------------------------------------------------------------
# Tamper-Evident Chain of Custody
# ------------------------------------------------------------------

async def record_custody_event(
    actor: str,
    action: str,
    target_id: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    db = await get_db()
    cursor = await db.execute(
        "SELECT seq, entry_hash FROM chain_of_custody ORDER BY seq DESC LIMIT 1"
    )
    last = await cursor.fetchone()
    seq = (last["seq"] + 1) if last else 1
    prev_hash = last["entry_hash"] if last else ("0" * 64)

    ts = datetime.now(timezone.utc).isoformat()
    details_json = json.dumps(details or {}, sort_keys=True)
    payload_str = f"{seq}|{prev_hash}|{ts}|{actor}|{action}|{target_id}|{details_json}"
    entry_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    pub_key, sec_key = _get_custody_signing_keys()
    sig = dilithium_sign(entry_hash.encode("utf-8"), sec_key)

    entry_id = str(uuid4())
    await db.execute(
        """
        INSERT INTO chain_of_custody (
            id, seq, prev_hash, entry_hash, actor, action, target_id,
            details_json, signature_b64, public_key_b64, timestamp
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            seq,
            prev_hash,
            entry_hash,
            actor,
            action,
            target_id,
            details_json,
            base64.b64encode(sig).decode("ascii"),
            base64.b64encode(pub_key).decode("ascii"),
            ts,
        ),
    )
    await db.commit()
    return {
        "id": entry_id,
        "seq": seq,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "actor": actor,
        "action": action,
        "target_id": target_id,
        "timestamp": ts,
    }


async def verify_custody_chain() -> Dict[str, Any]:
    db = await get_db()
    cursor = await db.execute("SELECT * FROM chain_of_custody ORDER BY seq ASC")
    rows = await cursor.fetchall()

    expected_prev = "0" * 64
    broken_links: List[int] = []

    for row in rows:
        if row["prev_hash"] != expected_prev:
            broken_links.append(row["seq"])
            continue
        payload_str = (
            f"{row['seq']}|{row['prev_hash']}|{row['timestamp']}|"
            f"{row['actor']}|{row['action']}|{row['target_id']}|{row['details_json']}"
        )
        recomputed = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
        if recomputed != row["entry_hash"]:
            broken_links.append(row["seq"])
            continue
        if row["signature_b64"] and row["public_key_b64"]:
            ok = dilithium_verify(
                row["entry_hash"].encode("utf-8"),
                base64.b64decode(row["signature_b64"]),
                base64.b64decode(row["public_key_b64"]),
            )
            if not ok:
                broken_links.append(row["seq"])
                continue
        expected_prev = row["entry_hash"]

    return {
        "valid": len(broken_links) == 0,
        "total_entries": len(rows),
        "broken_sequences": broken_links,
        "latest_hash": expected_prev if rows else None,
    }


async def list_custody_events(limit: int = 50) -> List[Dict[str, Any]]:
    db = await get_db()
    cursor = await db.execute(
        "SELECT * FROM chain_of_custody ORDER BY seq DESC LIMIT ?",
        (limit,),
    )
    rows = await cursor.fetchall()
    return [
        {
            "id": r["id"],
            "seq": r["seq"],
            "prev_hash": r["prev_hash"],
            "entry_hash": r["entry_hash"],
            "actor": r["actor"],
            "action": r["action"],
            "target_id": r["target_id"],
            "details": json.loads(r["details_json"] or "{}"),
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]


# ------------------------------------------------------------------
# IOC Extraction, Attribution & Forensic Ingestion
# ------------------------------------------------------------------

def _assess_attribution(
    detection: Dict[str, Any],
    header_analysis: Dict[str, Any],
    origin_geo: Optional[Dict[str, Any]],
    domain_intel: Dict[str, Any],
) -> Dict[str, Any]:
    classification = detection["classification"]
    auth = header_analysis["authentication"]
    anomalies = {a["type"] for a in header_analysis["anomalies"]}
    reasoning: List[str] = []

    if classification == "legitimate" and header_analysis["header_risk_score"] < 20:
        return {
            "attribution_type": "legitimate_sender",
            "confidence": 90.0,
            "reasoning": ["Authentication alignment and content patterns match legitimate traffic."],
        }

    if origin_geo and (origin_geo.get("is_tor") or origin_geo.get("is_vpn") or origin_geo.get("is_proxy")):
        reasoning.append(
            f"Origin IP {origin_geo['ip']} maps to anonymizing infrastructure ({origin_geo['isp']})"
        )
        if "spf_failure" in anomalies or "dmarc_failure" in anomalies:
            reasoning.append("Combined with SPF/DMARC failure indicating concealed malicious relay")
        return {
            "attribution_type": "anonymized_infrastructure",
            "confidence": 84.0 if origin_geo.get("is_tor") else 76.0,
            "reasoning": reasoning,
        }

    if (
        "spf_failure" in anomalies
        or "dkim_failure" in anomalies
        or "dmarc_failure" in anomalies
        or "return_path_mismatch" in anomalies
        or detection["spoofing_indicators"]
    ):
        reasoning.append("Sender authentication failures or lookalike domain spoofing detected")
        if "reply_to_mismatch" in anomalies:
            reasoning.append("External Reply-To redirection indicates spoofed identity harvesting replies")
        return {
            "attribution_type": "spoofed_domain",
            "confidence": 85.0,
            "reasoning": reasoning,
        }

    if auth.get("spf") == "pass" and auth.get("dkim") == "pass" and detection["score"] >= 45:
        reasoning.append("Valid SPF/DKIM from sender domain combined with high-risk BEC/phishing content")
        reasoning.append("Pattern strongly indicates a compromised legitimate mailbox or hijacked credentials")
        return {
            "attribution_type": "compromised_account",
            "confidence": 78.0,
            "reasoning": reasoning,
        }

    if domain_intel.get("domain_risk_score", 0) >= 40 or (origin_geo and origin_geo.get("risk_score", 0) >= 50):
        reasoning.append("Originating domain/hosting profile exhibits dedicated malicious infrastructure indicators")
        return {
            "attribution_type": "malicious_actor_infrastructure",
            "confidence": 74.0,
            "reasoning": reasoning,
        }

    return {
        "attribution_type": "malicious_actor_infrastructure" if detection["score"] >= 50 else "legitimate_sender",
        "confidence": 62.0,
        "reasoning": ["Correlated heuristic, header, and infrastructure risk indicators."],
    }


async def _upsert_ioc(ioc_type: str, ioc_value: str, severity: str, analysis_id: str) -> int:
    if not ioc_value:
        return 0
    db = await get_db()
    now = datetime.now(timezone.utc).isoformat()
    cursor = await db.execute(
        "SELECT id, occurrence_count FROM forensic_iocs WHERE ioc_type = ? AND ioc_value = ?",
        (ioc_type, ioc_value),
    )
    existing = await cursor.fetchone()
    if existing:
        new_count = existing["occurrence_count"] + 1
        await db.execute(
            "UPDATE forensic_iocs SET last_seen = ?, occurrence_count = ?, severity = ? WHERE id = ?",
            (now, new_count, severity, existing["id"]),
        )
        await db.commit()
        return new_count

    await db.execute(
        """
        INSERT INTO forensic_iocs (id, ioc_type, ioc_value, severity, first_seen, last_seen, occurrence_count, source_analysis_id)
        VALUES (?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (str(uuid4()), ioc_type, ioc_value, severity, now, now, analysis_id),
    )
    await db.commit()
    return 1


async def _resolve_campaign_id(
    origin_ip: Optional[str],
    reply_to: Optional[str],
    sender_domain: str,
    url_domains: List[str],
    classification: str,
) -> Optional[str]:
    if classification == "legitimate":
        return None
    db = await get_db()

    # Correlate with prior non-legitimate analyses sharing origin_ip or reply_to or sender_domain
    if origin_ip:
        cur = await db.execute(
            "SELECT campaign_id FROM forensic_analyses WHERE origin_ip = ? AND campaign_id IS NOT NULL LIMIT 1",
            (origin_ip,),
        )
        row = await cur.fetchone()
        if row:
            return row["campaign_id"]

    if reply_to:
        cur = await db.execute(
            "SELECT campaign_id FROM forensic_analyses WHERE reply_to = ? AND campaign_id IS NOT NULL LIMIT 1",
            (reply_to,),
        )
        row = await cur.fetchone()
        if row:
            return row["campaign_id"]

    if sender_domain:
        cur = await db.execute(
            "SELECT campaign_id FROM forensic_analyses WHERE sender_domain = ? AND campaign_id IS NOT NULL LIMIT 1",
            (sender_domain,),
        )
        row = await cur.fetchone()
        if row:
            return row["campaign_id"]

    seed = f"{origin_ip or ''}|{reply_to or ''}|{sender_domain}|{','.join(sorted(url_domains))}|{classification}"
    return "CMP-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()


async def run_forensic_analysis(
    *,
    raw_email: Optional[str] = None,
    subject: str = "",
    body: str = "",
    sender: str = "",
    raw_headers: str = "",
    html_body: Optional[str] = None,
    attachments: Optional[List[Dict[str, Any]]] = None,
    message_id: Optional[str] = None,
    actor: str = "analyst@qumail.com",
    persist: bool = True,
) -> Dict[str, Any]:
    """Execute full SIH 26106 forensic pipeline and optionally persist + record custody."""
    policy = await get_forensics_policy()
    allow_live = policy["allow_live_geo_lookup"]

    if raw_email:
        parsed = parse_raw_email(raw_email)
        subject = subject or parsed["subject"]
        body = body or parsed["body"]
        sender = sender or parsed["from"]
        html_body = html_body or parsed["html_body"]
        attachments = attachments or parsed["attachments"]
        header_analysis = analyze_headers(parsed["message"])
        evidence_bytes = raw_email.encode("utf-8", errors="replace")
    else:
        synthetic_hdr = raw_headers.strip()
        if synthetic_hdr:
            if "from:" not in synthetic_hdr.lower() and sender:
                synthetic_hdr = f"From: {sender}\r\n" + synthetic_hdr
            header_analysis = analyze_headers(synthetic_hdr + "\r\n\r\n" + (body or ""))
        else:
            header_analysis = analyze_headers(f"From: {sender}\r\nSubject: {subject}\r\n\r\n{body or ''}")
        evidence_bytes = json.dumps(
            {"subject": subject, "sender": sender, "body": body, "raw_headers": raw_headers},
            sort_keys=True,
        ).encode("utf-8")

    evidence_sha256 = hashlib.sha256(evidence_bytes).hexdigest()
    sender_effective = sender or header_analysis.get("from_email") or ""
    sender_domain = header_analysis.get("from_domain") or ""

    # GeoLocation & Relay Path Trace
    traced_hops = await trace_relay_geo(header_analysis["relay_hops"], allow_live=allow_live)
    header_analysis["relay_hops"] = traced_hops

    origin_ip = header_analysis.get("originating_ip")
    origin_geo = await lookup_ip_intel(origin_ip, allow_live=allow_live) if origin_ip else None
    domain_intel = await analyze_domain_intel(sender_domain, allow_live=allow_live)

    # Combine header + infra + domain risk for AI Sentinel
    infra_risk = origin_geo["risk_score"] if origin_geo else 0
    combined_proto_risk = min(100.0, header_analysis["header_risk_score"] * 0.7 + infra_risk * 0.25 + domain_intel["domain_risk_score"] * 0.25)

    detection = ai_sentinel.analyze_forensic(
        subject=subject,
        body=body,
        sender=sender_effective,
        html_body=html_body,
        attachments=attachments,
        header_risk_score=combined_proto_risk,
        auth_info=header_analysis["authentication"],
        trusted_senders=policy.get("trusted_senders", []),
        trusted_domains=policy.get("trusted_domains", []),
    )

    attribution = _assess_attribution(detection, header_analysis, origin_geo, domain_intel)
    url_domains = list({(urlparse(u).hostname or "").lower() for u in detection["urls"] if urlparse(u).hostname})

    analysis_id = str(uuid4())
    campaign_id = await _resolve_campaign_id(
        origin_ip,
        header_analysis.get("reply_to"),
        sender_domain,
        url_domains,
        detection["classification"],
    )

    # Correlate & store IOCs
    correlated_iocs: List[Dict[str, Any]] = []
    if detection["classification"] != "legitimate":
        sev = "high" if detection["score"] >= 65 else "medium"
        for ioc_type, val in [
            ("ip", origin_ip),
            ("domain", sender_domain),
            ("reply_to", header_analysis.get("reply_to")),
            *[("url_domain", ud) for ud in url_domains[:5]],
        ]:
            if val:
                count = await _upsert_ioc(ioc_type, val, sev, analysis_id)
                correlated_iocs.append({"type": ioc_type, "value": val, "seen_count": count, "severity": sev})

    result = {
        "id": analysis_id,
        "message_id": message_id or header_analysis.get("message_id") or analysis_id,
        "subject": subject or "(No Subject)",
        "sender": sender_effective,
        "sender_domain": sender_domain,
        "reply_to": header_analysis.get("reply_to"),
        "detection": detection,
        "header_analysis": header_analysis,
        "origin_geo": origin_geo,
        "domain_intel": domain_intel,
        "attribution": attribution,
        "campaign_id": campaign_id,
        "correlated_iocs": correlated_iocs,
        "evidence_sha256": evidence_sha256,
        "alert_triggered": detection["score"] >= policy["auto_alert_threshold"],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }

    if persist:
        db = await get_db()
        await db.execute(
            """
            INSERT INTO forensic_analyses (
                id, message_id, subject, sender, sender_domain, reply_to,
                origin_ip, origin_country, origin_city, classification,
                risk_score, confidence, attribution_type, campaign_id,
                evidence_sha256, analysis_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                analysis_id,
                result["message_id"],
                result["subject"],
                result["sender"],
                sender_domain,
                result["reply_to"],
                origin_ip,
                origin_geo["country"] if origin_geo else None,
                origin_geo["city"] if origin_geo else None,
                detection["classification"],
                detection["score"],
                detection["confidence"],
                attribution["attribution_type"],
                campaign_id,
                evidence_sha256,
                json.dumps(result),
                result["analyzed_at"],
            ),
        )
        await db.commit()
        await record_custody_event(
            actor=actor,
            action="FORENSIC_ANALYZE",
            target_id=analysis_id,
            details={
                "classification": detection["classification"],
                "risk_score": detection["score"],
                "evidence_sha256": evidence_sha256[:16],
                "campaign_id": campaign_id,
            },
        )

    return result


# ------------------------------------------------------------------
# Dashboard, Graph Correlation, Case Management & Reporting
# ------------------------------------------------------------------

async def list_analyses(limit: int = 50, classification: Optional[str] = None) -> List[Dict[str, Any]]:
    db = await get_db()
    if classification:
        cursor = await db.execute(
            "SELECT * FROM forensic_analyses WHERE classification = ? ORDER BY created_at DESC LIMIT ?",
            (classification, limit),
        )
    else:
        cursor = await db.execute(
            "SELECT * FROM forensic_analyses ORDER BY created_at DESC LIMIT ?",
            (limit,),
        )
    rows = await cursor.fetchall()
    return [
        {
            "id": r["id"],
            "message_id": r["message_id"],
            "subject": r["subject"],
            "sender": r["sender"],
            "sender_domain": r["sender_domain"],
            "origin_ip": r["origin_ip"],
            "origin_country": r["origin_country"],
            "origin_city": r["origin_city"],
            "classification": r["classification"],
            "risk_score": r["risk_score"],
            "confidence": r["confidence"],
            "attribution_type": r["attribution_type"],
            "campaign_id": r["campaign_id"],
            "evidence_sha256": r["evidence_sha256"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


async def get_analysis_by_id(analysis_id: str) -> Optional[Dict[str, Any]]:
    db = await get_db()
    cursor = await db.execute(
        "SELECT analysis_json FROM forensic_analyses WHERE id = ? OR message_id = ? LIMIT 1",
        (analysis_id, analysis_id),
    )
    row = await cursor.fetchone()
    if not row:
        return None
    return json.loads(row["analysis_json"])


async def get_dashboard_summary() -> Dict[str, Any]:
    db = await get_db()
    cursor = await db.execute(
        """
        SELECT
            COUNT(*) as total_scanned,
            SUM(CASE WHEN risk_score >= 45 THEN 1 ELSE 0 END) as threats_detected,
            SUM(CASE WHEN classification = 'phishing' THEN 1 ELSE 0 END) as phishing_count,
            SUM(CASE WHEN classification = 'fraud_bec' THEN 1 ELSE 0 END) as bec_count,
            SUM(CASE WHEN classification = 'impersonated' THEN 1 ELSE 0 END) as impersonated_count,
            COUNT(DISTINCT campaign_id) as active_campaigns
        FROM forensic_analyses
        """
    )
    stats = await cursor.fetchone()

    ioc_cur = await db.execute("SELECT COUNT(*) as cnt FROM forensic_iocs")
    ioc_row = await ioc_cur.fetchone()

    case_cur = await db.execute("SELECT COUNT(*) as cnt FROM forensic_cases WHERE status != 'closed'")
    case_row = await case_cur.fetchone()

    recent = await list_analyses(limit=100)
    alerts = [a for a in recent if a["risk_score"] >= 45]
    custody = await verify_custody_chain()

    return {
        "kpis": {
            "total_scanned": stats["total_scanned"] or 0,
            "threats_detected": stats["threats_detected"] or 0,
            "phishing_count": stats["phishing_count"] or 0,
            "bec_count": stats["bec_count"] or 0,
            "impersonated_count": stats["impersonated_count"] or 0,
            "active_campaigns": stats["active_campaigns"] or 0,
            "tracked_iocs": ioc_row["cnt"] or 0,
            "open_cases": case_row["cnt"] or 0,
        },
        "recent_alerts": alerts[:10],
        "recent_analyses": recent,
        "custody_integrity": custody,
    }


async def build_attribution_graph(limit: int = 80) -> Dict[str, Any]:
    db = await get_db()
    cursor = await db.execute(
        "SELECT analysis_json FROM forensic_analyses ORDER BY created_at DESC LIMIT ?",
        (limit,),
    )
    rows = await cursor.fetchall()

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def _add_node(nid: str, label: str, ntype: str, risk: float = 0.0):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "type": ntype, "risk": risk}

    def _add_edge(src: str, dst: str, rel: str):
        key = (src, dst, rel)
        if key in edges:
            edges[key]["weight"] += 1
        else:
            edges[key] = {"source": src, "target": dst, "relation": rel, "weight": 1}

    for r in rows:
        item = json.loads(r["analysis_json"])
        risk = float(item["detection"]["score"])
        sender_id = f"sender:{item['sender']}" if item.get("sender") else None
        domain_id = f"domain:{item['sender_domain']}" if item.get("sender_domain") else None
        ip = item.get("origin_geo", {}).get("ip") if item.get("origin_geo") else None
        ip_id = f"ip:{ip}" if ip else None
        asn = item.get("origin_geo", {}).get("asn") if item.get("origin_geo") else None
        asn_id = f"asn:{asn}" if asn else None
        reply_to = item.get("reply_to")
        reply_id = f"reply:{reply_to}" if reply_to else None
        cmp_id = f"campaign:{item['campaign_id']}" if item.get("campaign_id") else None

        if sender_id:
            _add_node(sender_id, item["sender"], "sender", risk)
        if domain_id:
            _add_node(domain_id, item["sender_domain"], "domain", risk)
        if ip_id:
            geo = item["origin_geo"]
            _add_node(ip_id, f"{ip} ({geo.get('country_code', '')})", "ip", geo.get("risk_score", risk))
        if asn_id:
            _add_node(asn_id, asn, "asn", risk)
        if reply_id:
            _add_node(reply_id, reply_to, "reply_to", risk)
        if cmp_id:
            _add_node(cmp_id, item["campaign_id"], "campaign", risk)

        if sender_id and domain_id:
            _add_edge(sender_id, domain_id, "USES_DOMAIN")
        if sender_id and ip_id:
            _add_edge(sender_id, ip_id, "ORIGINATED_FROM")
        if ip_id and asn_id:
            _add_edge(ip_id, asn_id, "HOSTED_IN_ASN")
        if sender_id and reply_id:
            _add_edge(sender_id, reply_id, "REDIRECTS_REPLY_TO")
        if cmp_id and sender_id:
            _add_edge(sender_id, cmp_id, "PART_OF_CAMPAIGN")
        if cmp_id and ip_id:
            _add_edge(ip_id, cmp_id, "INFRA_FOR_CAMPAIGN")

        for url in item["detection"].get("urls", [])[:4]:
            host = (urlparse(url).hostname or "").lower()
            if host:
                u_id = f"url_domain:{host}"
                _add_node(u_id, host, "url_domain", risk)
                if sender_id:
                    _add_edge(sender_id, u_id, "LINKS_TO")

    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


async def create_case(
    title: str,
    severity: str = "high",
    campaign_id: Optional[str] = None,
    summary: str = "",
    analysis_ids: Optional[List[str]] = None,
    actor: str = "analyst@qumail.com",
) -> Dict[str, Any]:
    db = await get_db()
    case_id = "CASE-" + str(uuid4())[:8].upper()
    now = datetime.now(timezone.utc).isoformat()
    ids = analysis_ids or []
    if campaign_id and not ids:
        cur = await db.execute(
            "SELECT id FROM forensic_analyses WHERE campaign_id = ?",
            (campaign_id,),
        )
        ids = [r["id"] for r in await cur.fetchall()]

    await db.execute(
        """
        INSERT INTO forensic_cases (id, title, severity, status, campaign_id, summary, notes, analysis_ids_json, created_at, updated_at)
        VALUES (?, ?, ?, 'open', ?, ?, '', ?, ?, ?)
        """,
        (case_id, title.strip(), severity, campaign_id, summary, json.dumps(ids), now, now),
    )
    await db.commit()
    await record_custody_event(actor, "CASE_CREATED", case_id, {"title": title, "campaign_id": campaign_id})
    return {
        "id": case_id,
        "title": title.strip(),
        "severity": severity,
        "status": "open",
        "campaign_id": campaign_id,
        "summary": summary,
        "notes": "",
        "analysis_ids": ids,
        "created_at": now,
        "updated_at": now,
    }


async def list_cases() -> List[Dict[str, Any]]:
    db = await get_db()
    cursor = await db.execute("SELECT * FROM forensic_cases ORDER BY updated_at DESC")
    rows = await cursor.fetchall()
    return [
        {
            "id": r["id"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "campaign_id": r["campaign_id"],
            "summary": r["summary"],
            "notes": r["notes"],
            "analysis_ids": json.loads(r["analysis_ids_json"] or "[]"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


async def update_case(
    case_id: str,
    status_val: Optional[str] = None,
    notes: Optional[str] = None,
    actor: str = "analyst@qumail.com",
) -> Optional[Dict[str, Any]]:
    db = await get_db()
    cur = await db.execute("SELECT * FROM forensic_cases WHERE id = ?", (case_id,))
    row = await cur.fetchone()
    if not row:
        return None
    now = datetime.now(timezone.utc).isoformat()
    new_status = status_val or row["status"]
    new_notes = notes if notes is not None else row["notes"]
    await db.execute(
        "UPDATE forensic_cases SET status = ?, notes = ?, updated_at = ? WHERE id = ?",
        (new_status, new_notes, now, case_id),
    )
    await db.commit()
    await record_custody_event(actor, "CASE_UPDATED", case_id, {"status": new_status})
    return {
        "id": row["id"],
        "title": row["title"],
        "severity": row["severity"],
        "status": new_status,
        "campaign_id": row["campaign_id"],
        "summary": row["summary"],
        "notes": new_notes,
        "analysis_ids": json.loads(row["analysis_ids_json"] or "[]"),
        "created_at": row["created_at"],
        "updated_at": now,
    }


async def generate_forensic_report(
    analysis_id: str,
    mask_pii: Optional[bool] = None,
    report_format: str = "json",
    actor: str = "analyst@qumail.com",
) -> Optional[Dict[str, Any]]:
    item = await get_analysis_by_id(analysis_id)
    if not item:
        return None

    policy = await get_forensics_policy()
    apply_mask = policy["mask_pii_default"] if mask_pii is None else mask_pii

    report = json.loads(json.dumps(item))
    if apply_mask:
        report["sender"] = _mask_email(report.get("sender"))
        report["reply_to"] = _mask_email(report.get("reply_to"))
        if report.get("header_analysis"):
            report["header_analysis"]["from_email"] = _mask_email(report["header_analysis"].get("from_email"))
            report["header_analysis"]["reply_to"] = _mask_email(report["header_analysis"].get("reply_to"))
            report["header_analysis"]["return_path"] = _mask_email(report["header_analysis"].get("return_path"))
            report["header_analysis"]["originating_ip"] = _mask_ip(report["header_analysis"].get("originating_ip"))
        if report.get("origin_geo"):
            report["origin_geo"]["ip"] = _mask_ip(report["origin_geo"].get("ip"))

    custody_status = await verify_custody_chain()
    pub_key, sec_key = _get_custody_signing_keys()
    report_payload = json.dumps(report, sort_keys=True).encode("utf-8")
    report_sig = dilithium_sign(hashlib.sha256(report_payload).hexdigest().encode("utf-8"), sec_key)

    report["privacy_masked"] = apply_mask
    report["custody_verified"] = custody_status["valid"]
    report["report_pqc_signature_b64"] = base64.b64encode(report_sig).decode("ascii")
    report["report_pqc_public_key_b64"] = base64.b64encode(pub_key).decode("ascii")
    report["generated_at"] = datetime.now(timezone.utc).isoformat()

    await record_custody_event(
        actor,
        "FORENSIC_REPORT_EXPORT",
        analysis_id,
        {"mask_pii": apply_mask, "format": report_format},
    )

    if report_format == "html":
        det = report["detection"]
        geo = report.get("origin_geo") or {}
        reasons_html = "".join(f"<li>{html.escape(r)}</li>" for r in det.get("reasons", []))
        hops_html = "".join(
            f"<tr><td>{h['hop']}</td><td>{html.escape(str(h.get('from_host') or '-'))}</td>"
            f"<td>{html.escape(str(h.get('ip') or '-'))}</td>"
            f"<td>{html.escape(str(h.get('protocol') or '-'))}</td>"
            f"<td>{html.escape(str(h.get('timestamp') or '-'))}</td></tr>"
            for h in report["header_analysis"].get("relay_hops", [])
        )
        html_doc = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>QuMail Forensic Report {html.escape(analysis_id)}</title>
<style>body{{font-family:Segoe UI,sans-serif;margin:32px;color:#111;}}h1{{color:#4338ca;}}table{{border-collapse:collapse;width:100%;margin:12px 0;}}th,td{{border:1px solid #ccc;padding:8px;text-align:left;}}th{{background:#f3f4f6;}}.badge{{display:inline-block;padding:4px 10px;border-radius:12px;background:#fee2e2;color:#991b1b;font-weight:bold;}}</style>
</head><body>
<h1>SIH 26106 Evidentiary Email Forensic Report</h1>
<p><strong>Analysis ID:</strong> {html.escape(report['id'])} | <strong>Evidence SHA-256:</strong> <code>{html.escape(report['evidence_sha256'])}</code></p>
<p><strong>Classification:</strong> <span class="badge">{html.escape(det['classification'].upper())} ({det['score']}/100)</span> | <strong>Attribution:</strong> {html.escape(report['attribution']['attribution_type'])} ({report['attribution']['confidence']}%)</p>
<p><strong>Sender:</strong> {html.escape(str(report.get('sender')))} | <strong>Origin:</strong> {html.escape(str(geo.get('city', 'Unknown')))}, {html.escape(str(geo.get('country', 'Unknown')))} ({html.escape(str(geo.get('ip', 'N/A')))} / {html.escape(str(geo.get('asn', 'N/A')))})</p>
<p><strong>Privacy Masked:</strong> {apply_mask} | <strong>Chain-of-Custody Verified:</strong> {custody_status['valid']}</p>
<h2>Threat &amp; Forensic Indicators</h2><ul>{reasons_html or '<li>None</li>'}</ul>
<h2>SMTP Relay Path</h2>
<table><tr><th>Hop</th><th>From</th><th>IP</th><th>Protocol</th><th>Timestamp</th></tr>{hops_html}</table>
<p><small>Signed with Dilithium3 PQC Signature: <code>{report['report_pqc_signature_b64'][:48]}...</code></small></p>
</body></html>"""
        return {"format": "html", "html": html_doc, "report": report}

    return {"format": "json", "report": report}


async def scan_inbox_emails(limit: int = 100, actor: str = "inbox-auto-sentinel") -> Dict[str, Any]:
    """
    Fetch top N emails (up to 100+) from the connected IMAP inbox without marking unread mail as read
    and run full SIH 26106 forensic analysis on any email not yet scanned.
    """
    from email_service.imap_handler import fetch_emails
    from storage.database import get_stored_accounts

    accounts = await get_stored_accounts()
    if not accounts or accounts[0].get("provider") == "local":
        return {"scanned": 0, "skipped": 0, "alerts": 0, "total_fetched": 0, "connected": False}

    emails, _ = await fetch_emails(folder="INBOX", offset=0, limit=limit)
    db = await get_db()
    existing_cur = await db.execute("SELECT message_id FROM forensic_analyses")
    existing_ids = {r["message_id"] for r in await existing_cur.fetchall() if r["message_id"]}

    scanned = 0
    skipped = 0
    alerts = 0

    for item in emails:
        dedup_id = item.get("rfc_message_id") or item.get("message_id")
        if dedup_id and dedup_id in existing_ids:
            skipped += 1
            continue

        res = await run_forensic_analysis(
            subject=item.get("subject", ""),
            body=item.get("body", "") or item.get("preview", ""),
            sender=item.get("from", ""),
            raw_headers=item.get("raw_headers", ""),
            message_id=dedup_id,
            actor=actor,
            persist=True,
        )
        if dedup_id:
            existing_ids.add(dedup_id)
        scanned += 1
        if res.get("alert_triggered"):
            alerts += 1

    return {
        "scanned": scanned,
        "skipped": skipped,
        "alerts": alerts,
        "total_fetched": len(emails),
        "connected": True,
    }

