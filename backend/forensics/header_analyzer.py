"""
Email Header & Protocol Forensic Analyzer (SIH PS 26106).

Parses raw RFC822 emails/headers, validates SPF/DKIM/DMARC alignment,
reconstructs chronological SMTP relay hops, and detects routing anomalies
or forged transmission records.
"""

import email
import ipaddress
import logging
import re
from email.header import decode_header
from email.message import Message
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")


def _decode_hdr(val: Optional[str]) -> str:
    if not val:
        return ""
    parts = decode_header(str(val))
    out = []
    for data, charset in parts:
        if isinstance(data, bytes):
            out.append(data.decode(charset or "utf-8", errors="replace"))
        else:
            out.append(str(data))
    return "".join(out)


def _extract_domain(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    if "@" in (addr or ""):
        return addr.split("@", 1)[1].strip("> ").lower()
    return ""


_NON_PUBLIC_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return not any(ip_obj in net for net in _NON_PUBLIC_V4_NETS)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _domains_aligned(d1: str, d2: str) -> bool:
    """Relaxed organizational domain alignment check (e.g. mail.corp.com == corp.com)."""
    if not d1 or not d2:
        return False
    d1, d2 = d1.lower().strip("."), d2.lower().strip(".")
    if d1 == d2:
        return True
    p1, p2 = d1.split("."), d2.split(".")
    org1 = ".".join(p1[-2:]) if len(p1) >= 2 else d1
    org2 = ".".join(p2[-2:]) if len(p2) >= 2 else d2
    return org1 == org2


def _parse_received_hop(raw_received: str, hop_index: int) -> Dict[str, Any]:
    normalized = " ".join(raw_received.split())

    from_match = re.search(r"\bfrom\s+([^\s(]+)(?:\s*\(([^)]*)\))?", normalized, re.IGNORECASE)
    by_match = re.search(r"\bby\s+([^\s(;]+)", normalized, re.IGNORECASE)
    with_match = re.search(r"\bwith\s+([A-Za-z0-9_-]+)", normalized, re.IGNORECASE)

    from_host = from_match.group(1) if from_match else None
    from_paren = from_match.group(2) if (from_match and from_match.group(2)) else ""
    by_host = by_match.group(1) if by_match else None
    protocol = with_match.group(1).upper() if with_match else "UNKNOWN"

    # Extract IP addresses (prefer bracketed IP inside `from (...)`)
    ips: List[str] = []
    for candidate in IPV4_RE.findall(from_paren) + IPV4_RE.findall(normalized):
        if candidate not in ips:
            ips.append(candidate)
    if not ips:
        for candidate in IPV6_RE.findall(from_paren) + IPV6_RE.findall(normalized):
            if candidate not in ips:
                ips.append(candidate)

    primary_ip = None
    for ip in ips:
        if _is_public_ip(ip):
            primary_ip = ip
            break
    if primary_ip is None and ips:
        primary_ip = ips[0]

    ts_iso: Optional[str] = None
    ts_epoch: Optional[float] = None
    if ";" in normalized:
        date_part = normalized.rsplit(";", 1)[1].strip()
        try:
            dt = parsedate_to_datetime(date_part)
            ts_iso = dt.isoformat()
            ts_epoch = dt.timestamp()
        except Exception:
            pass

    tls_used = any(k in protocol for k in ("ESMTPS", "TLS", "HTTPS")) or ("tls" in normalized.lower())

    return {
        "hop": hop_index,
        "from_host": from_host,
        "by_host": by_host,
        "ip": primary_ip,
        "all_ips": ips,
        "is_public_ip": _is_public_ip(primary_ip) if primary_ip else False,
        "protocol": protocol,
        "tls": tls_used,
        "timestamp": ts_iso,
        "timestamp_epoch": ts_epoch,
        "raw": normalized[:300],
    }


def _parse_auth_results(auth_headers: List[str], received_spf: List[str], dkim_sigs: List[str]) -> Dict[str, Any]:
    joined = " ; ".join(auth_headers).lower()

    def _extract_status(mech: str) -> str:
        m = re.search(rf"\b{mech}=(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b", joined)
        return m.group(1) if m else "unknown"

    spf_status = _extract_status("spf")
    if spf_status == "unknown" and received_spf:
        spf_low = received_spf[0].lower()
        for val in ("pass", "fail", "softfail", "neutral", "none"):
            if val in spf_low.split():
                spf_status = val
                break

    dkim_status = _extract_status("dkim")
    dmarc_status = _extract_status("dmarc")

    dkim_domains: List[str] = []
    dkim_selectors: List[str] = []
    for sig in dkim_sigs:
        d_m = re.search(r"\bd=([^;\s]+)", sig, re.IGNORECASE)
        s_m = re.search(r"\bs=([^;\s]+)", sig, re.IGNORECASE)
        if d_m:
            dkim_domains.append(d_m.group(1).strip().lower())
        if s_m:
            dkim_selectors.append(s_m.group(1).strip())

    # Extract header.from / smtp.mailfrom from Authentication-Results
    spf_domain = None
    m_mailfrom = re.search(r"smtp\.mailfrom=([^\s;]+)", joined)
    if m_mailfrom:
        val = m_mailfrom.group(1)
        spf_domain = val.split("@", 1)[1] if "@" in val else val

    return {
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "dkim_domains": dkim_domains,
        "dkim_selectors": dkim_selectors,
        "spf_domain": spf_domain,
    }


def parse_raw_email(raw_email: str | bytes) -> Dict[str, Any]:
    """Parse raw RFC822 email into headers, body, and attachment metadata."""
    if isinstance(raw_email, bytes):
        msg = email.message_from_bytes(raw_email)
    else:
        msg = email.message_from_string(raw_email)

    body_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            filename = part.get_filename()
            if filename or "attachment" in disp.lower():
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    {
                        "filename": _decode_hdr(filename or "unnamed"),
                        "content_type": ctype,
                        "size": len(payload),
                    }
                )
            elif ctype == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    body_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            elif ctype == "text/html":
                payload = part.get_payload(decode=True)
                if payload:
                    html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            text = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                html_parts.append(text)
            else:
                body_parts.append(text)

    return {
        "message": msg,
        "subject": _decode_hdr(msg.get("Subject", "")),
        "from": _decode_hdr(msg.get("From", "")),
        "to": [addr for _, addr in getaddresses(msg.get_all("To", []))],
        "cc": [addr for _, addr in getaddresses(msg.get_all("Cc", []))],
        "body": "\n".join(body_parts),
        "html_body": "\n".join(html_parts) if html_parts else None,
        "attachments": attachments,
    }


def analyze_headers(raw_or_msg: str | bytes | Message) -> Dict[str, Any]:
    """
    Perform deep RFC822 header, authentication, alignment, and SMTP relay path analysis.
    """
    if isinstance(raw_or_msg, Message):
        msg = raw_or_msg
    elif isinstance(raw_or_msg, bytes):
        msg = email.message_from_bytes(raw_or_msg)
    else:
        msg = email.message_from_string(raw_or_msg)

    from_raw = _decode_hdr(msg.get("From", ""))
    from_display, from_email = parseaddr(from_raw)
    from_email = from_email.lower()
    from_domain = _extract_domain(from_raw)

    reply_to_raw = _decode_hdr(msg.get("Reply-To", ""))
    _, reply_to_email = parseaddr(reply_to_raw)
    reply_to_email = reply_to_email.lower()
    reply_to_domain = _extract_domain(reply_to_raw)

    return_path_raw = _decode_hdr(msg.get("Return-Path", ""))
    _, return_path_email = parseaddr(return_path_raw)
    return_path_email = return_path_email.lower()
    return_path_domain = _extract_domain(return_path_raw)

    message_id = (msg.get("Message-ID") or "").strip()
    message_id_domain = _extract_domain(message_id.strip("<>"))

    x_orig_ip_raw = msg.get("X-Originating-IP") or msg.get("X-Sender-IP") or ""
    x_orig_ips = IPV4_RE.findall(x_orig_ip_raw) + IPV6_RE.findall(x_orig_ip_raw)
    x_orig_ip = x_orig_ips[0] if x_orig_ips else None

    auth_headers = msg.get_all("Authentication-Results", []) + msg.get_all("ARC-Authentication-Results", [])
    received_spf = msg.get_all("Received-SPF", [])
    dkim_sigs = msg.get_all("DKIM-Signature", [])

    auth = _parse_auth_results(auth_headers, received_spf, dkim_sigs)

    # Parse Received headers (top-most = last MTA, bottom-most = earliest hop)
    raw_received_list = msg.get_all("Received", [])
    chronological_raw = list(reversed(raw_received_list))
    relay_hops = [_parse_received_hop(r, idx + 1) for idx, r in enumerate(chronological_raw)]

    # Compute time deltas and detect routing anomalies
    anomalies: List[Dict[str, Any]] = []
    header_risk_score = 0

    for idx, hop in enumerate(relay_hops):
        if idx > 0 and hop["timestamp_epoch"] is not None and relay_hops[idx - 1]["timestamp_epoch"] is not None:
            delta = hop["timestamp_epoch"] - relay_hops[idx - 1]["timestamp_epoch"]
            hop["time_delta_seconds"] = round(delta, 1)
            if delta < -300:
                anomalies.append(
                    {
                        "type": "timestamp_regression",
                        "severity": "high",
                        "description": f"Hop {hop['hop']} timestamp is {abs(round(delta))}s earlier than previous hop (possible forged Received header)",
                    }
                )
                header_risk_score += 20
        else:
            hop["time_delta_seconds"] = None

        if hop["is_public_ip"] and not hop["tls"] and hop["protocol"] != "UNKNOWN":
            anomalies.append(
                {
                    "type": "unencrypted_relay_hop",
                    "severity": "low",
                    "description": f"Hop {hop['hop']} ({hop['ip']}) transmitted via {hop['protocol']} without TLS",
                }
            )
            header_risk_score += 5

    # Alignment & Protocol Checks
    spf_aligned = _domains_aligned(from_domain, return_path_domain or auth.get("spf_domain") or "")
    dkim_aligned = any(_domains_aligned(from_domain, d) for d in auth["dkim_domains"]) if auth["dkim_domains"] else False

    if auth["spf"] in ("fail", "softfail"):
        anomalies.append(
            {
                "type": "spf_failure",
                "severity": "high",
                "description": f"SPF validation reported '{auth['spf']}' for sender domain '{from_domain or 'unknown'}'",
            }
        )
        header_risk_score += 25

    if auth["dkim"] == "fail":
        anomalies.append(
            {
                "type": "dkim_failure",
                "severity": "high",
                "description": "DKIM cryptographic signature verification failed (body or headers altered or forged)",
            }
        )
        header_risk_score += 25

    if auth["dmarc"] == "fail":
        anomalies.append(
            {
                "type": "dmarc_failure",
                "severity": "critical",
                "description": f"DMARC policy check failed for '{from_domain}'",
            }
        )
        header_risk_score += 30

    if return_path_domain and from_domain and not _domains_aligned(from_domain, return_path_domain):
        anomalies.append(
            {
                "type": "return_path_mismatch",
                "severity": "medium",
                "description": f"Return-Path domain ({return_path_domain}) does not align with From domain ({from_domain})",
            }
        )
        header_risk_score += 15

    if reply_to_domain and from_domain and not _domains_aligned(from_domain, reply_to_domain):
        anomalies.append(
            {
                "type": "reply_to_mismatch",
                "severity": "high",
                "description": f"Reply-To ({reply_to_email}) redirects replies to external domain '{reply_to_domain}' vs From '{from_domain}'",
            }
        )
        header_risk_score += 22

    if message_id_domain and from_domain and not _domains_aligned(from_domain, message_id_domain):
        # Ignore common legitimate ESPs only lightly
        anomalies.append(
            {
                "type": "message_id_mismatch",
                "severity": "low",
                "description": f"Message-ID domain ({message_id_domain}) differs from From domain ({from_domain})",
            }
        )
        header_risk_score += 8

    if not relay_hops and not x_orig_ip:
        anomalies.append(
            {
                "type": "missing_received_chain",
                "severity": "medium",
                "description": "No Received relay headers present; transmission path cannot be independently verified",
            }
        )
        header_risk_score += 10

    # Determine earliest reliable originating public IP
    originating_ip = None
    originating_hop = None
    for hop in relay_hops:
        if hop["ip"] and hop["is_public_ip"]:
            originating_ip = hop["ip"]
            originating_hop = hop["hop"]
            break
    if not originating_ip and x_orig_ip and _is_public_ip(x_orig_ip):
        originating_ip = x_orig_ip

    if x_orig_ip and originating_ip and x_orig_ip != originating_ip and _is_public_ip(x_orig_ip):
        anomalies.append(
            {
                "type": "origin_ip_conflict",
                "severity": "medium",
                "description": f"X-Originating-IP ({x_orig_ip}) conflicts with earliest Received hop IP ({originating_ip})",
            }
        )
        header_risk_score += 12

    return {
        "from_display": from_display,
        "from_email": from_email,
        "from_domain": from_domain,
        "reply_to": reply_to_email or None,
        "reply_to_domain": reply_to_domain or None,
        "return_path": return_path_email or None,
        "return_path_domain": return_path_domain or None,
        "message_id": message_id or None,
        "message_id_domain": message_id_domain or None,
        "x_originating_ip": x_orig_ip,
        "originating_ip": originating_ip,
        "originating_hop": originating_hop,
        "authentication": {
            **auth,
            "spf_aligned": spf_aligned,
            "dkim_aligned": dkim_aligned,
        },
        "relay_hops": relay_hops,
        "anomalies": anomalies,
        "header_risk_score": min(100, header_risk_score),
    }
