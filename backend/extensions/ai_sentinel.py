"""
AI Sentinel v2: Multi-Signal Fraudulent Email Detection Engine (SIH PS 26106).

Combines:
1. Multi-class TF-IDF + LogisticRegression NLP model classifying emails into:
   - legitimate
   - suspicious
   - impersonated
   - phishing
   - fraud_bec
2. BEC & social engineering pattern detectors (payment diversion, fake invoices,
   credential harvesting, executive impersonation).
3. URL & HTML anchor-mismatch obfuscation scanner (IP literals, shorteners,
   punycode/IDN, @-authority tricks, suspicious TLDs).
4. Display-name spoofing & homoglyph / Levenshtein brand lookalike detection.
5. Suspicious attachment & double-extension scanner.
"""

import logging
import re
from email.utils import parseaddr
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

logger = logging.getLogger(__name__)

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
HTML_LINK_RE = re.compile(r"<a\s+[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
IP_HOST_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "pw", "buzz", "work", "cam"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "cutt.ly", "is.gd", "rb.gy", "shorturl.at"}
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ps1",
    ".iso", ".img", ".hta", ".lnk", ".xlsm", ".docm", ".pptm", ".msi", ".jar", ".html", ".htm",
}
PROTECTED_BRANDS = [
    ("paypal", "paypal.com"),
    ("microsoft", "microsoft.com"),
    ("google", "google.com"),
    ("apple", "apple.com"),
    ("amazon", "amazon.com"),
    ("hdfc", "hdfcbank.com"),
    ("sbi", "sbi.co.in"),
    ("icici", "icicibank.com"),
    ("aicte", "aicte-india.org"),
    ("proton", "proton.me"),
    ("qumail", "qumail.com"),
]

# Legitimate high-reputation domains that CANNOT be flagged unsafe when
# cryptographically authenticated (SPF=pass + DKIM=pass + aligned, no malicious URLs/attachments).
VERIFIED_SAFE_DOMAINS = {
    "google.com", "accounts.google.com", "mail.google.com", "github.com",
    "microsoft.com", "apple.com", "amazon.com", "amazon.in", "linkedin.com",
    "aicte-india.org", "nic.in", "gov.in", "stripe.com", "razorpay.com",
    "notion.so", "slack.com", "zoom.us", "coursera.org", "proton.me",
    "qumail.com", "youtube.com", "netflix.com", "cloudflare.com",
    "vercel.com", "openai.com", "anthropic.com", "stackoverflow.com",
}


def _matches_domain_set(domain: str, domain_set: set[str]) -> bool:
    if not domain:
        return False
    d = domain.lower().strip(".")
    return any(d == allowed or d.endswith("." + allowed) for allowed in domain_set)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (0 if ca == cb else 1)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


class AISentinel:
    """Multi-class NLP & Forensic Phishing/BEC/Impersonation Detection Engine."""

    def __init__(self):
        self._urgency_patterns = [
            "urgent", "immediate action", "action required", "within 24 hours",
            "account suspended", "verify your account", "password expiration",
            "unauthorized access", "click here", "login now", "final notice",
            "security alert", "confirm immediately", "locked out",
        ]
        self._bec_payment_patterns = [
            "wire transfer", "bank details", "routing number", "iban", "swift",
            "updated invoice", "payment diversion", "beneficiary", "overdue invoice",
            "remittance", "gift cards", "payable today", "new bank account",
            "change of payment", "settlement transfer",
        ]
        self._credential_patterns = [
            "verify your password", "re-authenticate", "mailbox full",
            "sign in below", "enter your credentials", "otp code", "mfa reset",
            "confirm your identity", "update billing", "ssn", "social security",
        ]
        self._executive_impersonation_patterns = [
            "ceo", "cfo", "managing director", "director general", "chairperson",
            "are you at your desk", "keep this confidential", "handling a discreet",
            "it helpdesk", "security operations", "hr department",
        ]

        self._model = self._train_classifier()
        logger.info("AI Sentinel v2 initialized (multi-class TF-IDF NLP + BEC/URL/Spoofing engine).")

    def _train_classifier(self) -> Pipeline:
        samples: List[Tuple[str, str]] = [
            # legitimate
            ("Meeting rescheduled to 3 PM tomorrow in Conference Room B", "legitimate"),
            ("Attached is the quarterly engineering project report for review", "legitimate"),
            ("Lunch details for Friday with the product architecture team", "legitimate"),
            ("Happy birthday! Wishing you a great year ahead", "legitimate"),
            ("Your Quantum Secure QuMail verification summary is attached", "legitimate"),
            ("Please review the pull request notes before tomorrow standup", "legitimate"),
            ("Monthly cloud infrastructure usage statement for October", "legitimate"),
            ("Agenda for AICTE research committee review next Monday", "legitimate"),
            ("Thanks for sending the updated architecture diagram", "legitimate"),
            ("Reminder: Cybersecurity workshop starts at 10 AM IST", "legitimate"),
            ("Google Security Alert: New sign-in on Windows, review your Google Account activity", "legitimate"),
            ("GitHub: Pull request #42 merged into main, view workflow run summary", "legitimate"),
            ("Your AWS monthly billing invoice receipt for November is now available", "legitimate"),
            ("Zoom Meeting invitation: Weekly Sync tomorrow at 11:00 AM", "legitimate"),
            ("Order confirmation and payment receipt from Amazon India", "legitimate"),
            ("Verify your email address to complete GitHub developer onboarding", "legitimate"),
            ("LinkedIn: You appeared in 12 searches this week, weekly digest", "legitimate"),
            ("Your Stripe payout receipt and monthly statement summary", "legitimate"),
            # phishing
            ("Urgent: Your account has been suspended. Click here to verify your password immediately", "phishing"),
            ("Security Alert: Unauthorized sign-in detected, login now to reset your MFA credentials", "phishing"),
            ("Your mailbox is 99% full. Re-authenticate your email credentials within 24 hours", "phishing"),
            ("Verify your Microsoft 365 account expiration notice by signing in below", "phishing"),
            ("PayPal Notice: Confirm your identity and credit card details to restore access", "phishing"),
            ("Action required: Click here to claim your tax refund and enter banking login", "phishing"),
            ("Final notice: Your webmail password expires today, update credentials immediately", "phishing"),
            ("Unusual login from unknown device, verify OTP code to avoid permanent lockout", "phishing"),
            # fraud_bec
            ("Urgent wire transfer needed today for vendor updated invoice and new bank account details", "fraud_bec"),
            ("Please process payment diversion to the new beneficiary IBAN and SWIFT routing number", "fraud_bec"),
            ("Overdue invoice #88412: Update our remittance bank details before today's settlement", "fraud_bec"),
            ("Confidential: Need you to purchase five Apple gift cards immediately for client appreciation", "fraud_bec"),
            ("Kindly hold previous invoice and remit payment to updated checking account payable today", "fraud_bec"),
            ("Finance team: Change of supplier bank routing number for all future wire transfers", "fraud_bec"),
            # impersonated
            ("Are you at your desk? This is the CEO, keep this discreet and reply on mobile", "impersonated"),
            ("From Managing Director: Handling a confidential acquisition, do not discuss with staff", "impersonated"),
            ("IT Helpdesk Admin: Mandatory security patch requires your domain password confirmation", "impersonated"),
            ("CFO urgent directive: Process executive transfer without normal approval workflow", "impersonated"),
            ("HR Department Support: Review attached employee compensation update and sign in", "impersonated"),
            ("System Administrator Support: Verify your institutional email account immediately", "impersonated"),
        ]

        X = [text for text, _ in samples]
        y = [label for _, label in samples]

        features = FeatureUnion([
            ("word", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, max_features=1500)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True, max_features=1500)),
        ])
        pipeline = Pipeline([
            ("features", features),
            ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ])
        pipeline.fit(X, y)
        return pipeline

    def _analyze_urls(self, body: str, html_body: Optional[str] = None) -> Dict[str, Any]:
        found_urls: List[str] = list(dict.fromkeys(URL_RE.findall(body or "")))
        findings: List[Dict[str, Any]] = []
        url_score = 0

        if html_body:
            for href, anchor_html in HTML_LINK_RE.findall(html_body):
                if href not in found_urls and href.lower().startswith("http"):
                    found_urls.append(href)
                anchor_text = re.sub(r"<[^>]+>", "", anchor_html).strip()
                anchor_urls = URL_RE.findall(anchor_text)
                if anchor_urls:
                    shown_host = urlparse(anchor_urls[0]).netloc.lower()
                    actual_host = urlparse(href).netloc.lower()
                    if shown_host and actual_host and shown_host != actual_host:
                        findings.append({
                            "url": href,
                            "type": "anchor_href_mismatch",
                            "severity": "high",
                            "detail": f"Link text displays '{shown_host}' but points to '{actual_host}'",
                        })
                        url_score += 28

        for raw_url in found_urls:
            parsed = urlparse(raw_url)
            host = (parsed.hostname or "").lower()
            if "@" in parsed.netloc:
                findings.append({
                    "url": raw_url,
                    "type": "authority_obfuscation",
                    "severity": "high",
                    "detail": "URL uses '@' authority trick to mask true destination host",
                })
                url_score += 25
            if host and IP_HOST_RE.match(host):
                findings.append({
                    "url": raw_url,
                    "type": "ip_literal_url",
                    "severity": "high",
                    "detail": f"URL points directly to raw IP address ({host})",
                })
                url_score += 25
            if host in URL_SHORTENERS:
                findings.append({
                    "url": raw_url,
                    "type": "url_shortener",
                    "severity": "medium",
                    "detail": f"Obfuscated shortened URL via {host}",
                })
                url_score += 12
            if "xn--" in host:
                findings.append({
                    "url": raw_url,
                    "type": "punycode_idn",
                    "severity": "high",
                    "detail": f"Internationalized punycode domain ({host}) may indicate homograph attack",
                })
                url_score += 22
            tld = host.rsplit(".", 1)[-1] if "." in host else ""
            if tld in SUSPICIOUS_TLDS:
                findings.append({
                    "url": raw_url,
                    "type": "suspicious_tld",
                    "severity": "medium",
                    "detail": f"Suspicious high-risk TLD '.{tld}' in {host}",
                })
                url_score += 12
            if host.count(".") >= 4:
                findings.append({
                    "url": raw_url,
                    "type": "excessive_subdomains",
                    "severity": "medium",
                    "detail": f"Deep subdomain nesting ({host}) typical of phishing kits",
                })
                url_score += 10
            if "%" in parsed.path and raw_url.count("%") >= 4:
                findings.append({
                    "url": raw_url,
                    "type": "encoded_url_obfuscation",
                    "severity": "medium",
                    "detail": "Heavy percent-encoding obfuscation in URL path",
                })
                url_score += 10

        return {"urls": found_urls, "findings": findings, "score": min(55, url_score)}

    def _analyze_sender_spoofing(self, sender: str) -> Dict[str, Any]:
        display_name, email_addr = parseaddr(sender or "")
        email_addr = email_addr.lower()
        domain = email_addr.split("@", 1)[1] if "@" in email_addr else ""
        findings: List[str] = []
        score = 0

        if "xn--" in domain:
            findings.append(f"Sender domain uses punycode/IDN ({domain})")
            score += 25

        disp_low = display_name.lower()
        public_freemail = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "mail.ru"}

        if any(role in disp_low or role in email_addr for role in ("admin", "support", "helpdesk", "security", "billing", "ceo", "cfo")):
            if domain in public_freemail:
                findings.append(f"Sender claims official/executive role ('{display_name or email_addr}') using public freemail '{domain}'")
                score += 28

        # Lookalike / typosquatting check against protected brands
        if domain:
            domain_label = domain.split(".")[0]
            norm_label = _normalize_homoglyphs(domain_label)
            for brand_kw, official_domain in PROTECTED_BRANDS:
                if brand_kw in disp_low and domain != official_domain and not domain.endswith("." + official_domain):
                    findings.append(f"Display name impersonates '{brand_kw}' while sending from '{domain}' instead of '{official_domain}'")
                    score += 32
                elif domain != official_domain and not domain.endswith("." + official_domain):
                    dist = _levenshtein(norm_label, brand_kw)
                    if 0 <= dist <= 1 and len(brand_kw) >= 4:
                        findings.append(f"Deceptive lookalike domain '{domain}' closely mimics '{official_domain}'")
                        score += 30

        return {
            "display_name": display_name,
            "email": email_addr,
            "domain": domain,
            "findings": findings,
            "score": min(50, score),
        }

    def _analyze_attachments(self, attachments: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
        findings: List[str] = []
        score = 0
        for att in attachments or []:
            fname = (att.get("filename") or "").lower().strip()
            if not fname:
                continue
            parts = fname.split(".")
            if len(parts) >= 3 and f".{parts[-1]}" in DANGEROUS_EXTENSIONS:
                findings.append(f"Double-extension executable/script attachment '{fname}'")
                score += 35
            elif any(fname.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
                findings.append(f"High-risk attachment type '{fname}'")
                score += 22
        return {"findings": findings, "score": min(45, score)}

    def analyze_forensic(
        self,
        subject: str,
        body: str,
        sender: str,
        html_body: Optional[str] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        header_risk_score: float = 0.0,
        auth_info: Optional[Dict[str, Any]] = None,
        trusted_senders: Optional[List[str]] = None,
        trusted_domains: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Full SIH 26106 Threat Detection output with verified-safe & allowlist guarantees."""
        _, parsed_sender_email = parseaddr(sender or "")
        sender_email_low = parsed_sender_email.lower().strip()
        sender_domain_low = sender_email_low.split("@", 1)[1] if "@" in sender_email_low else ""

        user_trusted_senders = {s.lower().strip() for s in (trusted_senders or []) if s}
        user_trusted_domains = {d.lower().strip().lstrip("@") for d in (trusted_domains or []) if d}

        url_res = self._analyze_urls(body, html_body)
        att_res = self._analyze_attachments(attachments)

        # 1. Explicit User Allowlist ("Can never be unsafe")
        if (sender_email_low and sender_email_low in user_trusted_senders) or _matches_domain_set(
            sender_domain_low, user_trusted_domains
        ):
            return {
                "is_safe": True,
                "score": 0.0,
                "classification": "legitimate",
                "confidence": 99.0,
                "ml_probabilities": {"legitimate": 99.0},
                "reasons": [f"Trusted Allowlist sender ({sender_email_low or sender_domain_low}) — marked never unsafe"],
                "bec_patterns": [],
                "spoofing_indicators": [],
                "urls": url_res["urls"],
                "url_findings": url_res["findings"],
                "attachment_findings": att_res["findings"],
                "trusted_override": True,
                "never_unsafe_reason": "User Trusted Allowlist",
                "version": "2.1 (Sentinel SIH-26106)",
            }

        # 2. Built-in Verified Safe Domain + Cryptographic SPF/DKIM/DMARC alignment
        has_critical_url_exploit = any(
            f["type"] in ("anchor_href_mismatch", "ip_literal_url", "authority_obfuscation", "punycode_idn")
            for f in url_res["findings"]
        )
        auth = auth_info or {}
        crypto_verified_safe = (
            auth.get("spf") == "pass"
            and auth.get("dkim") == "pass"
            and auth.get("dmarc") != "fail"
            and not has_critical_url_exploit
            and not att_res["findings"]
        )
        if _matches_domain_set(sender_domain_low, VERIFIED_SAFE_DOMAINS) and crypto_verified_safe:
            return {
                "is_safe": True,
                "score": 0.0,
                "classification": "legitimate",
                "confidence": 98.0,
                "ml_probabilities": {"legitimate": 98.0},
                "reasons": [
                    f"Verified safe domain '{sender_domain_low}' with valid SPF/DKIM authentication — cannot be marked unsafe"
                ],
                "bec_patterns": [],
                "spoofing_indicators": [],
                "urls": url_res["urls"],
                "url_findings": url_res["findings"],
                "attachment_findings": att_res["findings"],
                "trusted_override": True,
                "never_unsafe_reason": f"Verified Safe Domain ({sender_domain_low}) + SPF/DKIM Pass",
                "version": "2.1 (Sentinel SIH-26106)",
            }

        text_content = f"{subject or ''} {body or ''}".strip()
        text_low = text_content.lower()
        reasons: List[str] = []
        bec_patterns: List[str] = []
        score = 0.0

        # 3. Multi-class ML classification
        ml_label = "legitimate"
        ml_probs: Dict[str, float] = {}
        try:
            probs = self._model.predict_proba([text_content or "empty"])[0]
            classes = list(self._model.classes_)
            ml_probs = {cls: round(float(prob) * 100, 1) for cls, prob in zip(classes, probs)}
            best_idx = int(probs.argmax())
            ml_label = classes[best_idx]
            threat_prob = (1.0 - ml_probs.get("legitimate", 0.0) / 100.0) * 100.0
            if ml_label != "legitimate" and threat_prob > 45:
                score += threat_prob * 0.45
                reasons.append(f"AI NLP classifier flagged '{ml_label}' ({ml_probs[ml_label]:.0f}% confidence)")
        except Exception as exc:
            logger.warning("AI ML prediction error: %s", exc)

        # 4. Heuristic pattern detectors
        urg_hits = [p for p in self._urgency_patterns if p in text_low]
        if urg_hits:
            score += min(25, len(urg_hits) * 9)
            reasons.append(f"Urgency / coercion cues detected: {', '.join(urg_hits[:3])}")

        bec_hits = [p for p in self._bec_payment_patterns if p in text_low]
        if bec_hits:
            score += min(35, len(bec_hits) * 14)
            bec_patterns.extend(bec_hits)
            reasons.append(f"BEC payment diversion / fake invoice language: {', '.join(bec_hits[:3])}")

        cred_hits = [p for p in self._credential_patterns if p in text_low]
        if cred_hits:
            score += min(30, len(cred_hits) * 12)
            bec_patterns.append("credential_harvesting")
            reasons.append(f"Credential harvesting cues: {', '.join(cred_hits[:3])}")

        exec_hits = [p for p in self._executive_impersonation_patterns if p in text_low]
        if exec_hits:
            score += min(25, len(exec_hits) * 12)
            bec_patterns.append("executive_impersonation")
            reasons.append(f"Executive / authority impersonation cues: {', '.join(exec_hits[:3])}")

        # 5. Sender & Lookalike Spoofing
        spoof = self._analyze_sender_spoofing(sender)
        score += spoof["score"]
        reasons.extend(spoof["findings"])

        # 6. URL & Obfuscation Analysis
        score += url_res["score"]
        for f in url_res["findings"]:
            reasons.append(f["detail"])

        # 7. Suspicious Attachments
        score += att_res["score"]
        reasons.extend(att_res["findings"])

        # 8. Combine with header protocol risk
        score += header_risk_score * 0.55

        # Authentication-aware dampening for fully aligned benign transactional mail
        if (
            auth.get("spf") == "pass"
            and auth.get("dkim") == "pass"
            and auth.get("dmarc") == "pass"
            and auth.get("spf_aligned")
            and auth.get("dkim_aligned")
            and not spoof["findings"]
            and not has_critical_url_exploit
            and not att_res["findings"]
        ):
            score *= 0.55

        final_score = round(min(100.0, score), 1)

        # Classification decision
        if final_score < 28:
            classification = "legitimate"
        elif bec_hits or ("executive_impersonation" in bec_patterns and final_score >= 45):
            classification = "fraud_bec"
        elif spoof["findings"] and final_score >= 45 and not url_res["findings"]:
            classification = "impersonated"
        elif final_score >= 55 or url_res["findings"] or cred_hits:
            classification = "phishing"
        else:
            classification = "suspicious"

        return {
            "is_safe": final_score < 45,
            "score": final_score,
            "classification": classification,
            "confidence": round(max(ml_probs.values()) if ml_probs else min(95.0, 50.0 + final_score / 2), 1),
            "ml_probabilities": ml_probs,
            "reasons": list(dict.fromkeys(reasons)),
            "bec_patterns": list(dict.fromkeys(bec_patterns)),
            "spoofing_indicators": spoof["findings"],
            "urls": url_res["urls"],
            "url_findings": url_res["findings"],
            "attachment_findings": att_res["findings"],
            "trusted_override": False,
            "never_unsafe_reason": None,
            "version": "2.1 (Sentinel SIH-26106)",
        }

    def analyze_email(self, subject: str, body: str, sender: str) -> Dict[str, Any]:
        """Backward-compatible entry point used by /api/v1/emails."""
        return self.analyze_forensic(subject=subject, body=body, sender=sender)


# Global instance
ai_sentinel = AISentinel()
