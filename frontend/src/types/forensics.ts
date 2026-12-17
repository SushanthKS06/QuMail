export interface RelayHopGeo {
    ip: string
    country: string
    country_code: string
    region: string
    city: string
    lat: number
    lon: number
    asn: string
    isp: string
    infra_type: string
    is_tor: boolean
    is_vpn: boolean
    is_proxy: boolean
    is_cloud: boolean
    risk_score: number
    source: string
}

export interface RelayHop {
    hop: number
    from_host: string | null
    by_host: string | null
    ip: string | null
    is_public_ip: boolean
    protocol: string
    tls: boolean
    timestamp: string | null
    time_delta_seconds: number | null
    geo: RelayHopGeo | null
}

export interface ForensicAnomaly {
    type: string
    severity: string
    description: string
}

export interface ForensicAnalysisSummary {
    id: string
    message_id: string
    subject: string
    sender: string
    sender_domain: string
    origin_ip: string | null
    origin_country: string | null
    origin_city: string | null
    classification: string
    risk_score: number
    confidence: number
    attribution_type: string
    campaign_id: string | null
    evidence_sha256: string
    created_at: string
}

export interface ForensicAnalysisDetail {
    id: string
    message_id: string
    subject: string
    sender: string
    sender_domain: string
    reply_to: string | null
    detection: {
        is_safe: boolean
        score: number
        classification: string
        confidence: number
        ml_probabilities: Record<string, number>
        reasons: string[]
        bec_patterns: string[]
        spoofing_indicators: string[]
        urls: string[]
        url_findings: Array<{ url: string; type: string; severity: string; detail: string }>
        attachment_findings: string[]
        version: string
    }
    header_analysis: {
        from_display: string
        from_email: string
        from_domain: string
        reply_to: string | null
        return_path: string | null
        message_id: string | null
        originating_ip: string | null
        authentication: {
            spf: string
            dkim: string
            dmarc: string
            spf_aligned: boolean
            dkim_aligned: boolean
            dkim_domains: string[]
        }
        relay_hops: RelayHop[]
        anomalies: ForensicAnomaly[]
        header_risk_score: number
    }
    origin_geo: RelayHopGeo | null
    domain_intel: {
        domain: string
        mx_records: string[]
        spf_record: string | null
        dmarc_record: string | null
        registrar: string
        estimated_age_days: number | null
        is_freemail: boolean
        domain_risk_score: number
        notes: string[]
    }
    attribution: {
        attribution_type: string
        confidence: number
        reasoning: string[]
    }
    campaign_id: string | null
    correlated_iocs: Array<{ type: string; value: string; seen_count: number; severity: string }>
    evidence_sha256: string
    alert_triggered: boolean
    analyzed_at: string
}

export interface ForensicDashboardData {
    kpis: {
        total_scanned: number
        threats_detected: number
        phishing_count: number
        bec_count: number
        impersonated_count: number
        active_campaigns: number
        tracked_iocs: number
        open_cases: number
    }
    recent_alerts: ForensicAnalysisSummary[]
    recent_analyses: ForensicAnalysisSummary[]
    custody_integrity: {
        valid: boolean
        total_entries: number
        broken_sequences: number[]
        latest_hash: string | null
    }
}

export interface AttributionGraphData {
    nodes: Array<{ id: string; label: string; type: string; risk: number }>
    edges: Array<{ source: string; target: string; relation: string; weight: number }>
}

export interface ForensicCase {
    id: string
    title: string
    severity: string
    status: string
    campaign_id: string | null
    summary: string
    notes: string
    analysis_ids: string[]
    created_at: string
    updated_at: string
}

export interface CustodyEvent {
    id: string
    seq: number
    prev_hash: string
    entry_hash: string
    actor: string
    action: string
    target_id: string
    details: Record<string, unknown>
    timestamp: string
}

export interface ForensicsPolicy {
    retention_days: number
    mask_pii_default: boolean
    auto_alert_threshold: number
    allow_live_geo_lookup: boolean
    trusted_senders: string[]
    trusted_domains: string[]
}

