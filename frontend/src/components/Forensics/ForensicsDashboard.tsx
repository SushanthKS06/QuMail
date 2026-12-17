import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
    Activity,
    AlertTriangle,
    Briefcase,
    Download,
    EyeOff,
    FileSearch,
    Globe,
    Network,
    ShieldAlert,
    ShieldCheck,
    Upload,
} from 'lucide-react'
import {
    addTrustedAllowlist,
    analyzeEmlFile,
    analyzeForensics,
    createForensicCase,
    downloadForensicReport,
    getAttributionGraph,
    getCustodyLog,
    getForensicAnalysis,
    getForensicDashboard,
    getForensicsPolicy,
    listForensicCases,
    removeTrustedAllowlist,
    scanConnectedInbox,
    updateForensicCase,
    updateForensicsPolicy,
} from '../../api/forensics'
import type {
    AttributionGraphData,
    CustodyEvent,
    ForensicAnalysisDetail,
    ForensicCase,
    ForensicDashboardData,
    ForensicsPolicy,
} from '../../types/forensics'
import { useToast } from '../Toast/Toast'
import AttributionGraph from './AttributionGraph'
import GeoTraceMap from './GeoTraceMap'
import './ForensicsDashboard.css'

const SAMPLE_PRESETS = {
    tor_phish: {
        label: 'Sample: Tor Phishing',
        raw_email: [
            'From: PayPal Security <support@paypa1-verify.tk>',
            'Reply-To: drop@protonmail-collect.xyz',
            'Return-Path: <mailer@194.26.135.42>',
            'Subject: Urgent: Account Suspended - Re-authenticate Within 24 Hours',
            'Authentication-Results: mx.qumail.com; spf=fail smtp.mailfrom=194.26.135.42; dkim=fail; dmarc=fail',
            'Received: from relay2.nl ([91.210.10.5]) by mx.qumail.com with ESMTPS; Tue, 15 Dec 2026 11:05:00 +0000',
            'Received: from tor-exit.de ([185.220.101.10]) by relay2.nl with SMTP; Tue, 15 Dec 2026 11:02:00 +0000',
            'Content-Type: text/plain; charset=utf-8',
            '',
            'Urgent security alert: verify your password immediately at http://185.220.101.10/paypal-login or your account will be locked out.',
        ].join('\r\n'),
    },
    bec_fraud: {
        label: 'Sample: BEC Wire Fraud',
        raw_email: [
            'From: Managing Director <director.exec@gmail.com>',
            'Reply-To: settlement.desk@offshore-remit.top',
            'Subject: Confidential: Urgent Wire Transfer & Updated Invoice #88412',
            'Authentication-Results: mx.qumail.com; spf=pass smtp.mailfrom=gmail.com; dkim=pass; dmarc=pass',
            'Received: from edge.md ([45.141.12.9]) by mx.qumail.com with ESMTPS; Tue, 15 Dec 2026 13:20:00 +0000',
            'Content-Type: text/plain; charset=utf-8',
            '',
            'Are you at your desk? Keep this confidential. Process payment diversion for our updated invoice and new beneficiary IBAN / SWIFT routing number payable today.',
        ].join('\r\n'),
    },
    legit: {
        label: 'Sample: Legitimate Mail',
        raw_email: [
            'From: AICTE Cyber Cell <cybercell@aicte-india.org>',
            'Return-Path: <cybercell@aicte-india.org>',
            'Message-ID: <20261215.01@aicte-india.org>',
            'DKIM-Signature: v=1; a=rsa-sha256; d=aicte-india.org; s=sel1;',
            'Subject: SIH 2026 Review Meeting Agenda',
            'Authentication-Results: mx.qumail.com; spf=pass smtp.mailfrom=aicte-india.org; dkim=pass; dmarc=pass',
            'Received: from mail.aicte-india.org ([14.139.55.12]) by mx.qumail.com with ESMTPS; Tue, 15 Dec 2026 09:30:00 +0000',
            'Content-Type: text/plain; charset=utf-8',
            '',
            'Please find attached the meeting agenda for next Monday at 10 AM IST.',
        ].join('\r\n'),
    },
}

export default function ForensicsDashboard() {
    const { addToast } = useToast()
    const [searchParams] = useSearchParams()
    const [activeTab, setActiveTab] = useState<'overview' | 'analyzer' | 'graph' | 'cases'>('overview')

    const [dashboard, setDashboard] = useState<ForensicDashboardData | null>(null)
    const [selectedAnalysis, setSelectedAnalysis] = useState<ForensicAnalysisDetail | null>(null)
    const [graphData, setGraphData] = useState<AttributionGraphData>({ nodes: [], edges: [] })
    const [cases, setCases] = useState<ForensicCase[]>([])
    const [custody, setCustody] = useState<{
        events: CustodyEvent[]
        verification: { valid: boolean; total_entries: number; broken_sequences: number[]; latest_hash: string | null }
    } | null>(null)
    const [policy, setPolicy] = useState<ForensicsPolicy | null>(null)

    // Analyzer input
    const [rawEmlText, setRawEmlText] = useState(SAMPLE_PRESETS.tor_phish.raw_email)
    const [isAnalyzing, setIsAnalyzing] = useState(false)
    const [isScanningInbox, setIsScanningInbox] = useState(false)
    const [maskPii, setMaskPii] = useState(false)

    // Case creation input
    const [newCaseTitle, setNewCaseTitle] = useState('')
    const [newCaseCampaign, setNewCaseCampaign] = useState('')
    const [trustedInput, setTrustedInput] = useState('')
    const [trustedType, setTrustedType] = useState<'domain' | 'sender'>('domain')

    async function loadAll() {
        try {
            const [d, g, c, cust, pol] = await Promise.all([
                getForensicDashboard(),
                getAttributionGraph(),
                listForensicCases(),
                getCustodyLog(),
                getForensicsPolicy(),
            ])
            setDashboard(d)
            setGraphData(g)
            setCases(c)
            setCustody(cust)
            setPolicy(pol)
            setMaskPii(pol.mask_pii_default)
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to load forensic dashboard', 'error')
        }
    }

    useEffect(() => {
        loadAll()
        const targetId = searchParams.get('id')
        if (targetId) {
            getForensicAnalysis(targetId)
                .then((detail) => {
                    setSelectedAnalysis(detail)
                    setActiveTab('analyzer')
                })
                .catch(() => {})
        }
        const timer = setInterval(() => {
            if (document.visibilityState === 'visible') {
                loadAll()
            }
        }, 60000)
        return () => clearInterval(timer)
    }, [])

    async function handleScanInbox() {
        setIsScanningInbox(true)
        try {
            const res = await scanConnectedInbox(100)
            if (!res.connected) {
                addToast('Connect Gmail or Yahoo OAuth to scan live inbox emails', 'info')
            } else {
                addToast(
                    `Scanned ${res.scanned} new email(s) out of top ${res.total_fetched} (${res.alerts} threat alert(s))`,
                    res.alerts > 0 ? 'error' : 'success'
                )
                await loadAll()
            }
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Inbox scan failed', 'error')
        } finally {
            setIsScanningInbox(false)
        }
    }

    async function openAnalysis(id: string) {
        try {
            const detail = await getForensicAnalysis(id)
            setSelectedAnalysis(detail)
            setActiveTab('analyzer')
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to load analysis', 'error')
        }
    }

    async function handleAnalyzeRaw() {
        if (!rawEmlText.trim()) return
        setIsAnalyzing(true)
        try {
            const detail = await analyzeForensics({ raw_email: rawEmlText })
            setSelectedAnalysis(detail)
            addToast(
                `Analyzed: ${detail.detection.classification.toUpperCase()} (${detail.detection.score}/100)`,
                detail.detection.is_safe ? 'success' : 'error'
            )
            await loadAll()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Analysis failed', 'error')
        } finally {
            setIsAnalyzing(false)
        }
    }

    async function handleEmlUpload(file: File) {
        setIsAnalyzing(true)
        try {
            const detail = await analyzeEmlFile(file)
            setSelectedAnalysis(detail)
            setActiveTab('analyzer')
            addToast(`Analyzed "${file.name}"`, 'success')
            await loadAll()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'EML upload failed', 'error')
        } finally {
            setIsAnalyzing(false)
        }
    }

    async function handleMarkNeverUnsafe(entryType: 'sender' | 'domain', val: string) {
        if (!val.trim()) return
        try {
            const updated = await addTrustedAllowlist(entryType, val.trim())
            setPolicy(updated)
            addToast(`Marked "${val.trim()}" as Always Safe (Never Unsafe)`, 'success')
            await loadAll()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to update allowlist', 'error')
        }
    }

    async function handleCreateCase() {
        if (!newCaseTitle.trim()) return
        try {
            await createForensicCase({
                title: newCaseTitle.trim(),
                campaign_id: newCaseCampaign.trim() || selectedAnalysis?.campaign_id || undefined,
                analysis_ids: selectedAnalysis ? [selectedAnalysis.id] : [],
            })
            setNewCaseTitle('')
            setNewCaseCampaign('')
            addToast('Investigative case created', 'success')
            await loadAll()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to create case', 'error')
        }
    }

    return (
        <div className="forensics-page">
            <div className="forensics-header">
                <div className="forensics-title-group">
                    <div className="forensics-icon">
                        <ShieldAlert size={22} />
                    </div>
                    <div>
                        <h1>Forensic Threat Intelligence &amp; Origin Trace</h1>
                        <p className="qudrive-subtitle">
                            SIH 26106 &bull; AI Phishing/BEC Detection, SMTP GeoLocation, Graph Attribution &amp; Chain-of-Custody
                        </p>
                    </div>
                </div>

                <div className="forensics-tabs">
                    <button
                        className="qudrive-btn primary"
                        onClick={handleScanInbox}
                        disabled={isScanningInbox}
                        title="Scan top 100 emails in connected Gmail/Yahoo Inbox without marking unread mail as read"
                    >
                        <ShieldAlert size={15} /> {isScanningInbox ? 'Scanning Top 100...' : 'Scan Top 100 Inbox'}
                    </button>
                    <button
                        className={`forensics-tab ${activeTab === 'overview' ? 'active' : ''}`}
                        onClick={() => setActiveTab('overview')}
                    >
                        <Activity size={15} /> Overview &amp; Alerts
                    </button>
                    <button
                        className={`forensics-tab ${activeTab === 'analyzer' ? 'active' : ''}`}
                        onClick={() => setActiveTab('analyzer')}
                    >
                        <FileSearch size={15} /> Analyzer &amp; GeoMap
                    </button>
                    <button
                        className={`forensics-tab ${activeTab === 'graph' ? 'active' : ''}`}
                        onClick={() => setActiveTab('graph')}
                    >
                        <Network size={15} /> Attribution Graph
                    </button>
                    <button
                        className={`forensics-tab ${activeTab === 'cases' ? 'active' : ''}`}
                        onClick={() => setActiveTab('cases')}
                    >
                        <Briefcase size={15} /> Cases &amp; Custody
                    </button>
                </div>
            </div>

            {dashboard && (
                <div className="forensics-kpi-grid">
                    <div className="kpi-card">
                        <div className="kpi-label">Emails Scanned</div>
                        <div className="kpi-val">{dashboard.kpis.total_scanned}</div>
                    </div>
                    <div className="kpi-card">
                        <div className="kpi-label">Threats Detected</div>
                        <div className="kpi-val" style={{ color: '#ef4444' }}>
                            {dashboard.kpis.threats_detected}
                        </div>
                    </div>
                    <div className="kpi-card">
                        <div className="kpi-label">Phishing / BEC</div>
                        <div className="kpi-val">
                            {dashboard.kpis.phishing_count} / {dashboard.kpis.bec_count}
                        </div>
                    </div>
                    <div className="kpi-card">
                        <div className="kpi-label">Active Campaigns</div>
                        <div className="kpi-val">{dashboard.kpis.active_campaigns}</div>
                    </div>
                    <div className="kpi-card">
                        <div className="kpi-label">Tracked IOCs</div>
                        <div className="kpi-val">{dashboard.kpis.tracked_iocs}</div>
                    </div>
                    <div className="kpi-card">
                        <div className="kpi-label">Custody Ledger</div>
                        <div
                            className="kpi-val"
                            style={{ color: dashboard.custody_integrity.valid ? '#22c55e' : '#ef4444', fontSize: '1.05rem' }}
                        >
                            {dashboard.custody_integrity.valid ? 'VERIFIED' : 'TAMPERED'} (
                            {dashboard.custody_integrity.total_entries})
                        </div>
                    </div>
                </div>
            )}

            {activeTab === 'overview' && dashboard && (
                <div className="forensics-grid-2">
                    <div className="forensics-panel">
                        <h3>
                            <AlertTriangle size={17} color="#ef4444" /> Real-Time High-Risk Alerts
                        </h3>
                        {dashboard.recent_alerts.length === 0 ? (
                            <div className="empty-state">
                                No high-risk alerts yet. Open "Analyzer &amp; GeoMap" to scan an `.eml` or inspect inbox mail.
                            </div>
                        ) : (
                            dashboard.recent_alerts.map((a) => (
                                <div
                                    key={a.id}
                                    onClick={() => openAnalysis(a.id)}
                                    style={{
                                        padding: '0.7rem',
                                        borderRadius: 'var(--radius-sm)',
                                        background: 'var(--color-bg-tertiary)',
                                        border: '1px solid var(--color-border)',
                                        cursor: 'pointer',
                                    }}
                                >
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                        <strong>{a.subject}</strong>
                                        <span className={`risk-badge ${a.classification}`}>
                                            {a.classification} ({a.risk_score})
                                        </span>
                                    </div>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 4, gap: 8 }}>
                                        <span style={{ fontSize: '0.8rem', color: 'var(--color-text-secondary)' }}>
                                            From: {a.sender} &bull; Origin: {a.origin_ip || 'N/A'} ({a.origin_country || 'Unknown'}) &bull;{' '}
                                            {a.campaign_id || 'Single'}
                                        </span>
                                        {a.sender_domain && (
                                            <button
                                                className="qudrive-btn"
                                                style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }}
                                                onClick={(e) => {
                                                    e.stopPropagation()
                                                    handleMarkNeverUnsafe('domain', a.sender_domain)
                                                }}
                                            >
                                                Never Unsafe
                                            </button>
                                        )}
                                    </div>
                                </div>
                            ))
                        )}
                    </div>

                    <div className="forensics-panel">
                        <h3>Recent Forensic Scans</h3>
                        <div className="qudrive-table-wrap">
                            <table className="qudrive-table">
                                <thead>
                                    <tr>
                                        <th>Subject</th>
                                        <th>Origin</th>
                                        <th>Verdict</th>
                                        <th>Attribution</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {dashboard.recent_analyses.length === 0 ? (
                                        <tr>
                                            <td colSpan={4} className="empty-state">
                                                No scans recorded yet.
                                            </td>
                                        </tr>
                                    ) : (
                                        dashboard.recent_analyses.map((item) => (
                                            <tr
                                                key={item.id}
                                                onClick={() => openAnalysis(item.id)}
                                                style={{ cursor: 'pointer' }}
                                            >
                                                <td>{item.subject}</td>
                                                <td>{item.origin_ip ? `${item.origin_ip} (${item.origin_country})` : 'N/A'}</td>
                                                <td>
                                                    <span className={`risk-badge ${item.classification}`}>
                                                        {item.classification} ({item.risk_score})
                                                    </span>
                                                </td>
                                                <td>{item.attribution_type}</td>
                                            </tr>
                                        ))
                                    )}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            )}

            {activeTab === 'analyzer' && (
                <div className="forensics-grid-2">
                    <div className="forensics-panel">
                        <h3>
                            <FileSearch size={17} /> Raw Email / `.eml` Forensic Ingestion
                        </h3>

                        <div className="preset-row">
                            {Object.entries(SAMPLE_PRESETS).map(([key, preset]) => (
                                <button
                                    key={key}
                                    className="qudrive-btn"
                                    onClick={() => setRawEmlText(preset.raw_email)}
                                >
                                    {preset.label}
                                </button>
                            ))}
                        </div>

                        <textarea
                            className="forensics-textarea"
                            rows={14}
                            value={rawEmlText}
                            onChange={(e) => setRawEmlText(e.target.value)}
                            placeholder="Paste full RFC822 raw email headers + body..."
                        />

                        <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>
                            <button className="qudrive-btn primary" onClick={handleAnalyzeRaw} disabled={isAnalyzing}>
                                <Activity size={15} />
                                {isAnalyzing ? 'Running Deep Forensics...' : 'Run Forensic Analysis'}
                            </button>
                            <label className="qudrive-btn">
                                <Upload size={15} />
                                <span>Upload `.eml` File</span>
                                <input
                                    type="file"
                                    accept=".eml,.txt"
                                    style={{ display: 'none' }}
                                    onChange={(e) => e.target.files?.[0] && handleEmlUpload(e.target.files[0])}
                                />
                            </label>
                        </div>
                    </div>

                    <div className="forensics-panel">
                        {!selectedAnalysis ? (
                            <div className="empty-state">
                                Submit raw email headers/body or select an alert to inspect origin geolocation, relay hops, SPF/DKIM/DMARC alignment, and attribution.
                            </div>
                        ) : (
                            <>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                                    <div>
                                        <h3 style={{ marginBottom: 4 }}>{selectedAnalysis.subject}</h3>
                                        <div style={{ fontSize: '0.8rem', color: 'var(--color-text-secondary)' }}>
                                            From: {selectedAnalysis.sender} &bull; Evidence SHA-256:{' '}
                                            <code>{selectedAnalysis.evidence_sha256.slice(0, 14)}...</code>
                                        </div>
                                    </div>
                                    <span className={`risk-badge ${selectedAnalysis.detection.classification}`}>
                                        {selectedAnalysis.detection.classification} &bull; {selectedAnalysis.detection.score}/100
                                    </span>
                                </div>

                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: '0.82rem' }}>
                                        <input
                                            type="checkbox"
                                            checked={maskPii}
                                            onChange={(e) => setMaskPii(e.target.checked)}
                                        />
                                        <EyeOff size={14} /> PII Compliance Masking on Export
                                    </label>
                                    <div style={{ display: 'flex', gap: '0.45rem' }}>
                                        <button
                                            className="qudrive-btn"
                                            onClick={() => downloadForensicReport(selectedAnalysis.id, 'json', maskPii)}
                                        >
                                            <Download size={14} /> JSON Report
                                        </button>
                                        <button
                                            className="qudrive-btn primary"
                                            onClick={() => downloadForensicReport(selectedAnalysis.id, 'html', maskPii)}
                                        >
                                            <Download size={14} /> Evidentiary HTML
                                        </button>
                                    </div>
                                </div>

                                <div className="auth-matrix">
                                    <span className={`auth-chip ${selectedAnalysis.header_analysis.authentication.spf === 'pass' ? 'pass' : 'fail'}`}>
                                        SPF: {selectedAnalysis.header_analysis.authentication.spf.toUpperCase()}
                                    </span>
                                    <span className={`auth-chip ${selectedAnalysis.header_analysis.authentication.dkim === 'pass' ? 'pass' : 'fail'}`}>
                                        DKIM: {selectedAnalysis.header_analysis.authentication.dkim.toUpperCase()}
                                    </span>
                                    <span className={`auth-chip ${selectedAnalysis.header_analysis.authentication.dmarc === 'pass' ? 'pass' : 'fail'}`}>
                                        DMARC: {selectedAnalysis.header_analysis.authentication.dmarc.toUpperCase()}
                                    </span>
                                    <span className="auth-chip">
                                        Attribution: {selectedAnalysis.attribution.attribution_type} ({selectedAnalysis.attribution.confidence}%)
                                    </span>
                                    {selectedAnalysis.campaign_id && (
                                        <span className="auth-chip">Campaign: {selectedAnalysis.campaign_id}</span>
                                    )}
                                </div>

                                <h3>
                                    <Globe size={16} /> Origin Trace &amp; GeoLocation Map
                                </h3>
                                <GeoTraceMap
                                    originGeo={selectedAnalysis.origin_geo}
                                    relayHops={selectedAnalysis.header_analysis.relay_hops}
                                />

                                <h3>Threat &amp; Header Anomaly Indicators</h3>
                                <ul style={{ margin: 0, paddingLeft: '1.2rem', fontSize: '0.84rem' }}>
                                    {selectedAnalysis.detection.reasons.map((r, idx) => (
                                        <li key={idx}>{r}</li>
                                    ))}
                                    {selectedAnalysis.header_analysis.anomalies.map((a, idx) => (
                                        <li key={`anom-${idx}`}>
                                            <strong>[{a.severity.toUpperCase()}]</strong> {a.description}
                                        </li>
                                    ))}
                                </ul>

                                <h3>SMTP Relay Hop Timeline</h3>
                                <div className="hop-timeline">
                                    {selectedAnalysis.header_analysis.relay_hops.map((h) => (
                                        <div key={h.hop} className="hop-item">
                                            <strong>Hop {h.hop}:</strong> {h.from_host || 'unknown'} &rarr; {h.by_host || 'unknown'}{' '}
                                            ({h.ip || 'no IP'}) &bull; {h.protocol} {h.tls ? '(TLS)' : '(No TLS)'}
                                            {h.geo && ` • ${h.geo.city}, ${h.geo.country} [${h.geo.asn}]`}
                                        </div>
                                    ))}
                                </div>
                            </>
                        )}
                    </div>
                </div>
            )}

            {activeTab === 'graph' && (
                <div className="forensics-panel">
                    <h3>
                        <Network size={18} /> Entity Correlation &amp; Campaign Attribution Graph
                    </h3>
                    <AttributionGraph data={graphData} />
                </div>
            )}

            {activeTab === 'cases' && (
                <div className="forensics-grid-2">
                    <div className="forensics-panel">
                        <h3>
                            <Briefcase size={17} /> Investigative Cases &amp; Campaigns
                        </h3>
                        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                            <input
                                className="forensics-input"
                                style={{ flex: 2 }}
                                placeholder="New investigative case title..."
                                value={newCaseTitle}
                                onChange={(e) => setNewCaseTitle(e.target.value)}
                            />
                            <input
                                className="forensics-input"
                                style={{ flex: 1 }}
                                placeholder="Campaign ID (optional)"
                                value={newCaseCampaign}
                                onChange={(e) => setNewCaseCampaign(e.target.value)}
                            />
                            <button className="qudrive-btn primary" onClick={handleCreateCase}>
                                Open Case
                            </button>
                        </div>

                        {cases.length === 0 ? (
                            <div className="empty-state">No open forensic cases.</div>
                        ) : (
                            cases.map((c) => (
                                <div
                                    key={c.id}
                                    style={{
                                        padding: '0.75rem',
                                        borderRadius: 'var(--radius-sm)',
                                        background: 'var(--color-bg-tertiary)',
                                        border: '1px solid var(--color-border)',
                                        display: 'flex',
                                        flexDirection: 'column',
                                        gap: '0.45rem',
                                    }}
                                >
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                                        <strong>
                                            {c.id}: {c.title}
                                        </strong>
                                        <select
                                            className="qudrive-select"
                                            value={c.status}
                                            onChange={async (e) => {
                                                await updateForensicCase(c.id, { status: e.target.value })
                                                addToast(`Case ${c.id} updated`, 'success')
                                                loadAll()
                                            }}
                                        >
                                            <option value="open">Open</option>
                                            <option value="investigating">Investigating</option>
                                            <option value="escalated">Escalated (CERT/LE)</option>
                                            <option value="closed">Closed</option>
                                        </select>
                                    </div>
                                    <div style={{ fontSize: '0.78rem', color: 'var(--color-text-secondary)' }}>
                                        Campaign: {c.campaign_id || 'Custom'} &bull; Linked Evidence: {c.analysis_ids.length}
                                    </div>
                                </div>
                            ))
                        )}
                    </div>

                    <div className="forensics-panel">
                        <h3>
                            <ShieldCheck size={17} /> Chain-of-Custody &amp; Privacy Compliance
                        </h3>
                        {custody && (
                            <div className="geo-selected-bar">
                                <span>
                                    Ledger Status:{' '}
                                    <strong style={{ color: custody.verification.valid ? '#22c55e' : '#ef4444' }}>
                                        {custody.verification.valid ? 'VALID (SHA-256 + Dilithium3)' : 'BROKEN LINK'}
                                    </strong>
                                </span>
                                <span>Entries: {custody.verification.total_entries}</span>
                            </div>
                        )}

                        {policy && (
                            <>
                                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.6rem', fontSize: '0.82rem' }}>
                                    <label>
                                        Retention (Days)
                                        <input
                                            type="number"
                                            className="forensics-input"
                                            value={policy.retention_days}
                                            onChange={async (e) => {
                                                const updated = await updateForensicsPolicy({
                                                    retention_days: Number(e.target.value),
                                                })
                                                setPolicy(updated)
                                            }}
                                        />
                                    </label>
                                    <label>
                                        Alert Threshold (0-100)
                                        <input
                                            type="number"
                                            className="forensics-input"
                                            value={policy.auto_alert_threshold}
                                            onChange={async (e) => {
                                                const updated = await updateForensicsPolicy({
                                                    auto_alert_threshold: Number(e.target.value),
                                                })
                                                setPolicy(updated)
                                            }}
                                        />
                                    </label>
                                </div>

                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                                    <strong style={{ fontSize: '0.84rem' }}>
                                        Trusted Allowlist (Can Never Be Marked Unsafe)
                                    </strong>
                                    <div style={{ display: 'flex', gap: '0.45rem' }}>
                                        <select
                                            className="qudrive-select"
                                            value={trustedType}
                                            onChange={(e) => setTrustedType(e.target.value as 'domain' | 'sender')}
                                        >
                                            <option value="domain">Domain</option>
                                            <option value="sender">Exact Email</option>
                                        </select>
                                        <input
                                            className="forensics-input"
                                            placeholder={trustedType === 'domain' ? 'e.g. aicte-india.org' : 'e.g. alerts@bank.com'}
                                            value={trustedInput}
                                            onChange={(e) => setTrustedInput(e.target.value)}
                                        />
                                        <button
                                            className="qudrive-btn primary"
                                            onClick={() => {
                                                handleMarkNeverUnsafe(trustedType, trustedInput)
                                                setTrustedInput('')
                                            }}
                                        >
                                            Add Safe
                                        </button>
                                    </div>
                                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                                        {policy.trusted_domains.map((d) => (
                                            <span key={`td-${d}`} className="mini-tag" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                                                @{d}
                                                <button
                                                    style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }}
                                                    onClick={async () => setPolicy(await removeTrustedAllowlist('domain', d))}
                                                >
                                                    &times;
                                                </button>
                                            </span>
                                        ))}
                                        {policy.trusted_senders.map((s) => (
                                            <span key={`ts-${s}`} className="mini-tag" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                                                {s}
                                                <button
                                                    style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }}
                                                    onClick={async () => setPolicy(await removeTrustedAllowlist('sender', s))}
                                                >
                                                    &times;
                                                </button>
                                            </span>
                                        ))}
                                    </div>
                                </div>
                            </>
                        )}

                        <div className="qudrive-table-wrap" style={{ maxHeight: 260, overflowY: 'auto' }}>
                            <table className="qudrive-table">
                                <thead>
                                    <tr>
                                        <th>#</th>
                                        <th>Action</th>
                                        <th>Target</th>
                                        <th>Hash Prefix</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {custody?.events.map((ev) => (
                                        <tr key={ev.id}>
                                            <td>{ev.seq}</td>
                                            <td>{ev.action}</td>
                                            <td>
                                                <code>{ev.target_id.slice(0, 12)}</code>
                                            </td>
                                            <td>
                                                <code>{ev.entry_hash.slice(0, 14)}...</code>
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            )}
        </div>
    )
}

