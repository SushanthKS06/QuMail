import { API_BASE, api, getAuthToken } from './client'
import type {
    AttributionGraphData,
    CustodyEvent,
    ForensicAnalysisDetail,
    ForensicAnalysisSummary,
    ForensicCase,
    ForensicDashboardData,
    ForensicsPolicy,
} from '../types/forensics'

export async function getForensicDashboard(): Promise<ForensicDashboardData> {
    return api.get<ForensicDashboardData>('/forensics/dashboard')
}

export async function analyzeForensics(payload: {
    raw_email?: string
    subject?: string
    body?: string
    sender?: string
    raw_headers?: string
}): Promise<ForensicAnalysisDetail> {
    return api.post<ForensicAnalysisDetail>('/forensics/analyze', payload)
}

export async function analyzeEmlFile(file: File): Promise<ForensicAnalysisDetail> {
    const formData = new FormData()
    formData.append('file', file)
    return api.post<ForensicAnalysisDetail>('/forensics/analyze-eml', formData)
}

export async function listForensicAnalyses(classification?: string): Promise<ForensicAnalysisSummary[]> {
    const q = classification ? `?classification=${encodeURIComponent(classification)}` : ''
    const res = await api.get<{ analyses: ForensicAnalysisSummary[] }>(`/forensics/analyses${q}`)
    return res.analyses
}

export async function getForensicAnalysis(id: string): Promise<ForensicAnalysisDetail> {
    return api.get<ForensicAnalysisDetail>(`/forensics/analyses/${encodeURIComponent(id)}`)
}

export async function getAttributionGraph(): Promise<AttributionGraphData> {
    return api.get<AttributionGraphData>('/forensics/graph')
}

export async function listForensicCases(): Promise<ForensicCase[]> {
    const res = await api.get<{ cases: ForensicCase[] }>('/forensics/cases')
    return res.cases
}

export async function createForensicCase(payload: {
    title: string
    severity?: string
    campaign_id?: string | null
    summary?: string
    analysis_ids?: string[]
}): Promise<ForensicCase> {
    return api.post<ForensicCase>('/forensics/cases', payload)
}

export async function updateForensicCase(
    caseId: string,
    payload: { status?: string; notes?: string }
): Promise<ForensicCase> {
    return api.patch<ForensicCase>(`/forensics/cases/${encodeURIComponent(caseId)}`, payload)
}

export async function getCustodyLog(): Promise<{
    events: CustodyEvent[]
    verification: { valid: boolean; total_entries: number; broken_sequences: number[]; latest_hash: string | null }
}> {
    return api.get('/forensics/custody')
}

export async function getForensicsPolicy(): Promise<ForensicsPolicy> {
    return api.get<ForensicsPolicy>('/forensics/policy')
}

export async function updateForensicsPolicy(policy: Partial<ForensicsPolicy>): Promise<ForensicsPolicy> {
    return api.put<ForensicsPolicy>('/forensics/policy', policy)
}

export async function addTrustedAllowlist(
    entryType: 'sender' | 'domain',
    value: string
): Promise<ForensicsPolicy> {
    return api.post<ForensicsPolicy>('/forensics/trusted', { entry_type: entryType, value })
}

export async function removeTrustedAllowlist(
    entryType: 'sender' | 'domain',
    value: string
): Promise<ForensicsPolicy> {
    return api.delete<ForensicsPolicy>(
        `/forensics/trusted?entry_type=${entryType}&value=${encodeURIComponent(value)}`
    )
}

export async function scanConnectedInbox(limit = 100): Promise<{
    scanned: number
    skipped: number
    alerts: number
    total_fetched: number
    connected: boolean
}> {
    return api.post(`/forensics/scan-inbox?limit=${limit}`, {})
}

export async function downloadForensicReport(
    analysisId: string,
    format: 'json' | 'html',
    maskPii: boolean
): Promise<void> {
    const token = getAuthToken()
    const response = await fetch(
        `${API_BASE}/forensics/reports/${encodeURIComponent(analysisId)}?format=${format}&mask_pii=${maskPii}`,
        { headers: token ? { Authorization: `Bearer ${token}` } : {} }
    )
    if (!response.ok) throw new Error('Failed to export forensic report')
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `qumail_forensic_report_${analysisId.slice(0, 8)}.${format}`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
}

