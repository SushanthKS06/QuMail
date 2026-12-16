import { useState, useEffect } from 'react'
import { useParams, useNavigate, useLocation } from 'react-router-dom'
import { ArrowLeft, Trash2, Reply, Forward, Download, HardDrive, ShieldAlert } from 'lucide-react'
import DOMPurify from 'isomorphic-dompurify'
import { getEmail, deleteEmail, downloadAttachment } from '../../api/emails'
import { saveEmailAttachmentToDrive } from '../../api/drive'
import { useToast } from '../Toast/Toast'
import SecurityBadge from '../Security/SecurityBadge'
import type { Email } from '../../types/email'
import './EmailView.css'

export default function EmailView() {
    const { messageId } = useParams<{ messageId: string }>()
    const navigate = useNavigate()
    const { addToast } = useToast()
    const [email, setEmail] = useState<Email | null>(null)
    const [isLoading, setIsLoading] = useState(true)
    const [error, setError] = useState<string | null>(null)

    const location = useLocation()
    const queryParams = new URLSearchParams(location.search)
    const folder = queryParams.get('folder') || 'INBOX'

    useEffect(() => {
        if (messageId) {
            loadEmail(messageId, folder)
        }
    }, [messageId, folder])

    async function loadEmail(id: string, folderStr: string) {
        setIsLoading(true)
        setError(null)

        try {
            const data = await getEmail(id, folderStr)
            setEmail(data)
        } catch (err) {
            setError(err instanceof Error ? err.message : 'Failed to load email')
        } finally {
            setIsLoading(false)
        }
    }

    async function handleDelete() {
        if (!messageId || !confirm('Delete this email?')) return

        try {
            await deleteEmail(messageId)
            navigate('/inbox')
        } catch (err) {
            alert('Failed to delete email')
        }
    }

    async function handleDownload(attachmentId: string, filename: string) {
        if (!messageId) return
        try {
            await downloadAttachment(messageId, attachmentId, filename)
        } catch (err) {
            alert('Failed to download attachment')
        }
    }

    async function handleSaveToDrive(attachmentId: string, filename: string) {
        if (!messageId) return
        try {
            await saveEmailAttachmentToDrive(messageId, attachmentId, 3)
            addToast(`Saved "${filename}" encrypted (L3 PQC) to QuDrive!`, 'success')
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to save to QuDrive', 'error')
        }
    }

    if (isLoading) {
        return (
            <div className="email-view-loading">
                <div className="loading-spinner"></div>
                <p>Loading email...</p>
            </div>
        )
    }

    if (error || !email) {
        return (
            <div className="email-view-error">
                <p>{error || 'Email not found'}</p>
                <button onClick={() => navigate('/inbox')}>Back to Inbox</button>
            </div>
        )
    }

    return (
        <div className="email-view">
            <div className="email-view-toolbar">
                <button className="toolbar-button" onClick={() => navigate(-1)}>
                    <ArrowLeft size={18} />
                    <span>Back</span>
                </button>

                <div className="toolbar-actions">
                    <button className="toolbar-button">
                        <Reply size={18} />
                        <span>Reply</span>
                    </button>
                    <button className="toolbar-button">
                        <Forward size={18} />
                        <span>Forward</span>
                    </button>
                    <button className="toolbar-button danger" onClick={handleDelete}>
                        <Trash2 size={18} />
                        <span>Delete</span>
                    </button>
                    {email.forensic_analysis_id && (
                        <button
                            className="toolbar-button"
                            onClick={() => navigate(`/forensics?id=${encodeURIComponent(email.forensic_analysis_id!)}`)}
                            title="Open Deep Origin Trace & Forensic Report"
                        >
                            <ShieldAlert size={18} />
                            <span>Forensic Trace</span>
                        </button>
                    )}
                </div>
            </div>

            <div className="email-view-content">
                <div className="email-view-header">
                    <div className="email-view-title">
                        <h1>{email.subject}</h1>
                        <SecurityBadge level={email.security_level} size="large" showLabel />
                        {email.ai_security_score !== undefined && email.ai_security_score > 50 && (
                            <div className="ai-warning" style={{ color: '#ff4444', marginLeft: '1rem', fontWeight: 'bold' }} title={email.ai_security_reasons?.join('\n')}>
                                ⚠️ AI Threat Score: {email.ai_security_score}%
                            </div>
                        )}
                    </div>

                    <div className="email-meta">
                        <div className="email-meta-row">
                            <span className="meta-label">From:</span>
                            <span className="meta-value">{email.from}</span>
                        </div>
                        <div className="email-meta-row">
                            <span className="meta-label">To:</span>
                            <span className="meta-value">{email.to.join(', ')}</span>
                        </div>
                        {email.cc && email.cc.length > 0 && (
                            <div className="email-meta-row">
                                <span className="meta-label">Cc:</span>
                                <span className="meta-value">{email.cc.join(', ')}</span>
                            </div>
                        )}
                        <div className="email-meta-row">
                            <span className="meta-label">Date:</span>
                            <span className="meta-value">
                                {new Date(email.received_at).toLocaleString()}
                            </span>
                        </div>
                        {email.key_id && (
                            <div className="email-meta-row">
                                <span className="meta-label">Key ID:</span>
                                <span className="meta-value key-id">{email.key_id}</span>
                            </div>
                        )}
                        {(email.origin_ip || email.auth_summary) && (
                            <div className="email-meta-row">
                                <span className="meta-label">Forensics:</span>
                                <span className="meta-value">
                                    {email.ai_classification ? `${email.ai_classification.toUpperCase()} ` : ''}
                                    {email.origin_ip ? `• Origin ${email.origin_ip} (${email.origin_country || 'Unknown'}) ` : ''}
                                    {email.auth_summary
                                        ? `• SPF:${(email.auth_summary.spf || '?').toUpperCase()} DKIM:${(email.auth_summary.dkim || '?').toUpperCase()} DMARC:${(email.auth_summary.dmarc || '?').toUpperCase()}`
                                        : ''}
                                </span>
                            </div>
                        )}
                    </div>
                </div>

                <div className="email-body">
                    {email.html_body ? (
                        <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(email.html_body) }} />
                    ) : (
                        <pre>{email.body}</pre>
                    )}
                </div>

                {email.attachments && email.attachments.length > 0 && (
                    <div className="email-attachments">
                        <h3>Attachments ({email.attachments.length})</h3>
                        <div className="attachment-list">
                            {email.attachments.map((att) => (
                                <div key={att.id} className="attachment-item">
                                    <span className="attachment-name">{att.filename}</span>
                                    <span className="attachment-size">{formatSize(att.size)}</span>
                                    <button
                                        className="attachment-download"
                                        onClick={() => handleDownload(att.id, att.filename)}
                                        title={`Download ${att.filename}`}
                                    >
                                        <Download size={14} />
                                    </button>
                                    <button
                                        className="attachment-download"
                                        onClick={() => handleSaveToDrive(att.id, att.filename)}
                                        title={`Save ${att.filename} to QuDrive Vault (L3 PQC)`}
                                    >
                                        <HardDrive size={14} />
                                    </button>
                                </div>
                            ))}
                        </div>
                    </div>
                )}
            </div>
        </div>
    )
}

function formatSize(bytes: number): string {
    if (bytes < 1024) return bytes + ' B'
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB'
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB'
}
