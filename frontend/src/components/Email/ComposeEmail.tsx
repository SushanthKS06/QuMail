import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Send, X, Paperclip, HardDrive, Link2 } from 'lucide-react'
import { API_BASE } from '../../api/client'
import { sendEmail } from '../../api/emails'
import type { SendEmailForm } from '../../api/emails'
import { listDriveFiles, createDriveShare } from '../../api/drive'
import type { DriveFile } from '../../types/drive'
import SecurityLevelSelector from '../Security/SecurityLevelSelector'
import type { SecurityLevel } from '../../types/email'
import { useToast } from '../Toast/Toast'
import '../Drive/QuDrivePage.css'
import './ComposeEmail.css'

export default function ComposeEmail() {
    const navigate = useNavigate()
    const { addToast } = useToast()
    const [attachments, setAttachments] = useState<File[]>([])
    const [driveAttachments, setDriveAttachments] = useState<DriveFile[]>([])
    const [showDrivePicker, setShowDrivePicker] = useState(false)
    const [driveFiles, setDriveFiles] = useState<DriveFile[]>([])
    const [to, setTo] = useState('')
    const [cc, setCc] = useState('')
    const [subject, setSubject] = useState('')
    const [body, setBody] = useState('')
    const [securityLevel, setSecurityLevel] = useState<SecurityLevel>(2)
    const [isSending, setIsSending] = useState(false)
    const [error, setError] = useState<string | null>(null)

    const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
        if (e.target.files) {
            setAttachments(prev => [...prev, ...Array.from(e.target.files!)])
        }
    }

    const removeAttachment = (index: number) => {
        setAttachments(prev => prev.filter((_, i) => i !== index))
    }

    const removeDriveAttachment = (id: string) => {
        setDriveAttachments(prev => prev.filter(f => f.id !== id))
    }

    async function openDrivePicker() {
        try {
            const files = await listDriveFiles()
            setDriveFiles(files)
            setShowDrivePicker(true)
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to load QuDrive files', 'error')
        }
    }

    async function insertShareLink(file: DriveFile) {
        try {
            const share = await createDriveShare(file.id, {
                recipient_email: to.split(',')[0]?.trim() || undefined,
                expires_in_hours: 72,
                max_downloads: 5,
            })
            const shareLine = `\n\n[QuDrive Quantum-Encrypted File: ${file.filename}]\nDownload URL: ${API_BASE.replace('/api/v1', '')}${share.share_url}\n(Expires in 72h • Level ${file.security_level} Encrypted)\n`
            setBody(prev => prev + shareLine)
            setShowDrivePicker(false)
            addToast(`Inserted QuDrive share link for ${file.filename}`, 'success')
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to create share link', 'error')
        }
    }

    async function handleSend() {
        if (!to.trim()) {
            setError('Please enter at least one recipient')
            return
        }
        if (!subject.trim()) {
            setError('Please enter a subject')
            return
        }
        if (!body.trim() && attachments.length === 0 && driveAttachments.length === 0) {
            setError('Please enter a message or add attachments')
            return
        }

        setIsSending(true)
        setError(null)

        try {
            const toAddresses = to.split(',').map(e => e.trim()).filter(Boolean)
            const ccAddresses = cc ? cc.split(',').map(e => e.trim()).filter(Boolean) : []

            const request: SendEmailForm = {
                to: toAddresses,
                cc: ccAddresses,
                subject,
                body,
                security_level: securityLevel,
                attachments: attachments,
                drive_file_ids: driveAttachments.map(f => f.id),
            }

            const result = await sendEmail(request)

            if (result.success) {
                addToast('Email sent successfully', 'success')
                navigate('/sent')
            } else {
                const errorMessage = result.error || 'Failed to send email'
                setError(errorMessage)
                addToast(errorMessage, 'error')
            }
        } catch (err) {
            const errorMessage = err instanceof Error ? err.message : 'Failed to send email'
            setError(errorMessage)
            addToast(errorMessage, 'error')
        } finally {
            setIsSending(false)
        }
    }

    function handleDiscard() {
        if (body.trim() || subject.trim() || attachments.length > 0) {
            if (!confirm('Discard this email?')) return
        }
        navigate(-1)
    }

    return (
        <div className="compose">
            <div className="compose-header">
                <h2>New Message</h2>
                <div className="compose-actions">
                    <label className="compose-button attach">
                        <Paperclip size={18} />
                        <span>Attach</span>
                        <input
                            type="file"
                            multiple
                            onChange={handleFileSelect}
                            style={{ display: 'none' }}
                        />
                    </label>
                    <button
                        className="compose-button discard"
                        onClick={handleDiscard}
                    >
                        <X size={18} />
                        <span>Discard</span>
                    </button>
                    <button
                        className="compose-button send"
                        onClick={handleSend}
                        disabled={isSending}
                    >
                        <Send size={18} />
                        <span>{isSending ? 'Sending...' : 'Send'}</span>
                    </button>
                </div>
            </div>

            {error && (
                <div className="compose-error">
                    {error}
                </div>
            )}

            <div className="compose-form">
                <div className="form-row">
                    <label>To:</label>
                    <input
                        type="text"
                        value={to}
                        onChange={(e) => setTo(e.target.value)}
                        placeholder="recipient@example.com"
                    />
                </div>

                <div className="form-row">
                    <label>Cc:</label>
                    <input
                        type="text"
                        value={cc}
                        onChange={(e) => setCc(e.target.value)}
                        placeholder="cc@example.com (optional)"
                    />
                </div>

                <div className="form-row">
                    <label>Subject:</label>
                    <input
                        type="text"
                        value={subject}
                        onChange={(e) => setSubject(e.target.value)}
                        placeholder="Email subject"
                    />
                </div>

                <div className="form-row security-row">
                    <label>Security:</label>
                    <SecurityLevelSelector
                        value={securityLevel}
                        onChange={setSecurityLevel}
                    />
                </div>

                <div className="form-row body-row">
                    <textarea
                        value={body}
                        onChange={(e) => setBody(e.target.value)}
                        placeholder="Write your message..."
                        rows={15}
                    />
                </div>

                {(attachments.length > 0 || driveAttachments.length > 0) && (
                    <div className="attachments-list">
                        {attachments.map((file, i) => (
                            <div key={`local-${i}`} className="attachment-chip">
                                <span className="attachment-name">{file.name}</span>
                                <span className="attachment-size">({(file.size / 1024).toFixed(1)} KB)</span>
                                <button onClick={() => removeAttachment(i)} className="remove-attachment">
                                    <X size={14} />
                                </button>
                            </div>
                        ))}
                        {driveAttachments.map((file) => (
                            <div key={`drive-${file.id}`} className="attachment-chip" title="Attached from QuDrive Vault">
                                <HardDrive size={13} style={{ marginRight: 4 }} />
                                <span className="attachment-name">{file.filename}</span>
                                <span className="attachment-size">(QuDrive L{file.security_level})</span>
                                <button onClick={() => removeDriveAttachment(file.id)} className="remove-attachment">
                                    <X size={14} />
                                </button>
                            </div>
                        ))}
                    </div>
                )}

                <div className="form-row attachments-row" style={{ gap: '0.75rem', flexWrap: 'wrap' }}>
                    <label className="attach-button">
                        <Paperclip size={16} />
                        <span>Attach files</span>
                        <input
                            type="file"
                            multiple
                            onChange={handleFileSelect}
                            style={{ display: 'none' }}
                        />
                    </label>
                    <button type="button" className="attach-button" onClick={openDrivePicker}>
                        <HardDrive size={16} />
                        <span>Attach / Link from QuDrive</span>
                    </button>
                </div>
            </div>

            {showDrivePicker && (
                <div className="qudrive-modal-backdrop" onClick={() => setShowDrivePicker(false)}>
                    <div className="qudrive-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 560 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <h3>Select File from QuDrive Vault</h3>
                            <button className="icon-btn" onClick={() => setShowDrivePicker(false)}>
                                <X size={18} />
                            </button>
                        </div>
                        {driveFiles.length === 0 ? (
                            <p style={{ color: 'var(--color-text-secondary)' }}>
                                Your QuDrive root vault is empty. Upload files in QuDrive first.
                            </p>
                        ) : (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxHeight: 320, overflowY: 'auto' }}>
                                {driveFiles.map((df) => (
                                    <div
                                        key={df.id}
                                        style={{
                                            display: 'flex',
                                            justifyContent: 'space-between',
                                            alignItems: 'center',
                                            padding: '0.6rem 0.75rem',
                                            background: 'var(--color-bg-tertiary)',
                                            borderRadius: 'var(--radius-sm)',
                                            border: '1px solid var(--color-border)',
                                        }}
                                    >
                                        <div>
                                            <div style={{ fontWeight: 500 }}>{df.filename}</div>
                                            <div style={{ fontSize: '0.75rem', color: 'var(--color-text-secondary)' }}>
                                                Level {df.security_level} &bull; {(df.original_size / 1024).toFixed(1)} KB
                                            </div>
                                        </div>
                                        <div style={{ display: 'flex', gap: '0.4rem' }}>
                                            <button
                                                type="button"
                                                className="qudrive-btn"
                                                onClick={() => {
                                                    if (!driveAttachments.some(d => d.id === df.id)) {
                                                        setDriveAttachments(prev => [...prev, df])
                                                    }
                                                    setShowDrivePicker(false)
                                                }}
                                            >
                                                <Paperclip size={14} /> Attach
                                            </button>
                                            <button
                                                type="button"
                                                className="qudrive-btn primary"
                                                onClick={() => insertShareLink(df)}
                                            >
                                                <Link2 size={14} /> Share Link
                                            </button>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>
                </div>
            )}
        </div>
    )
}
