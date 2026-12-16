import { useEffect, useState } from 'react'
import {
    CheckCircle2,
    Copy,
    Download,
    FileLock2,
    Folder,
    FolderPlus,
    HardDrive,
    KeyRound,
    RotateCcw,
    Search,
    Share2,
    ShieldCheck,
    Trash2,
    Upload,
    X,
} from 'lucide-react'
import { API_BASE } from '../../api/client'
import {
    createDriveShare,
    createFolder,
    deleteFolder,
    downloadDriveFile,
    getDriveStats,
    getGoogleDriveStatus,
    listDriveFiles,
    listDriveShares,
    listFolders,
    restoreDriveFile,
    revokeDriveShare,
    trashDriveFile,
    uploadDriveFile,
    verifyDriveFile,
} from '../../api/drive'
import { useAuth } from '../../hooks/useAuth'
import type { DriveFile, DriveFolder, DriveShare, DriveStats, GoogleDriveStatus } from '../../types/drive'
import { useToast } from '../Toast/Toast'
import './QuDrivePage.css'

export default function QuDrivePage() {
    const { addToast } = useToast()
    const { login } = useAuth()
    const [stats, setStats] = useState<DriveStats | null>(null)
    const [gdriveStatus, setGdriveStatus] = useState<GoogleDriveStatus | null>(null)
    const [folders, setFolders] = useState<DriveFolder[]>([])
    const [files, setFiles] = useState<DriveFile[]>([])
    const [shares, setShares] = useState<DriveShare[]>([])
    const [breadcrumbs, setBreadcrumbs] = useState<Array<{ id: string | null; name: string }>>([
        { id: null, name: 'My Quantum Vault' },
    ])
    const [viewMode, setViewMode] = useState<'vault' | 'trash' | 'shares'>('vault')
    const [searchQuery, setSearchQuery] = useState('')
    const [uploadLevel, setUploadLevel] = useState<1 | 2 | 3>(3)
    const [isDragging, setIsDragging] = useState(false)
    const [isUploading, setIsUploading] = useState(false)
    const [isLoading, setIsLoading] = useState(true)

    // Share modal state
    const [shareTarget, setShareTarget] = useState<DriveFile | null>(null)
    const [shareRecipient, setShareRecipient] = useState('')
    const [shareHours, setShareHours] = useState(72)
    const [shareMaxDownloads, setShareMaxDownloads] = useState<string>('5')
    const [shareCode, setShareCode] = useState('')
    const [createdShare, setCreatedShare] = useState<DriveShare | null>(null)

    const currentFolderId = breadcrumbs[breadcrumbs.length - 1]?.id ?? null

    async function refreshDrive() {
        setIsLoading(true)
        try {
            const [s, allShares, gStatus] = await Promise.all([
                getDriveStats(),
                listDriveShares(),
                getGoogleDriveStatus().catch(() => null),
            ])
            setStats(s)
            setShares(allShares)
            setGdriveStatus(gStatus)

            if (viewMode === 'trash') {
                setFolders([])
                setFiles(await listDriveFiles({ trashed: true }))
            } else if (viewMode === 'vault') {
                const [folderList, fileList] = await Promise.all([
                    searchQuery ? Promise.resolve([]) : listFolders(currentFolderId),
                    listDriveFiles({
                        folderId: searchQuery ? undefined : currentFolderId,
                        search: searchQuery || undefined,
                    }),
                ])
                setFolders(folderList)
                setFiles(fileList)
            }
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to load QuDrive', 'error')
        } finally {
            setIsLoading(false)
        }
    }

    useEffect(() => {
        refreshDrive()
    }, [currentFolderId, viewMode, searchQuery])

    async function handleUploadFiles(fileList: FileList | File[]) {
        const items = Array.from(fileList)
        if (!items.length) return
        setIsUploading(true)
        try {
            for (const f of items) {
                await uploadDriveFile(f, uploadLevel, viewMode === 'vault' ? currentFolderId : null)
            }
            addToast(`Encrypted & stored ${items.length} file(s) at Level ${uploadLevel}`, 'success')
            await refreshDrive()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Upload failed', 'error')
        } finally {
            setIsUploading(false)
        }
    }

    async function handleNewFolder() {
        const name = prompt('Enter new encrypted folder name:')
        if (!name || !name.trim()) return
        try {
            await createFolder(name.trim(), currentFolderId)
            addToast(`Created folder "${name.trim()}"`, 'success')
            await refreshDrive()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to create folder', 'error')
        }
    }

    async function handleVerify(file: DriveFile) {
        try {
            const res = await verifyDriveFile(file.id)
            if (res.verified) {
                addToast(
                    `${file.filename}: SHA-256 & ${file.security_level === 3 ? 'Dilithium3 signature ' : ''}verified!`,
                    'success'
                )
            } else {
                addToast(`Verification FAILED: ${res.error}`, 'error')
            }
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Verification error', 'error')
        }
    }

    async function handleCreateShare() {
        if (!shareTarget) return
        try {
            const created = await createDriveShare(shareTarget.id, {
                recipient_email: shareRecipient.trim() || undefined,
                expires_in_hours: shareHours,
                max_downloads: shareMaxDownloads ? parseInt(shareMaxDownloads, 10) : undefined,
                access_code: shareCode.trim() || undefined,
            })
            setCreatedShare(created)
            addToast('Quantum Share Link created', 'success')
            await refreshDrive()
        } catch (err) {
            addToast(err instanceof Error ? err.message : 'Failed to create share', 'error')
        }
    }

    function openFolder(folder: DriveFolder) {
        setSearchQuery('')
        setBreadcrumbs(prev => [...prev, { id: folder.id, name: folder.name }])
    }

    function navigateBreadcrumb(idx: number) {
        setViewMode('vault')
        setBreadcrumbs(prev => prev.slice(0, idx + 1))
    }

    const levelLabel = (lvl: number) => {
        if (lvl === 1) return 'L1 Quantum OTP'
        if (lvl === 2) return 'L2 QKD AES-256'
        return 'L3 Kyber-768 + Dilithium3'
    }

    return (
        <div className="qudrive-page">
            <div className="qudrive-header">
                <div className="qudrive-title-group">
                    <div className="qudrive-title-icon">
                        <HardDrive size={22} />
                    </div>
                    <div>
                        <h1>QuDrive Vault</h1>
                        <p className="qudrive-subtitle">
                            Zero-knowledge quantum-encrypted cloud storage working in tandem with QuMail
                        </p>
                    </div>
                </div>

                <div className="qudrive-actions">
                    <select
                        className="qudrive-select"
                        value={uploadLevel}
                        onChange={(e) => setUploadLevel(Number(e.target.value) as 1 | 2 | 3)}
                        title="Default Encryption Level for Uploads"
                    >
                        <option value={3}>Level 3: Kyber-768 + Dilithium3 (Recommended)</option>
                        <option value={2}>Level 2: QKD AES-256-GCM</option>
                        <option value={1}>Level 1: Quantum OTP (&le;512 KB)</option>
                    </select>

                    <label className="qudrive-btn primary">
                        <Upload size={16} />
                        <span>{isUploading ? 'Encrypting...' : 'Upload File'}</span>
                        <input
                            type="file"
                            multiple
                            style={{ display: 'none' }}
                            onChange={(e) => e.target.files && handleUploadFiles(e.target.files)}
                        />
                    </label>

                    <button className="qudrive-btn" onClick={handleNewFolder}>
                        <FolderPlus size={16} />
                        <span>New Folder</span>
                    </button>

                    <button
                        className={`qudrive-btn ${viewMode === 'shares' ? 'active' : ''}`}
                        onClick={() => setViewMode(viewMode === 'shares' ? 'vault' : 'shares')}
                    >
                        <Share2 size={16} />
                        <span>Shares ({shares.filter(s => !s.revoked).length})</span>
                    </button>

                    <button
                        className={`qudrive-btn ${viewMode === 'trash' ? 'active' : ''}`}
                        onClick={() => setViewMode(viewMode === 'trash' ? 'vault' : 'trash')}
                    >
                        <Trash2 size={16} />
                        <span>Trash ({stats?.trashed_files ?? 0})</span>
                    </button>
                </div>
            </div>

            <div className="qudrive-stats-grid">
                <div className="qudrive-stat-card">
                    <span className="qudrive-stat-label">Encrypted Files</span>
                    <span className="qudrive-stat-value">{stats?.total_files ?? 0}</span>
                </div>
                <div className="qudrive-stat-card">
                    <span className="qudrive-stat-label">Vault Storage</span>
                    <span className="qudrive-stat-value">{formatBytes(stats?.total_bytes ?? 0)}</span>
                </div>
                <div className="qudrive-stat-card">
                    <span className="qudrive-stat-label">PQC Signed (L3)</span>
                    <span className="qudrive-stat-value">{stats?.by_security_level?.['3'] ?? 0}</span>
                </div>
                <div className="qudrive-stat-card">
                    <span className="qudrive-stat-label">QKD AES / OTP</span>
                    <span className="qudrive-stat-value">
                        {(stats?.by_security_level?.['2'] ?? 0)} / {(stats?.by_security_level?.['1'] ?? 0)}
                    </span>
                </div>
            </div>

            {gdriveStatus && (
                <div
                    style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: '0.75rem',
                        padding: '0.75rem 1rem',
                        borderRadius: 'var(--radius-md)',
                        border: `1px solid ${
                            gdriveStatus.gdrive_authorized
                                ? 'rgba(34, 197, 94, 0.45)'
                                : gdriveStatus.needs_reauth
                                ? 'rgba(245, 158, 11, 0.5)'
                                : 'var(--color-border)'
                        }`,
                        background: gdriveStatus.gdrive_authorized
                            ? 'rgba(34, 197, 94, 0.1)'
                            : gdriveStatus.needs_reauth
                            ? 'rgba(245, 158, 11, 0.1)'
                            : 'var(--color-bg-secondary)',
                        fontSize: '0.86rem',
                    }}
                >
                    {gdriveStatus.gdrive_authorized ? (
                        <>
                            <span>
                                <strong>Google Drive Storage Active:</strong> Quantum-encrypted chunks are saved directly in{' '}
                                <code>{gdriveStatus.folder_name}</code> ({gdriveStatus.email})
                            </span>
                            {gdriveStatus.folder_id && (
                                <a
                                    className="qudrive-btn"
                                    href={`https://drive.google.com/drive/folders/${gdriveStatus.folder_id}`}
                                    target="_blank"
                                    rel="noreferrer"
                                >
                                    Open in Google Drive
                                </a>
                            )}
                        </>
                    ) : gdriveStatus.needs_reauth ? (
                        <>
                            <span>
                                <strong>Google Drive Authorization Needed:</strong> Re-consent with{' '}
                                <code>{gdriveStatus.email}</code> once to save quantum-encrypted files in your Google Drive.
                            </span>
                            <button className="qudrive-btn primary" onClick={() => login('gmail')}>
                                Authorize Google Drive Access
                            </button>
                        </>
                    ) : (
                        <span>
                            <strong>Local Sandbox Storage:</strong> Connect Gmail to store quantum-encrypted files directly in Google Drive.
                        </span>
                    )}
                </div>
            )}

            {viewMode !== 'shares' && (
                <div className="qudrive-toolbar">
                    <div className="qudrive-breadcrumbs">
                        {viewMode === 'trash' ? (
                            <span className="crumb-btn current">Trash Bin</span>
                        ) : (
                            breadcrumbs.map((b, i) => (
                                <span key={b.id ?? 'root'}>
                                    {i > 0 && ' / '}
                                    <button
                                        className={`crumb-btn ${i === breadcrumbs.length - 1 ? 'current' : ''}`}
                                        onClick={() => navigateBreadcrumb(i)}
                                    >
                                        {b.name}
                                    </button>
                                </span>
                            ))
                        )}
                    </div>

                    <div className="qudrive-search-box">
                        <Search size={15} />
                        <input
                            type="text"
                            placeholder="Search encrypted vault..."
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                        />
                    </div>
                </div>
            )}

            {viewMode === 'vault' && (
                <div
                    className={`qudrive-dropzone ${isDragging ? 'dragging' : ''}`}
                    onDragOver={(e) => {
                        e.preventDefault()
                        setIsDragging(true)
                    }}
                    onDragLeave={() => setIsDragging(false)}
                    onDrop={(e) => {
                        e.preventDefault()
                        setIsDragging(false)
                        if (e.dataTransfer.files.length) handleUploadFiles(e.dataTransfer.files)
                    }}
                >
                    <FileLock2 size={18} style={{ verticalAlign: 'middle', marginRight: 8 }} />
                    Drop files here to encrypt client-to-vault with <strong>{levelLabel(uploadLevel)}</strong>
                </div>
            )}

            {viewMode === 'shares' ? (
                <div className="qudrive-table-wrap">
                    <table className="qudrive-table">
                        <thead>
                            <tr>
                                <th>Share Token</th>
                                <th>Recipient</th>
                                <th>Downloads</th>
                                <th>Expires</th>
                                <th>Status</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {shares.length === 0 ? (
                                <tr>
                                    <td colSpan={6} className="empty-state">
                                        No share links created yet.
                                    </td>
                                </tr>
                            ) : (
                                shares.map((s) => (
                                    <tr key={s.id}>
                                        <td>
                                            <code>{s.share_token.slice(0, 14)}...</code>
                                            {s.requires_access_code && (
                                                <span className="pqc-tag">
                                                    <KeyRound size={11} /> PIN Protected
                                                </span>
                                            )}
                                        </td>
                                        <td>{s.recipient_email || 'Anyone with link'}</td>
                                        <td>
                                            {s.download_count}
                                            {s.max_downloads ? ` / ${s.max_downloads}` : ''}
                                        </td>
                                        <td>{s.expires_at ? new Date(s.expires_at).toLocaleString() : 'Never'}</td>
                                        <td>{s.revoked ? 'Revoked' : 'Active'}</td>
                                        <td className="row-actions">
                                            <button
                                                className="icon-btn"
                                                title="Copy Full Share URL"
                                                onClick={() => {
                                                    navigator.clipboard.writeText(`${API_BASE.replace('/api/v1', '')}${s.share_url}`)
                                                    addToast('Share URL copied', 'success')
                                                }}
                                            >
                                                <Copy size={15} />
                                            </button>
                                            {!s.revoked && (
                                                <button
                                                    className="icon-btn danger"
                                                    title="Revoke Share Link"
                                                    onClick={async () => {
                                                        await revokeDriveShare(s.id)
                                                        addToast('Share revoked', 'success')
                                                        refreshDrive()
                                                    }}
                                                >
                                                    <Trash2 size={15} />
                                                </button>
                                            )}
                                        </td>
                                    </tr>
                                ))
                            )}
                        </tbody>
                    </table>
                </div>
            ) : (
                <>
                    {folders.length > 0 && viewMode === 'vault' && (
                        <div className="qudrive-folders-grid">
                            {folders.map((folder) => (
                                <div
                                    key={folder.id}
                                    className="qudrive-folder-card"
                                    onClick={() => openFolder(folder)}
                                >
                                    <div className="folder-info">
                                        <Folder size={18} color="#8b5cf6" />
                                        <span className="folder-name">{folder.name}</span>
                                    </div>
                                    <button
                                        className="icon-btn danger"
                                        title="Delete folder"
                                        onClick={async (e) => {
                                            e.stopPropagation()
                                            if (confirm(`Delete folder "${folder.name}"? Files inside will move to Trash.`)) {
                                                await deleteFolder(folder.id)
                                                refreshDrive()
                                            }
                                        }}
                                    >
                                        <Trash2 size={14} />
                                    </button>
                                </div>
                            ))}
                        </div>
                    )}

                    <div className="qudrive-table-wrap">
                        <table className="qudrive-table">
                            <thead>
                                <tr>
                                    <th>Encrypted Name</th>
                                    <th>Size</th>
                                    <th>Quantum Security</th>
                                    <th>SHA-256 Digest</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                {isLoading ? (
                                    <tr>
                                        <td colSpan={5} className="empty-state">
                                            Decrypting vault index...
                                        </td>
                                    </tr>
                                ) : files.length === 0 ? (
                                    <tr>
                                        <td colSpan={5} className="empty-state">
                                            {viewMode === 'trash'
                                                ? 'Trash is empty.'
                                                : 'No encrypted files in this folder yet.'}
                                        </td>
                                    </tr>
                                ) : (
                                    files.map((file) => (
                                        <tr key={file.id}>
                                            <td>
                                                <div className="file-name-cell">
                                                    <FileLock2 size={16} />
                                                    <span>{file.filename}</span>
                                                    {file.has_pqc_signature && (
                                                        <span className="pqc-tag" title="Signed with Dilithium3">
                                                            <CheckCircle2 size={11} /> PQC Signed
                                                        </span>
                                                    )}
                                                    <span
                                                        className="pqc-tag"
                                                        style={{
                                                            background:
                                                                file.storage_backend === 'google_drive'
                                                                    ? 'rgba(59, 130, 246, 0.16)'
                                                                    : 'rgba(148, 163, 184, 0.16)',
                                                            color:
                                                                file.storage_backend === 'google_drive'
                                                                    ? '#60a5fa'
                                                                    : 'var(--color-text-secondary)',
                                                        }}
                                                    >
                                                        {file.storage_backend === 'google_drive' ? 'Google Drive' : 'Local'}
                                                    </span>
                                                </div>
                                            </td>
                                            <td>{formatBytes(file.original_size)}</td>
                                            <td>
                                                <span className={`sec-pill level-${file.security_level}`}>
                                                    {levelLabel(file.security_level)}
                                                </span>
                                            </td>
                                            <td>
                                                <code>{file.plaintext_hash.slice(0, 14)}...</code>
                                            </td>
                                            <td>
                                                <div className="row-actions">
                                                    {!file.is_trashed ? (
                                                        <>
                                                            <button
                                                                className="icon-btn"
                                                                title="Decrypt & Download"
                                                                onClick={() => downloadDriveFile(file.id, file.filename)}
                                                            >
                                                                <Download size={15} />
                                                            </button>
                                                            <button
                                                                className="icon-btn"
                                                                title="Verify Integrity & PQC Signature"
                                                                onClick={() => handleVerify(file)}
                                                            >
                                                                <ShieldCheck size={15} />
                                                            </button>
                                                            <button
                                                                className="icon-btn"
                                                                title="Create Quantum Share Link"
                                                                onClick={() => {
                                                                    setShareTarget(file)
                                                                    setCreatedShare(null)
                                                                }}
                                                            >
                                                                <Share2 size={15} />
                                                            </button>
                                                            <button
                                                                className="icon-btn danger"
                                                                title="Move to Trash"
                                                                onClick={async () => {
                                                                    await trashDriveFile(file.id, false)
                                                                    addToast('Moved to Trash', 'info')
                                                                    refreshDrive()
                                                                }}
                                                            >
                                                                <Trash2 size={15} />
                                                            </button>
                                                        </>
                                                    ) : (
                                                        <>
                                                            <button
                                                                className="icon-btn"
                                                                title="Restore from Trash"
                                                                onClick={async () => {
                                                                    await restoreDriveFile(file.id)
                                                                    addToast('File restored', 'success')
                                                                    refreshDrive()
                                                                }}
                                                            >
                                                                <RotateCcw size={15} />
                                                            </button>
                                                            <button
                                                                className="icon-btn danger"
                                                                title="Delete Permanently"
                                                                onClick={async () => {
                                                                    if (confirm(`Permanently erase "${file.filename}"?`)) {
                                                                        await trashDriveFile(file.id, true)
                                                                        addToast('Permanently erased', 'success')
                                                                        refreshDrive()
                                                                    }
                                                                }}
                                                            >
                                                                <Trash2 size={15} />
                                                            </button>
                                                        </>
                                                    )}
                                                </div>
                                            </td>
                                        </tr>
                                    ))
                                )}
                            </tbody>
                        </table>
                    </div>
                </>
            )}

            {shareTarget && (
                <div className="qudrive-modal-backdrop" onClick={() => setShareTarget(null)}>
                    <div className="qudrive-modal" onClick={(e) => e.stopPropagation()}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <h3>Share "{shareTarget.filename}"</h3>
                            <button className="icon-btn" onClick={() => setShareTarget(null)}>
                                <X size={18} />
                            </button>
                        </div>

                        <div className="modal-field">
                            <label>Recipient Email (optional)</label>
                            <input
                                type="email"
                                value={shareRecipient}
                                onChange={(e) => setShareRecipient(e.target.value)}
                                placeholder="recipient@example.com"
                            />
                        </div>

                        <div className="modal-field">
                            <label>Expires in (hours)</label>
                            <input
                                type="number"
                                min={1}
                                max={8760}
                                value={shareHours}
                                onChange={(e) => setShareHours(Number(e.target.value))}
                            />
                        </div>

                        <div className="modal-field">
                            <label>Max Downloads (leave empty for unlimited)</label>
                            <input
                                type="number"
                                min={1}
                                value={shareMaxDownloads}
                                onChange={(e) => setShareMaxDownloads(e.target.value)}
                            />
                        </div>

                        <div className="modal-field">
                            <label>Access Passcode (optional zero-knowledge PIN)</label>
                            <input
                                type="text"
                                value={shareCode}
                                onChange={(e) => setShareCode(e.target.value)}
                                placeholder="e.g. qu-9482"
                            />
                        </div>

                        {createdShare && (
                            <div className="share-result-box">
                                <strong>Quantum Share URL Ready:</strong>
                                <code>{API_BASE.replace('/api/v1', '')}{createdShare.share_url}</code>
                                <button
                                    className="qudrive-btn"
                                    onClick={() => {
                                        navigator.clipboard.writeText(`${API_BASE.replace('/api/v1', '')}${createdShare.share_url}`)
                                        addToast('Copied share URL', 'success')
                                    }}
                                >
                                    <Copy size={14} />
                                    <span>Copy Link</span>
                                </button>
                            </div>
                        )}

                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                            <button className="qudrive-btn" onClick={() => setShareTarget(null)}>
                                Close
                            </button>
                            <button className="qudrive-btn primary" onClick={handleCreateShare}>
                                Generate Quantum Link
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    )
}

function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i]
}

