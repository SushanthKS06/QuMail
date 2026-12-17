import { API_BASE, api, getAuthToken } from './client'
import type {
    DriveFile,
    DriveFolder,
    DriveShare,
    DriveStats,
    DriveVerifyResult,
    GoogleDriveStatus,
} from '../types/drive'

export async function getGoogleDriveStatus(): Promise<GoogleDriveStatus> {
    return api.get<GoogleDriveStatus>('/drive/google-status')
}

export async function getDriveStats(): Promise<DriveStats> {
    return api.get<DriveStats>('/drive/stats')
}

export async function listFolders(parentId?: string | null, allFolders = false): Promise<DriveFolder[]> {
    const params = new URLSearchParams()
    if (parentId) params.set('parent_id', parentId)
    if (allFolders) params.set('all_folders', 'true')
    const query = params.toString() ? `?${params.toString()}` : ''
    const res = await api.get<{ folders: DriveFolder[] }>(`/drive/folders${query}`)
    return res.folders
}

export async function createFolder(name: string, parentId?: string | null): Promise<DriveFolder> {
    return api.post<DriveFolder>('/drive/folders', { name, parent_id: parentId || null })
}

export async function deleteFolder(folderId: string): Promise<void> {
    await api.delete(`/drive/folders/${folderId}`)
}

export async function listDriveFiles(options?: {
    folderId?: string | null
    trashed?: boolean
    search?: string
}): Promise<DriveFile[]> {
    const params = new URLSearchParams()
    if (options?.folderId) params.set('folder_id', options.folderId)
    if (options?.trashed) params.set('trashed', 'true')
    if (options?.search) params.set('search', options.search)
    const query = params.toString() ? `?${params.toString()}` : ''
    const res = await api.get<{ files: DriveFile[] }>(`/drive/files${query}`)
    return res.files
}

export async function uploadDriveFile(
    file: File,
    securityLevel: 1 | 2 | 3 = 3,
    folderId?: string | null
): Promise<DriveFile> {
    const formData = new FormData()
    formData.append('file', file)
    formData.append('security_level', securityLevel.toString())
    if (folderId) formData.append('folder_id', folderId)
    return api.post<DriveFile>('/drive/files/upload', formData)
}

export async function downloadDriveFile(fileId: string, filename: string): Promise<void> {
    const token = getAuthToken()
    const response = await fetch(`${API_BASE}/drive/files/${fileId}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!response.ok) {
        const err = await response.json().catch(() => ({}))
        throw new Error(err.detail || 'Failed to decrypt and download file')
    }
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
}

export async function verifyDriveFile(fileId: string): Promise<DriveVerifyResult> {
    return api.get<DriveVerifyResult>(`/drive/files/${fileId}/verify`)
}

export async function trashDriveFile(fileId: string, permanent = false): Promise<void> {
    await api.delete(`/drive/files/${fileId}?permanent=${permanent}`)
}

export async function restoreDriveFile(fileId: string): Promise<DriveFile> {
    return api.post<DriveFile>(`/drive/files/${fileId}/restore`, {})
}

export async function createDriveShare(
    fileId: string,
    payload: {
        recipient_email?: string
        expires_in_hours?: number
        max_downloads?: number
        access_code?: string
    }
): Promise<DriveShare> {
    return api.post<DriveShare>(`/drive/files/${fileId}/share`, payload)
}

export async function listDriveShares(fileId?: string): Promise<DriveShare[]> {
    const query = fileId ? `?file_id=${encodeURIComponent(fileId)}` : ''
    const res = await api.get<{ shares: DriveShare[] }>(`/drive/shares${query}`)
    return res.shares
}

export async function revokeDriveShare(shareId: string): Promise<void> {
    await api.delete(`/drive/shares/${shareId}`)
}

export async function saveEmailAttachmentToDrive(
    messageId: string,
    attachmentId: string,
    securityLevel: 1 | 2 | 3 = 3,
    folderId?: string | null
): Promise<DriveFile> {
    return api.post<DriveFile>('/drive/from-email-attachment', {
        message_id: messageId,
        attachment_id: attachmentId,
        security_level: securityLevel,
        folder_id: folderId || null,
    })
}

