export interface DriveFolder {
    id: string
    name: string
    parent_id: string | null
    owner_email: string
    is_trashed: boolean
    created_at: string
    updated_at: string
}

export interface DriveFile {
    id: string
    filename: string
    folder_id: string | null
    original_size: number
    mime_type: string
    security_level: 1 | 2 | 3
    algorithm: string
    key_id: string | null
    qkd_source: string
    storage_backend?: 'google_drive' | 'local'
    gdrive_folder_id?: string | null
    chunk_count: number
    plaintext_hash: string
    has_pqc_signature: boolean
    source_email_id?: string | null
    is_trashed: boolean
    created_at: string
    updated_at: string
}

export interface DriveShare {
    id: string
    file_id: string
    filename?: string
    share_token: string
    share_url: string
    recipient_email: string | null
    requires_access_code: boolean
    expires_at: string | null
    max_downloads: number | null
    download_count: number
    revoked: boolean
    security_level?: number
    created_at: string
}

export interface DriveStats {
    total_files: number
    total_bytes: number
    total_folders: number
    active_shares: number
    trashed_files: number
    by_security_level: Record<string, number>
}

export interface GoogleDriveStatus {
    gmail_connected: boolean
    gdrive_authorized: boolean
    email: string | null
    folder_name: string
    folder_id?: string | null
    needs_reauth: boolean
}

export interface DriveVerifyResult {
    file_id: string
    verified: boolean
    integrity_verified: boolean
    pqc_signature_valid: boolean
    security_level: number
    plaintext_hash: string
    size_verified: number
    error: string | null
}

