export type CloudOperationStatus = 'PENDING' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'UNKNOWN' | string

export interface CloudWorkspaceAccount {
  id: string
  name: string
  provider: string
  type: string
  fixedBackupDirectory: string
  status: string
}

export interface CloudWorkspaceQuota {
  totalBytes: number | null
  usedBytes: number | null
  freeBytes: number | null
  usedPercent: number | null
  source: string
}

export interface CloudQuotaResult {
  quota: CloudWorkspaceQuota | null
  checkedAt: string
}

export interface CloudWorkspaceAuthorization {
  status: CloudOperationStatus
  lastCheckedAt: string
  error: string
}

export interface CloudWorkspaceActivity {
  id: string
  time: string
  type: string
  status: CloudOperationStatus
  message: string
}

export interface CloudBackupStats {
  fileCount: number | null
  sizeBytes: number | null
  pendingErrors: number | null
}

export interface CloudWorkspace {
  account: CloudWorkspaceAccount
  quota: CloudWorkspaceQuota | null
  authorization: CloudWorkspaceAuthorization
  activity: CloudWorkspaceActivity[]
  backupStats: CloudBackupStats
}

export interface CloudWorkspaceEntry {
  name: string
  type: string
  sizeBytes: number | null
  modifiedAt: string | null
  path: string
  sha256?: string | null
  contentHash?: string | null
  mimeType?: string | null
}

export interface CloudRecycleItem {
  id: string
  name: string
  path: string
  sizeBytes: number | null
  deletedAt: string
  type: string
}

export interface CloudRecycleResult {
  items: CloudRecycleItem[]
  nextCursor: string | null
  truncated: boolean
}

export interface CloudDownloadTarget {
  downloadId: string
  url: string
  expiresAt: string
  name: string
  sizeBytes: number | null
  status: CloudOperationStatus
}

export interface CloudUploadPreparation {
  uploadId: string
  uploadUrl: string
  uploadHeaders: Record<string, string>
  expiresAt: string
  name: string
  path: string
  sizeBytes: number
  status: CloudOperationStatus
}

export interface CloudUploadCompletion {
  uploadId: string
  status: CloudOperationStatus
  name: string
  path: string
  sizeBytes: number | null
  sha256: string
  error: string
}
