import { reactive } from 'vue'
import { isRealMode } from '../config/runtime'
import {
  browseStorageAccount,
  createStorageFolder,
  deleteStorageFolder,
  getStorageFolder,
  type StorageFolderOperation,
} from '../services/storage.ts'
import {
  describeCloudWorkspaceError,
  getCloudQuota,
  getCloudWorkspace,
  listCloudRecycleBin,
  type CloudWorkspaceErrorDetail,
} from '../services/cloud-workspace.ts'
import type { CloudQuotaResult, CloudRecycleItem, CloudWorkspace, CloudWorkspaceEntry, CloudWorkspaceQuota } from '../types/cloud-workspace.ts'
import { createRequestId } from '../utils/id.ts'
import { statusLabel } from '../utils/status-label.ts'
import { workspaceState } from './workspace.ts'

const demoEntries: Record<string, CloudWorkspaceEntry[]> = {
  '': [
    { name: '备份目录', type: 'directory', sizeBytes: null, modifiedAt: '2026-11-27T02:12:00.000Z', path: '备份目录' },
    { name: '手动文件', type: 'directory', sizeBytes: null, modifiedAt: '2026-11-27T01:40:00.000Z', path: '手动文件' },
    { name: 'README.md', type: 'document', sizeBytes: 22, modifiedAt: '2026-11-25T07:06:00.000Z', path: 'README.md' },
  ],
  '备份目录': [
    { name: '节点归档', type: 'directory', sizeBytes: null, modifiedAt: '2026-11-27T03:42:00.000Z', path: '备份目录/节点归档' },
    { name: '多文件验收', type: 'directory', sizeBytes: null, modifiedAt: '2026-11-27T02:02:00.000Z', path: '备份目录/多文件验收' },
  ],
  '备份目录/节点归档': [
    { name: '2026-11-27T05-47-04.894Z.zip', type: 'zip', sizeBytes: 1931, modifiedAt: '2026-11-27T05:47:04.894Z', path: '备份目录/节点归档/2026-11-27T05-47-04.894Z.zip' },
    { name: '2026-11-27T05-42-41.334Z.zip', type: 'zip', sizeBytes: 1896, modifiedAt: '2026-11-27T05:42:41.334Z', path: '备份目录/节点归档/2026-11-27T05-42-41.334Z.zip' },
  ],
  '手动文件': [
    { name: '授权说明.txt', type: 'document', sizeBytes: 1640, modifiedAt: '2026-11-27T01:40:00.000Z', path: '手动文件/授权说明.txt' },
    { name: '预览图.png', type: 'image', sizeBytes: 48200, modifiedAt: '2026-11-27T01:38:00.000Z', path: '手动文件/预览图.png' },
  ],
}

export const cloudWorkspaceState = reactive({
  accountId: '',
  workspace: null as CloudWorkspace | null,
  workspaceLoading: false,
  workspaceError: '',
  accountError: '',
  accountErrorCode: '',
  quota: null as CloudWorkspaceQuota | null,
  quotaLoading: false,
  quotaError: '',
  quotaCheckedAt: '',
  quotaLoaded: false,
  entries: [] as CloudWorkspaceEntry[],
  directoryPath: '',
  directoryLoading: false,
  directoryLoaded: false,
  directoryPending: false,
  directoryError: '',
  nextCursor: null as string | null,
  truncated: false,
  recycleItems: [] as CloudRecycleItem[],
  recycleLoading: false,
  recycleLoaded: false,
  recycleError: '',
  recycleNextCursor: null as string | null,
  recycleTruncated: false,
})

let workspaceSequence = 0
let quotaSequence = 0
let directorySequence = 0
let recycleSequence = 0
let workspaceTimer: number | undefined
let directoryTimer: number | undefined
let workspaceAbort: AbortController | undefined
let quotaAbort: AbortController | undefined
const CLOUD_WORKSPACE_REQUEST_TIMEOUT_MS = 15_000

function demoKey(accountId: string, path: string): string {
  return `${accountId}:${path}`
}

function ensureDemoDirectories(accountId: string) {
  for (const [path, entries] of Object.entries(demoEntries)) {
    const key = demoKey(accountId, path)
    if (!cloudWorkspaceDemoDirectories[key]) cloudWorkspaceDemoDirectories[key] = entries.map(entry => ({ ...entry }))
  }
}

const cloudWorkspaceDemoDirectories = reactive<Record<string, CloudWorkspaceEntry[]>>({})
const cloudWorkspaceDemoRecycle = reactive<Record<string, CloudRecycleItem[]>>({})

function demoWorkspace(accountId: string): CloudWorkspace {
  const account = workspaceState.accounts.find(item => item.id === accountId)
  if (!account) throw new Error('存储空间不存在或已不可用。')
  const healthy = account.tone === 'success'
  return {
    account: {
      id: account.id,
      name: account.name,
      provider: account.provider,
      type: account.providerName || account.provider || '存储类型',
      fixedBackupDirectory: account.fixedBackupDirectory || '/L2云备份',
      status: account.status,
    },
    quota: {
      totalBytes: 10 * 1024 ** 3,
      usedBytes: Math.round(4.2 * 1024 ** 3),
      freeBytes: Math.round(5.8 * 1024 ** 3),
      usedPercent: 42,
      source: 'demo',
    },
    authorization: {
      status: healthy ? 'SUCCEEDED' : 'UNKNOWN',
      lastCheckedAt: '2026-11-27T03:26:00.000Z',
      error: '',
    },
    backupStats: { fileCount: 128, backupSetCount: undefined, sizeBytes: Math.round(2.8 * 1024 ** 3), pendingErrors: 1 } as CloudWorkspace['backupStats'],
    activity: [
      { id: 'demo-cloud-1', time: '2026-11-27T03:26:00.000Z', type: '授权检查', status: 'SUCCEEDED', message: '授权检查 · 授权有效' },
      { id: 'demo-cloud-2', time: '2026-11-27T03:20:00.000Z', type: '目录浏览', status: 'SUCCEEDED', message: '备份目录/节点归档 · 2 个 ZIP' },
      { id: 'demo-cloud-3', time: '2026-11-27T02:58:00.000Z', type: '上传备份', status: 'SUCCEEDED', message: '多文件验收 · 134 个文件已完成' },
      { id: 'demo-cloud-4', time: '2026-11-27T02:42:00.000Z', type: '下载文件', status: 'FAILED', message: '预览图.png · 网络超时，未生成文件' },
    ],
  }
}

function clearTimer(timer: number | undefined) {
  if (timer !== undefined) window.clearTimeout(timer)
}

function requestWithTimeout<T>(
  controller: AbortController,
  task: (signal: AbortSignal) => Promise<T>,
  timeoutMs = CLOUD_WORKSPACE_REQUEST_TIMEOUT_MS,
): Promise<T> {
  const delay = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : CLOUD_WORKSPACE_REQUEST_TIMEOUT_MS
  return new Promise<T>((resolve, reject) => {
    let settled = false
    const timer = window.setTimeout(() => {
      if (settled) return
      settled = true
      controller.abort()
      reject(Object.assign(new Error('请求超时，请稍后重试。'), { code: 'TIMEOUT', status: 0 }))
    }, delay)
    const finish = (callback: () => void) => {
      if (settled) return
      settled = true
      window.clearTimeout(timer)
      callback()
    }
    Promise.resolve().then(() => task(controller.signal)).then(
      value => finish(() => resolve(value)),
      error => finish(() => reject(error)),
    )
  })
}

function invalidateCloudWorkspaceRequests() {
  workspaceSequence += 1
  quotaSequence += 1
  directorySequence += 1
  recycleSequence += 1
  clearTimer(workspaceTimer)
  clearTimer(directoryTimer)
  workspaceTimer = undefined
  directoryTimer = undefined
  workspaceAbort?.abort()
  workspaceAbort = undefined
  quotaAbort?.abort()
  quotaAbort = undefined
}

function clearAccountErrorForRetry() {
  if (!cloudWorkspaceState.accountError && !cloudWorkspaceState.accountErrorCode) return
  cloudWorkspaceState.accountError = ''
  cloudWorkspaceState.accountErrorCode = ''
}

function applyAccountLevelRejection(detail: CloudWorkspaceErrorDetail) {
  invalidateCloudWorkspaceRequests()
  Object.assign(cloudWorkspaceState, {
    workspace: null,
    workspaceLoading: false,
    workspaceError: '',
    quota: null,
    quotaLoading: false,
    quotaError: '',
    quotaCheckedAt: '',
    quotaLoaded: false,
    entries: [],
    directoryPath: '',
    directoryLoading: false,
    directoryLoaded: false,
    directoryPending: false,
    directoryError: '',
    nextCursor: null,
    truncated: false,
    recycleItems: [],
    recycleLoading: false,
    recycleLoaded: false,
    recycleError: '',
    recycleNextCursor: null,
    recycleTruncated: false,
    accountError: detail.message,
    accountErrorCode: detail.code,
  })
}

export function handleCloudWorkspaceAccountError(
  error: unknown,
  accountId = cloudWorkspaceState.accountId,
): CloudWorkspaceErrorDetail {
  const detail = describeCloudWorkspaceError(error, '账号访问被拒绝，请重新加载或返回存储空间列表。')
  if (detail.accountLevel && accountId && cloudWorkspaceState.accountId === accountId) {
    applyAccountLevelRejection(detail)
  }
  return detail
}

export function resetCloudWorkspace(accountId = '') {
  invalidateCloudWorkspaceRequests()
  Object.assign(cloudWorkspaceState, {
    accountId,
    workspace: null,
    workspaceLoading: false,
    workspaceError: '',
    accountError: '',
    accountErrorCode: '',
    quota: null,
    quotaLoading: false,
    quotaError: '',
    quotaCheckedAt: '',
    quotaLoaded: false,
    entries: [],
    directoryPath: '',
    directoryLoading: false,
    directoryLoaded: false,
    directoryPending: false,
    directoryError: '',
    nextCursor: null,
    truncated: false,
    recycleItems: [],
    recycleLoading: false,
    recycleLoaded: false,
    recycleError: '',
    recycleNextCursor: null,
    recycleTruncated: false,
  })
}

export async function loadCloudWorkspace(accountId: string, options: { timeoutMs?: number } = {}): Promise<void> {
  if (!accountId) return
  if (cloudWorkspaceState.accountId !== accountId) resetCloudWorkspace(accountId)
  const sequence = ++workspaceSequence
  workspaceAbort?.abort()
  const controller = new AbortController()
  workspaceAbort = controller
  clearAccountErrorForRetry()
  cloudWorkspaceState.workspaceLoading = true
  cloudWorkspaceState.workspaceError = ''
  try {
    const workspace = isRealMode
      ? await requestWithTimeout(
          controller,
          signal => getCloudWorkspace(accountId, { includeQuota: false, signal }),
          options.timeoutMs,
        )
      : demoWorkspace(accountId)
    if (sequence !== workspaceSequence || cloudWorkspaceState.accountId !== accountId) return
    cloudWorkspaceState.workspace = workspace
  } catch (error) {
    if (sequence !== workspaceSequence || cloudWorkspaceState.accountId !== accountId) return
    const detail = describeCloudWorkspaceError(error, '云盘工作区概览加载失败，请稍后重试。')
    if (detail.accountLevel) {
      applyAccountLevelRejection(detail)
      return
    }
    cloudWorkspaceState.workspace = null
    cloudWorkspaceState.workspaceError = detail.message
  } finally {
    if (sequence === workspaceSequence && cloudWorkspaceState.accountId === accountId) {
      cloudWorkspaceState.workspaceLoading = false
    }
  }
}

export async function loadCloudQuota(accountId: string, options: { timeoutMs?: number } = {}): Promise<void> {
  if (!accountId) return
  if (cloudWorkspaceState.accountId !== accountId) resetCloudWorkspace(accountId)
  const sequence = ++quotaSequence
  quotaAbort?.abort()
  const controller = new AbortController()
  quotaAbort = controller
  clearAccountErrorForRetry()
  cloudWorkspaceState.quotaLoading = true
  cloudWorkspaceState.quotaError = ''
  try {
    const result: CloudQuotaResult = isRealMode
      ? await requestWithTimeout(
          controller,
          signal => getCloudQuota(accountId, { signal }),
          options.timeoutMs,
        )
      : { quota: demoWorkspace(accountId).quota, checkedAt: new Date().toISOString() }
    if (sequence !== quotaSequence || cloudWorkspaceState.accountId !== accountId) return
    cloudWorkspaceState.quota = result.quota
    cloudWorkspaceState.quotaCheckedAt = result.checkedAt
    cloudWorkspaceState.quotaLoaded = true
  } catch (error) {
    if (sequence !== quotaSequence || cloudWorkspaceState.accountId !== accountId) return
    const detail = describeCloudWorkspaceError(error, '容量查询失败，请稍后重试。')
    if (detail.accountLevel) {
      applyAccountLevelRejection(detail)
      return
    }
    cloudWorkspaceState.quota = null
    cloudWorkspaceState.quotaCheckedAt = ''
    cloudWorkspaceState.quotaError = detail.message
    cloudWorkspaceState.quotaLoaded = true
  } finally {
    if (sequence === quotaSequence && cloudWorkspaceState.accountId === accountId) {
      cloudWorkspaceState.quotaLoading = false
    }
  }
}

function waitForBrowse(sequence: number, browseId: string, accountId: string, path: string, cursor: string, append: boolean, attempt: number) {
  clearTimer(directoryTimer)
  directoryTimer = window.setTimeout(() => {
    directoryTimer = undefined
    void requestDirectory(sequence, accountId, path, cursor, browseId, append, attempt + 1)
  }, 500)
}

async function requestDirectory(
  sequence: number,
  accountId: string,
  path: string,
  cursor: string,
  browseId: string,
  append: boolean,
  attempt: number,
): Promise<void> {
  if (sequence !== directorySequence || cloudWorkspaceState.accountId !== accountId) return
  try {
    const result = await browseStorageAccount(accountId, path, cursor, browseId)
    if (sequence !== directorySequence || cloudWorkspaceState.accountId !== accountId) return
    const status = result.status.trim().toUpperCase()
    cloudWorkspaceState.directoryPending = ['PENDING', 'RUNNING'].includes(status)
    if (['PENDING', 'RUNNING'].includes(status)) {
      if (!result.browseId) throw new Error('目录浏览返回等待状态但缺少 browseId。')
      if (attempt >= 120) throw new Error('目录浏览等待超时，请刷新重试；等待状态未作为成功。')
      waitForBrowse(sequence, result.browseId, accountId, path, cursor, append, attempt)
      return
    }
    if (status !== 'SUCCEEDED') {
      throw Object.assign(
        new Error(result.error || `目录浏览未成功（${statusLabel(result.status)}）。`),
        { code: result.errorCode || 'DIRECTORY_FAILED', status: 0 },
      )
    }
    cloudWorkspaceState.entries = append ? [...cloudWorkspaceState.entries, ...result.entries] : result.entries
    cloudWorkspaceState.nextCursor = result.nextCursor
    cloudWorkspaceState.truncated = result.truncated
    cloudWorkspaceState.directoryLoaded = true
    cloudWorkspaceState.directoryError = result.error || ''
  } catch (error) {
    if (sequence === directorySequence && cloudWorkspaceState.accountId === accountId) {
      const detail = describeCloudWorkspaceError(error, '目录加载失败，请稍后重试。')
      if (detail.accountLevel) {
        applyAccountLevelRejection(detail)
        return
      }
      cloudWorkspaceState.directoryPending = false
      cloudWorkspaceState.directoryError = detail.message
      cloudWorkspaceState.directoryLoaded = true
    }
  } finally {
    if (sequence === directorySequence && cloudWorkspaceState.accountId === accountId && !cloudWorkspaceState.directoryPending) {
      cloudWorkspaceState.directoryLoading = false
    }
  }
}

export async function loadCloudDirectory(accountId: string, path: string, append = false): Promise<void> {
  if (!accountId) return
  if (cloudWorkspaceState.accountId !== accountId) resetCloudWorkspace(accountId)
  clearAccountErrorForRetry()
  if (append && !cloudWorkspaceState.nextCursor) return
  const sequence = ++directorySequence
  clearTimer(directoryTimer)
  directoryTimer = undefined
  cloudWorkspaceState.directoryPath = path
  cloudWorkspaceState.directoryLoading = true
  cloudWorkspaceState.directoryPending = false
  cloudWorkspaceState.directoryError = ''
  if (!append) {
    cloudWorkspaceState.entries = []
    cloudWorkspaceState.directoryLoaded = false
    cloudWorkspaceState.nextCursor = null
    cloudWorkspaceState.truncated = false
  }
  if (!isRealMode) {
    ensureDemoDirectories(accountId)
    cloudWorkspaceState.entries = (cloudWorkspaceDemoDirectories[demoKey(accountId, path)] || []).map(entry => ({ ...entry }))
    cloudWorkspaceState.directoryLoaded = true
    cloudWorkspaceState.directoryLoading = false
    return
  }
  await requestDirectory(sequence, accountId, path, append ? cloudWorkspaceState.nextCursor || '' : '', '', append, 0)
}

export async function loadCloudRecycleBin(accountId: string, append = false): Promise<void> {
  if (!accountId) return
  if (cloudWorkspaceState.accountId !== accountId) resetCloudWorkspace(accountId)
  clearAccountErrorForRetry()
  if (append && !cloudWorkspaceState.recycleNextCursor) return
  const sequence = ++recycleSequence
  cloudWorkspaceState.recycleLoading = true
  cloudWorkspaceState.recycleError = ''
  try {
    const result = isRealMode
      ? await listCloudRecycleBin(accountId, append ? cloudWorkspaceState.recycleNextCursor || '' : '')
      : {
          items: cloudWorkspaceDemoRecycle[accountId] || [
            { id: 'demo-recycle-1', name: '2026-11-26T09-55-55.239Z.zip', path: '/L2云备份/备份目录/节点归档/1111', sizeBytes: 1931, deletedAt: '2026-11-26T10:04:00.000Z', type: 'zip' },
            { id: 'demo-recycle-2', name: 'test', path: '/L2云备份', sizeBytes: null, deletedAt: '2026-11-26T05:16:00.000Z', type: 'directory' },
          ],
          nextCursor: null,
          truncated: false,
        }
    if (sequence !== recycleSequence || cloudWorkspaceState.accountId !== accountId) return
    cloudWorkspaceState.recycleItems = append ? [...cloudWorkspaceState.recycleItems, ...result.items] : result.items
    cloudWorkspaceState.recycleNextCursor = result.nextCursor
    cloudWorkspaceState.recycleTruncated = result.truncated
    cloudWorkspaceState.recycleLoaded = true
  } catch (error) {
    if (sequence === recycleSequence && cloudWorkspaceState.accountId === accountId) {
      const detail = describeCloudWorkspaceError(error, '回收站加载失败，请稍后重试。')
      if (detail.accountLevel) {
        applyAccountLevelRejection(detail)
        return
      }
      cloudWorkspaceState.recycleError = detail.message
      cloudWorkspaceState.recycleLoaded = true
    }
  } finally {
    if (sequence === recycleSequence && cloudWorkspaceState.accountId === accountId) {
      cloudWorkspaceState.recycleLoading = false
    }
  }
}

export async function createCloudFolder(
  accountId: string,
  parentPath: string,
  name: string,
  idempotencyKey = createRequestId(),
): Promise<StorageFolderOperation> {
  if (isRealMode) return createStorageFolder(accountId, { parentPath, name }, idempotencyKey)
  ensureDemoDirectories(accountId)
  const key = demoKey(accountId, parentPath)
  const entries = cloudWorkspaceDemoDirectories[key] || []
  if (entries.some(entry => entry.name === name)) throw new Error('同名文件或目录已存在。')
  const path = parentPath ? `${parentPath}/${name}` : name
  const entry: CloudWorkspaceEntry = { name, type: 'directory', sizeBytes: null, modifiedAt: new Date().toISOString(), path }
  entries.push(entry)
  cloudWorkspaceDemoDirectories[key] = entries
  cloudWorkspaceDemoDirectories[demoKey(accountId, path)] = []
  return { folderId: `demo-folder-${Date.now()}`, status: 'SUCCEEDED', parentPath, path, name }
}

export async function deleteCloudFolder(
  accountId: string,
  parentPath: string,
  name: string,
  idempotencyKey = createRequestId(),
): Promise<StorageFolderOperation> {
  if (isRealMode) return deleteStorageFolder(accountId, { parentPath, name }, idempotencyKey)
  const path = parentPath ? `${parentPath}/${name}` : name
  if ((cloudWorkspaceDemoDirectories[demoKey(accountId, path)] || []).length) throw new Error('目录非空，不能删除。')
  const key = demoKey(accountId, parentPath)
  cloudWorkspaceDemoDirectories[key] = (cloudWorkspaceDemoDirectories[key] || []).filter(entry => entry.name !== name)
  const items = cloudWorkspaceDemoRecycle[accountId] || []
  items.unshift({ id: `demo-recycle-${Date.now()}`, name, path: `/${parentPath}`, sizeBytes: null, deletedAt: new Date().toISOString(), type: 'directory' })
  cloudWorkspaceDemoRecycle[accountId] = items
  cloudWorkspaceState.recycleLoaded = false
  return { folderId: `demo-folder-${Date.now()}`, status: 'SUCCEEDED', parentPath, path, name }
}

export function getCloudFolderOperation(accountId: string, folderId: string): Promise<StorageFolderOperation> {
  return getStorageFolder(accountId, folderId)
}

export async function reloadCloudWorkspace(accountId: string, path = ''): Promise<void> {
  if (!accountId) return
  if (cloudWorkspaceState.accountId !== accountId) resetCloudWorkspace(accountId)
  clearAccountErrorForRetry()
  await Promise.all([
    loadCloudWorkspace(accountId),
    loadCloudQuota(accountId),
    loadCloudDirectory(accountId, path),
    cloudWorkspaceState.recycleLoaded ? loadCloudRecycleBin(accountId) : Promise.resolve(),
  ])
}
