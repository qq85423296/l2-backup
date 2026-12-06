import { reactive } from 'vue'
import { isRealMode } from '../config/runtime'
import {
  browseStorageAccount,
  createStorageFolder,
  deleteStorageFolder,
  getStorageFolder,
  type StorageFolderOperation,
} from '../services/storage'
import { getCloudWorkspace, listCloudRecycleBin } from '../services/cloud-workspace'
import type { CloudRecycleItem, CloudWorkspace, CloudWorkspaceEntry } from '../types/cloud-workspace'
import { statusLabel } from '../utils/status-label'
import { workspaceState } from './workspace'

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
let directorySequence = 0
let recycleSequence = 0
let workspaceTimer: number | undefined
let directoryTimer: number | undefined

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

export function resetCloudWorkspace(accountId = '') {
  workspaceSequence += 1
  directorySequence += 1
  recycleSequence += 1
  clearTimer(workspaceTimer)
  clearTimer(directoryTimer)
  workspaceTimer = undefined
  directoryTimer = undefined
  Object.assign(cloudWorkspaceState, {
    accountId,
    workspace: null,
    workspaceLoading: false,
    workspaceError: '',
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

export async function loadCloudWorkspace(accountId: string): Promise<void> {
  const sequence = ++workspaceSequence
  cloudWorkspaceState.workspaceLoading = true
  cloudWorkspaceState.workspaceError = ''
  try {
    const workspace = isRealMode ? await getCloudWorkspace(accountId) : demoWorkspace(accountId)
    if (sequence !== workspaceSequence) return
    cloudWorkspaceState.workspace = workspace
  } catch (error) {
    if (sequence === workspaceSequence) cloudWorkspaceState.workspaceError = error instanceof Error ? error.message : '云盘工作区加载失败。'
  } finally {
    if (sequence === workspaceSequence) cloudWorkspaceState.workspaceLoading = false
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
  if (sequence !== directorySequence) return
  try {
    const result = await browseStorageAccount(accountId, path, cursor, browseId)
    if (sequence !== directorySequence) return
    const status = result.status.trim().toUpperCase()
    cloudWorkspaceState.directoryPending = ['PENDING', 'RUNNING'].includes(status)
    if (['PENDING', 'RUNNING'].includes(status)) {
      if (!result.browseId) throw new Error('目录浏览返回等待状态但缺少 browseId。')
      if (attempt >= 120) throw new Error('目录浏览等待超时，请刷新重试；等待状态未作为成功。')
      waitForBrowse(sequence, result.browseId, accountId, path, cursor, append, attempt)
      return
    }
    if (status !== 'SUCCEEDED') throw new Error(result.error || `目录浏览未成功（${statusLabel(result.status)}）。`)
    cloudWorkspaceState.entries = append ? [...cloudWorkspaceState.entries, ...result.entries] : result.entries
    cloudWorkspaceState.nextCursor = result.nextCursor
    cloudWorkspaceState.truncated = result.truncated
    cloudWorkspaceState.directoryLoaded = true
    cloudWorkspaceState.directoryError = result.error || ''
  } catch (error) {
    if (sequence === directorySequence) {
      cloudWorkspaceState.directoryPending = false
      cloudWorkspaceState.directoryError = error instanceof Error ? error.message : '目录加载失败。'
      cloudWorkspaceState.directoryLoaded = true
    }
  } finally {
    if (sequence === directorySequence && !cloudWorkspaceState.directoryPending) cloudWorkspaceState.directoryLoading = false
  }
}

export async function loadCloudDirectory(accountId: string, path: string, append = false): Promise<void> {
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
    if (sequence !== recycleSequence) return
    cloudWorkspaceState.recycleItems = append ? [...cloudWorkspaceState.recycleItems, ...result.items] : result.items
    cloudWorkspaceState.recycleNextCursor = result.nextCursor
    cloudWorkspaceState.recycleTruncated = result.truncated
    cloudWorkspaceState.recycleLoaded = true
  } catch (error) {
    if (sequence === recycleSequence) {
      cloudWorkspaceState.recycleError = error instanceof Error ? error.message : '回收站加载失败。'
      cloudWorkspaceState.recycleLoaded = true
    }
  } finally {
    if (sequence === recycleSequence) cloudWorkspaceState.recycleLoading = false
  }
}

export async function createCloudFolder(accountId: string, parentPath: string, name: string): Promise<StorageFolderOperation> {
  if (isRealMode) return createStorageFolder(accountId, { parentPath, name })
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

export async function deleteCloudFolder(accountId: string, parentPath: string, name: string): Promise<StorageFolderOperation> {
  if (isRealMode) return deleteStorageFolder(accountId, { parentPath, name })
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
