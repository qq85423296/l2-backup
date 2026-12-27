<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import {
  ArrowLeft,
  Box,
  CircleCheck,
  Coin,
  Document,
  Download,
  Folder,
  FolderAdd,
  Headset,
  Picture,
  RefreshRight,
  Upload,
  VideoCamera,
  View,
  Warning,
} from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import PageHeader from '../../components/PageHeader.vue'
import MetricCard from '../../components/MetricCard.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import { isRealMode } from '../../config/runtime'
import {
  cloudWorkspaceState,
  createCloudFolder,
  deleteCloudFolder,
  getCloudFolderOperation,
  handleCloudWorkspaceAccountError,
  loadCloudDirectory,
  loadCloudQuota,
  loadCloudRecycleBin,
  loadCloudWorkspace,
  reloadCloudWorkspace,
  resetCloudWorkspace,
} from '../../stores/cloudWorkspace'
import {
  completeCloudUpload,
  createCloudDownloadUrl,
  prepareCloudUpload,
} from '../../services/cloud-workspace'
import { storageOperationError, type StorageFolderOperation } from '../../services/storage'
import type { CloudWorkspaceActivity, CloudWorkspaceEntry } from '../../types/cloud-workspace'
import type { Tone } from '../../stores/workspace'
import { createRequestId } from '../../utils/id'
import { statusLabel } from '../../utils/status-label'

const MAX_UPLOAD_BYTES = 100 * 1024 * 1024
const tabs = [
  { id: 'directory', label: '目录' },
  { id: 'recycle', label: '回收站' },
  { id: 'activity', label: '操作记录' },
] as const
type WorkspaceTab = typeof tabs[number]['id']
type UploadStage = 'idle' | 'hashing' | 'preparing' | 'uploading' | 'completing' | 'success' | 'error' | 'unknown'

const route = useRoute()
const accountId = computed(() => typeof route.params.accountId === 'string' ? route.params.accountId : '')
const activeTab = ref<WorkspaceTab>('directory')
const currentPath = ref('')
const search = ref('')
const typeFilter = ref('all')
const sortBy = ref<'name' | 'time' | 'size'>('name')
const selectedPaths = ref<string[]>([])
const selectedEntry = ref<CloudWorkspaceEntry | null>(null)
const detailsVisible = ref(false)
const downloading = ref(false)
const downloadError = ref('')
const downloadProgress = ref('')

const folderVisible = ref(false)
const folderMode = ref<'create' | 'delete'>('create')
const folderName = ref('')
const folderTarget = ref<CloudWorkspaceEntry | null>(null)
const folderLoading = ref(false)
const folderError = ref('')
const folderStatus = ref('')
let folderSequence = 0
let folderIdempotencyKey = ''
let folderKeyContext = ''

const uploadVisible = ref(false)
const uploadFile = ref<File | null>(null)
const uploadStage = ref<UploadStage>('idle')
const uploadMessage = ref('')
const uploadProgress = ref(0)
const uploadSha256 = ref('')
const uploadId = ref('')
const uploadParentPath = ref('')
const uploadTargetPath = ref('手动文件')
const putFinished = ref(false)
const completionUncertain = ref(false)
let uploadIdempotencyKey = ''
let uploadSequence = 0
let uploadAbort: AbortController | undefined
let downloadSequence = 0
let downloadAbort: AbortController | undefined
let accountContextEpoch = 0

const workspace = computed(() => cloudWorkspaceState.workspace)
const entries = computed(() => cloudWorkspaceState.entries)
const selectedEntries = computed(() => entries.value.filter(entry => !isDirectory(entry) && selectedPaths.value.includes(entryPath(entry))))
const visibleEntries = computed(() => {
  const query = search.value.trim().toLocaleLowerCase()
  return entries.value
    .filter(entry => !query || entry.name.toLocaleLowerCase().includes(query))
    .filter(entry => typeFilter.value === 'all' || matchesType(entry, typeFilter.value))
    .map((entry, index) => ({ entry, index }))
    .sort((left, right) => {
      const directoryOrder = Number(!isDirectory(left.entry)) - Number(!isDirectory(right.entry))
      if (directoryOrder) return directoryOrder
      let result = 0
      if (sortBy.value === 'name') result = left.entry.name.localeCompare(right.entry.name, 'zh-CN', { numeric: true, sensitivity: 'base' })
      if (sortBy.value === 'time') result = timestamp(right.entry.modifiedAt) - timestamp(left.entry.modifiedAt)
      if (sortBy.value === 'size') result = (right.entry.sizeBytes ?? -1) - (left.entry.sizeBytes ?? -1)
      return result || left.entry.name.localeCompare(right.entry.name, 'zh-CN') || left.index - right.index
    })
    .map(item => item.entry)
})
const visibleFiles = computed(() => visibleEntries.value.filter(entry => !isDirectory(entry)))
const allVisibleSelected = computed(() => visibleFiles.value.length > 0 && visibleFiles.value.every(entry => selectedPaths.value.includes(entryPath(entry))))
const someVisibleSelected = computed(() => visibleFiles.value.some(entry => selectedPaths.value.includes(entryPath(entry))))
const breadcrumbs = computed(() => {
  const parts = currentPath.value.split('/').filter(Boolean)
  let path = ''
  return parts.map(label => {
    path = joinPath(path, label)
    return { label, path }
  })
})
const pageRefreshing = computed(() => cloudWorkspaceState.workspaceLoading || cloudWorkspaceState.directoryLoading || cloudWorkspaceState.quotaLoading)
const latestIssue = computed(() => workspace.value?.activity.find(item => ['FAILED', 'UNKNOWN'].includes(item.status.toUpperCase())))
const pendingErrorCount = computed(() => workspace.value?.backupStats.pendingErrors ?? null)
const quotaValue = computed(() => {
  const quota = cloudWorkspaceState.quota
  if (cloudWorkspaceState.quotaLoading && !quota && !cloudWorkspaceState.quotaError) return '读取中'
  if (!quota || quota.usedBytes === null || quota.totalBytes === null) return '未知'
  return `${formatSize(quota.usedBytes)} / ${formatSize(quota.totalBytes)}`
})
const quotaTrend = computed(() => {
  if (cloudWorkspaceState.quotaLoading) return '正在读取容量…'
  if (cloudWorkspaceState.quotaError) return '容量暂不可用'
  const quota = cloudWorkspaceState.quota
  if (!quota) return '容量未知'
  return quota.freeBytes === null ? '剩余容量未知' : `剩余 ${formatSize(quota.freeBytes)}`
})
const authorizationLabel = computed(() => {
  if (!workspace.value) return cloudWorkspaceState.workspaceLoading ? '读取中' : '未知'
  return statusLabel(workspace.value.authorization.status || 'UNKNOWN')
})
const authorizationTone = computed<'success' | 'danger' | 'warning'>(() => {
  if (!workspace.value) return cloudWorkspaceState.workspaceError ? 'danger' : 'warning'
  const status = workspace.value?.authorization.status.toUpperCase()
  return status === 'SUCCEEDED' ? 'success' : status === 'FAILED' || status === 'UNKNOWN' ? 'danger' : 'warning'
})
const authorizationTrend = computed(() => {
  if (!workspace.value) return cloudWorkspaceState.workspaceLoading ? '正在读取授权状态…' : cloudWorkspaceState.workspaceError ? '授权状态暂不可用' : '最近检查时间未知'
  return workspace.value.authorization.lastCheckedAt ? `最近检查：${formatTime(workspace.value.authorization.lastCheckedAt)}` : '最近检查时间未知'
})
const statsValue = computed(() => {
  if (!workspace.value) return cloudWorkspaceState.workspaceLoading ? '读取中' : '未知'
  const count = workspace.value.backupStats.fileCount
  return count === null ? '未知' : `${count} 个`
})
const statsTrend = computed(() => {
  if (!workspace.value) return cloudWorkspaceState.workspaceLoading ? '正在读取统计…' : cloudWorkspaceState.workspaceError ? '统计暂不可用' : '占用未知'
  const size = workspace.value.backupStats.sizeBytes
  return size === null ? '占用未知' : `占用 ${formatSize(size)}`
})
const pendingErrorsValue = computed(() => {
  if (!workspace.value) return cloudWorkspaceState.workspaceLoading ? '读取中' : '未知'
  return `${pendingErrorCount.value ?? 0} 项`
})
const pendingErrorsTrend = computed(() => {
  const issue = latestIssue.value
  if (issue) return `${issue.type}：${issue.message}`
  if (!workspace.value) return cloudWorkspaceState.workspaceLoading ? '正在读取异常统计…' : cloudWorkspaceState.workspaceError ? '异常统计暂不可用' : '无待处理异常'
  return '无待处理异常'
})
const pendingErrorsTone = computed<'success' | 'danger' | 'default'>(() => {
  if (!workspace.value) return 'default'
  return pendingErrorCount.value ? 'danger' : 'success'
})
const canUploadHere = computed(() => currentPath.value === '' || currentPath.value === '手动文件' || currentPath.value.startsWith('手动文件/'))
const uploadBusy = computed(() => ['hashing', 'preparing', 'uploading', 'completing'].includes(uploadStage.value))
const uploadButtonLabel = computed(() => {
  if (uploadStage.value === 'success') return '完成'
  if (uploadStage.value === 'unknown' || (uploadStage.value === 'error' && completionUncertain.value)) return '重新核查完成'
  if (uploadStage.value === 'error' && putFinished.value) return '关闭'
  if (uploadBusy.value) return stageLabel(uploadStage.value)
  return uploadStage.value === 'error' ? '重试上传' : '开始上传'
})
const uploadAlertType = computed(() => uploadStage.value === 'success' ? 'success' : uploadStage.value === 'unknown' ? 'warning' : 'error')
const folderDialogTitle = computed(() => folderMode.value === 'create' ? '新建目录' : '删除空目录')
const folderPending = computed(() => ['PENDING', 'RUNNING'].includes(folderStatus.value))
const folderBusy = computed(() => folderLoading.value || folderPending.value)

function timestamp(value: string | null): number {
  if (!value) return 0
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? parsed : 0
}
function joinPath(parent: string, name: string): string {
  return `${parent.replace(/\/+$/, '')}/${name.replace(/^\/+/, '')}`.replace(/^\//, '')
}
function entryPath(entry: CloudWorkspaceEntry): string {
  return joinPath(currentPath.value, entry.name)
}
function isDirectory(entry: CloudWorkspaceEntry): boolean {
  return ['directory', 'dir', 'folder'].includes(entry.type.toLowerCase())
}
function extension(entry: CloudWorkspaceEntry): string {
  return entry.name.includes('.') ? entry.name.split('.').pop()?.toLowerCase() || '' : ''
}
function matchesType(entry: CloudWorkspaceEntry, filter: string): boolean {
  if (filter === 'directory') return isDirectory(entry)
  if (isDirectory(entry)) return false
  const ext = extension(entry)
  if (filter === 'zip') return entry.type.toLowerCase() === 'zip' || ['zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'bz2', 'xz'].includes(ext)
  if (filter === 'image') return entry.type.toLowerCase() === 'image' || ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'heic'].includes(ext)
  if (filter === 'document') return !['zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'heic', 'mp4', 'mkv', 'avi', 'mov', 'mp3', 'wav', 'flac'].includes(ext)
  return true
}
function entryIcon(entry: CloudWorkspaceEntry) {
  if (isDirectory(entry)) return Folder
  const ext = extension(entry)
  if (['zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'bz2', 'xz'].includes(ext) || entry.type.toLowerCase() === 'zip') return Box
  if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'heic'].includes(ext) || entry.type.toLowerCase() === 'image') return Picture
  if (['mp4', 'mkv', 'avi', 'mov', 'wmv', 'webm'].includes(ext)) return VideoCamera
  if (['mp3', 'wav', 'flac', 'aac', 'ogg'].includes(ext)) return Headset
  return Document
}
function typeLabel(entry: CloudWorkspaceEntry): string {
  if (isDirectory(entry)) return '目录'
  const ext = extension(entry)
  if (['zip', 'tar', 'gz', 'tgz', 'rar', '7z'].includes(ext)) return `${ext.toUpperCase()} 文件`
  if (entry.type.toLowerCase() === 'image') return '图片'
  if (entry.type.toLowerCase() === 'document') return ext ? `${ext.toUpperCase()} 文档` : '文档'
  return ext ? `${ext.toUpperCase()} 文件` : entry.type || '文件'
}
function formatSize(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '未知'
  if (value < 1024) return `${value} B`
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let size = value
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit += 1 }
  return `${size >= 100 ? size.toFixed(0) : size >= 10 ? size.toFixed(1) : size.toFixed(2)} ${units[unit]}`
}
function formatTime(value: string | null | undefined): string {
  if (!value) return '未知'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', { hour12: false })
}
function activityStatusLabel(status: string): string {
  return ({
    SUCCEEDED: '正常',
    PENDING: '待确认',
    RUNNING: '处理中',
    FAILED: '失败',
    UNKNOWN: '状态未知',
    AUTH_REQUIRED: '待授权',
  } as Record<string, string>)[status.toUpperCase()] || statusLabel(status)
}
function activityTone(activity: CloudWorkspaceActivity): Tone {
  const status = activity.status.toUpperCase()
  return status === 'SUCCEEDED' ? 'success' : status === 'FAILED' ? 'danger' : status === 'UNKNOWN' ? 'warning' : 'info'
}
function safeError(error: unknown, fallback: string): string {
  const message = error instanceof Error ? error.message : fallback
  return message.replace(/https:\/\/[^\s]+/gi, '[临时地址已隐藏]')
}
function stageLabel(stage: UploadStage): string {
  return ({
    idle: '等待选择文件',
    hashing: '正在计算 SHA-256',
    preparing: '正在准备上传',
    uploading: '正在直传云盘',
    completing: '正在确认上传',
    success: '上传完成',
    error: '上传未完成',
    unknown: '上传结果未知',
  } as Record<UploadStage, string>)[stage]
}

async function switchTab(tab: WorkspaceTab) {
  activeTab.value = tab
  if (tab === 'recycle' && !cloudWorkspaceState.recycleLoaded && !cloudWorkspaceState.recycleLoading) {
    await loadCloudRecycleBin(accountId.value)
  }
}
async function onTabKeydown(event: KeyboardEvent, tab: WorkspaceTab) {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
  event.preventDefault()
  const index = tabs.findIndex(item => item.id === tab)
  const nextIndex = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : event.key === 'ArrowRight' ? (index + 1) % tabs.length : (index - 1 + tabs.length) % tabs.length
  const next = tabs[nextIndex]
  await switchTab(next.id)
  await nextTick()
  document.getElementById(`cloud-tab-${next.id}`)?.focus()
}
async function navigate(path: string) {
  if (cloudWorkspaceState.directoryLoading) return
  currentPath.value = path
  search.value = ''
  typeFilter.value = 'all'
  selectedPaths.value = []
  downloadError.value = ''
  await loadCloudDirectory(accountId.value, path)
}
async function refreshDirectory() {
  selectedPaths.value = []
  await loadCloudDirectory(accountId.value, currentPath.value)
}
async function refreshWorkspace() {
  const id = accountId.value
  if (!id) return
  await Promise.all([
    loadCloudWorkspace(id),
    loadCloudQuota(id),
    loadCloudDirectory(id, currentPath.value),
    cloudWorkspaceState.recycleLoaded ? loadCloudRecycleBin(id) : Promise.resolve(),
  ])
}
async function reloadAccountWorkspace() {
  const id = accountId.value
  if (!id) return
  selectedPaths.value = []
  selectedEntry.value = null
  detailsVisible.value = false
  currentPath.value = ''
  await reloadCloudWorkspace(id, '')
}
function toggleEntry(entry: CloudWorkspaceEntry, checked: boolean) {
  const path = entryPath(entry)
  selectedPaths.value = checked ? [...new Set([...selectedPaths.value, path])] : selectedPaths.value.filter(item => item !== path)
}
function toggleAllVisible(checked: boolean) {
  const paths = visibleFiles.value.map(entryPath)
  selectedPaths.value = checked ? [...new Set([...selectedPaths.value, ...paths])] : selectedPaths.value.filter(path => !paths.includes(path))
}
function openEntry(entry: CloudWorkspaceEntry) {
  if (isDirectory(entry)) void navigate(entryPath(entry))
  else openDetails(entry)
}
function openDetails(entry: CloudWorkspaceEntry) {
  selectedEntry.value = entry
  detailsVisible.value = true
}

function triggerDirectDownload(url: string, name: string) {
  const anchor = document.createElement('a')
  anchor.hidden = true
  anchor.style.display = 'none'
  anchor.href = url
  anchor.download = name
  anchor.target = '_blank'
  anchor.rel = 'noopener noreferrer'
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
}
function isCurrentAccountContext(account: string, epoch: number): boolean {
  return epoch === accountContextEpoch
    && accountId.value === account
    && cloudWorkspaceState.accountId === account
    && !cloudWorkspaceState.accountError
}
function resetDownloadTransfer() {
  downloadSequence += 1
  downloadAbort?.abort()
  downloadAbort = undefined
  downloading.value = false
  downloadError.value = ''
  downloadProgress.value = ''
}
async function downloadEntries(items: CloudWorkspaceEntry[]) {
  const files = items.filter(item => !isDirectory(item)).map(entry => ({ entry, path: entryPath(entry) }))
  if (!files.length || downloading.value || !isRealMode) return
  const sequence = ++downloadSequence
  const requestAccountId = accountId.value
  const requestEpoch = accountContextEpoch
  downloadAbort?.abort()
  const controller = new AbortController()
  downloadAbort = controller
  const isCurrent = () => sequence === downloadSequence
    && downloadAbort === controller
    && isCurrentAccountContext(requestAccountId, requestEpoch)
  downloading.value = true
  downloadError.value = ''
  let completed = 0
  const failures: string[] = []
  try {
    for (let index = 0; index < files.length; index += 1) {
      if (!isCurrent()) return
      const { entry, path } = files[index]
      downloadProgress.value = `正在准备 ${index + 1} / ${files.length}：${entry.name}`
      try {
        const target = await createCloudDownloadUrl(requestAccountId, path, { signal: controller.signal })
        if (!isCurrent()) return
        if (target.expiresAt && Date.parse(target.expiresAt) <= Date.now()) throw new Error('临时下载地址已过期，请重试。')
        const directUrl = target.url
        const downloadName = target.name || entry.name
        target.url = ''
        if (!isCurrent()) return
        triggerDirectDownload(directUrl, downloadName)
        completed += 1
      } catch (error) {
        if (!isCurrent()) return
        const detail = handleCloudWorkspaceAccountError(error, requestAccountId)
        failures.push(`${entry.name}：${detail.message || safeError(error, '下载地址获取失败')}`)
        if (detail.accountLevel) {
          resetDownloadTransfer()
          return
        }
      }
    }
    if (!isCurrent()) return
    if (failures.length) downloadError.value = failures.join('；')
    if (completed) ElMessage.success(`已开始 ${completed} 个浏览器下载`)
  } finally {
    if (isCurrent()) {
      downloading.value = false
      downloadProgress.value = ''
      detailsVisible.value = false
      downloadAbort = undefined
    }
  }
}

function openFolder(mode: 'create' | 'delete', entry?: CloudWorkspaceEntry) {
  folderSequence += 1
  folderIdempotencyKey = ''
  folderKeyContext = ''
  folderMode.value = mode
  folderTarget.value = entry || null
  folderName.value = ''
  folderError.value = ''
  folderStatus.value = ''
  folderLoading.value = false
  folderVisible.value = true
}
function closeFolder() {
  if (folderBusy.value) return
  folderSequence += 1
  folderVisible.value = false
}
async function resolveFolderOperation(initial: StorageFolderOperation, sequence: number, requestAccountId: string): Promise<StorageFolderOperation> {
  let operation = initial
  for (let attempt = 0; ['PENDING', 'RUNNING'].includes(operation.status.toUpperCase()) && attempt < 120; attempt += 1) {
    folderStatus.value = operation.status
    await new Promise<void>(resolve => window.setTimeout(resolve, 500))
    if (sequence !== folderSequence || requestAccountId !== accountId.value) return operation
    operation = await getCloudFolderOperation(requestAccountId, operation.folderId)
  }
  return operation
}
function ensureFolderIdempotencyKey(name: string): string {
  const context = [accountId.value, folderMode.value, currentPath.value, name].join('\u0000')
  if (!folderIdempotencyKey || folderKeyContext !== context) {
    folderIdempotencyKey = createRequestId()
    folderKeyContext = context
  }
  return folderIdempotencyKey
}
async function submitFolder() {
  if (folderBusy.value) return
  const sequence = ++folderSequence
  const requestAccountId = accountId.value
  const requestPath = currentPath.value
  const requestMode = folderMode.value
  folderError.value = ''
  folderStatus.value = ''
  const name = requestMode === 'create' ? folderName.value.trim() : folderTarget.value?.name || ''
  if (!name || name === '.' || name === '..' || /[/\\\0]/.test(name)) {
    folderError.value = '目录名称不能为空，且不能包含斜杠、反斜杠、NUL 或 ..。'
    return
  }
  folderLoading.value = true
  try {
    const idempotencyKey = ensureFolderIdempotencyKey(name)
    const initial = requestMode === 'create'
      ? await createCloudFolder(requestAccountId, requestPath, name, idempotencyKey)
      : await deleteCloudFolder(requestAccountId, requestPath, name, idempotencyKey)
    if (sequence !== folderSequence || requestAccountId !== accountId.value) return
    const operation = await resolveFolderOperation(initial, sequence, requestAccountId)
    if (sequence !== folderSequence || requestAccountId !== accountId.value) return
    folderStatus.value = operation.status
    if (operation.status !== 'SUCCEEDED') {
      const accountDetail = handleCloudWorkspaceAccountError(operation.error, requestAccountId)
      if (accountDetail.accountLevel) {
        folderError.value = accountDetail.message
        return
      }
      if (operation.status === 'FAILED') {
        folderIdempotencyKey = ''
        folderKeyContext = ''
      }
      const operationError = storageOperationError(operation.error)
      if (operation.status === 'UNKNOWN') {
        folderError.value = operationError || '目录操作结果未知，请先刷新目录核查，不要自动重发。'
      } else if (['PENDING', 'RUNNING'].includes(operation.status)) {
        folderError.value = operationError || '目录操作等待超时，请刷新目录核查；未取得最终结果，未自动重发。'
      } else {
        folderError.value = operationError || `目录操作未完成（${statusLabel(operation.status)}）。`
      }
      return
    }
    folderIdempotencyKey = ''
    folderKeyContext = ''
    const successMessage = requestMode === 'create'
      ? (operation.created === false || operation.existed === true ? '目录已存在，未重复创建' : '目录已创建')
      : (operation.deleted === false ? '目录已不存在，无需再次删除' : '空目录已移入回收站')
    ElMessage.success(successMessage)
    folderVisible.value = false
    cloudWorkspaceState.recycleLoaded = false
    await loadCloudDirectory(requestAccountId, requestPath)
  } catch (error) {
    if (sequence === folderSequence && requestAccountId === accountId.value) {
      const detail = handleCloudWorkspaceAccountError(error, requestAccountId)
      if (detail.accountLevel) {
        folderError.value = detail.message
      } else if (detail.timeout || ['NETWORK_ERROR', 'REQUEST_FAILED', 'TIMEOUT'].includes(detail.code)
        || /无法连接|网络|中断|未返回/.test(detail.message)) {
        folderError.value = '目录操作请求异常中断，结果未知，请先刷新目录核查，不要自动重发。'
      } else {
        folderError.value = detail.message
      }
    }
  } finally {
    if (sequence === folderSequence && requestAccountId === accountId.value) folderLoading.value = false
  }
}

function newIdempotencyKey(): string {
  return createRequestId()
}
function resetUpload() {
  uploadSequence += 1
  uploadAbort?.abort()
  uploadAbort = undefined
  uploadFile.value = null
  uploadStage.value = 'idle'
  uploadMessage.value = ''
  uploadProgress.value = 0
  uploadSha256.value = ''
  uploadId.value = ''
  putFinished.value = false
  completionUncertain.value = false
  uploadIdempotencyKey = newIdempotencyKey()
}
function clearUploadTransfer() {
  resetUpload()
  uploadParentPath.value = ''
  uploadTargetPath.value = '手动文件'
  uploadVisible.value = false
}
function isCurrentUpload(sequence: number, account: string, epoch: number): boolean {
  return sequence === uploadSequence && isCurrentAccountContext(account, epoch)
}
function openUpload() {
  if (!isRealMode || !canUploadHere.value || uploadBusy.value) return
  resetUpload()
  uploadParentPath.value = currentPath.value === '手动文件' ? '' : currentPath.value.startsWith('手动文件/') ? currentPath.value.slice('手动文件/'.length) : ''
  uploadTargetPath.value = currentPath.value || '手动文件'
  uploadVisible.value = true
}
function closeUpload() {
  if (uploadBusy.value) return
  uploadSequence += 1
  uploadAbort?.abort()
  uploadAbort = undefined
  uploadVisible.value = false
}
function onFileSelected(event: Event) {
  const input = event.target as HTMLInputElement
  resetUpload()
  const file = input.files?.[0] || null
  if (!file) return
  if (file.size < 1 || file.size > MAX_UPLOAD_BYTES) {
    uploadStage.value = 'error'
    uploadMessage.value = file.size > MAX_UPLOAD_BYTES ? '文件不能超过 100 MiB。' : '空文件暂不支持上传。'
    input.value = ''
    return
  }
  uploadFile.value = file
  uploadMessage.value = ''
}
async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  if (!window.crypto?.subtle) throw new Error('当前浏览器不支持 WebCrypto，无法计算 SHA-256。')
  const digest = await window.crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(digest), value => value.toString(16).padStart(2, '0')).join('')
}
async function finishUpload(sequence: number, requestAccountId: string, requestEpoch: number) {
  if (!isCurrentUpload(sequence, requestAccountId, requestEpoch)) return
  const file = uploadFile.value
  if (!file || !uploadId.value || !uploadSha256.value) return
  const uploadIdValue = uploadId.value
  const uploadShaValue = uploadSha256.value
  const idempotencyKey = uploadIdempotencyKey
  const targetPath = uploadTargetPath.value
  const signal = uploadAbort?.signal
  const isCurrent = () => isCurrentUpload(sequence, requestAccountId, requestEpoch)
  uploadStage.value = 'completing'
  uploadProgress.value = 80
  uploadMessage.value = '云盘直传已返回，正在等待中心核验最终状态。'
  try {
    const result = await completeCloudUpload(requestAccountId, uploadIdValue, uploadShaValue, idempotencyKey, signal)
    if (!isCurrent()) return
    if (result.status === 'SUCCEEDED') {
      uploadStage.value = 'success'
      uploadProgress.value = 100
      uploadMessage.value = '上传完成'
      completionUncertain.value = false
      currentPath.value = targetPath
      selectedPaths.value = []
      await Promise.all([
        loadCloudWorkspace(requestAccountId),
        loadCloudQuota(requestAccountId),
        loadCloudDirectory(requestAccountId, targetPath),
      ])
      return
    }
    completionUncertain.value = result.status !== 'FAILED'
    uploadStage.value = completionUncertain.value ? 'unknown' : 'error'
    uploadMessage.value = result.error || (result.status === 'FAILED'
      ? '上传未完成（失败）。'
      : `完成确认尚未成功（${statusLabel(result.status)}），请使用同一上传记录继续核查。`)
  } catch (error) {
    if (!isCurrent()) return
    const detail = handleCloudWorkspaceAccountError(error, requestAccountId)
    if (detail.accountLevel) {
      uploadStage.value = 'error'
      uploadMessage.value = detail.message
      return
    }
    uploadStage.value = 'unknown'
    completionUncertain.value = true
    uploadMessage.value = `完成确认请求未返回，上传结果未知。请重新核查，不要直接重传。${safeError(error, '')}`
  }
}
async function startUpload() {
  const file = uploadFile.value
  if (!file || uploadBusy.value) return
  if (uploadStage.value === 'success' || (uploadStage.value === 'error' && putFinished.value && !completionUncertain.value)) {
    closeUpload()
    return
  }
  const requestAccountId = accountId.value
  const requestEpoch = accountContextEpoch
  if (!isCurrentAccountContext(requestAccountId, requestEpoch)) return
  const sequence = ++uploadSequence
  uploadAbort?.abort()
  const controller = new AbortController()
  uploadAbort = controller
  const isCurrent = () => sequence === uploadSequence
    && uploadAbort === controller
    && isCurrentAccountContext(requestAccountId, requestEpoch)
  const parentPath = uploadParentPath.value
  const targetPath = uploadTargetPath.value
  uploadMessage.value = ''
  completionUncertain.value = false
  try {
    if (putFinished.value && uploadId.value && uploadSha256.value) {
      await finishUpload(sequence, requestAccountId, requestEpoch)
      return
    }
    putFinished.value = false
    uploadId.value = ''
    uploadStage.value = 'hashing'
    uploadProgress.value = 10
    const bytes = await file.arrayBuffer()
    if (!isCurrent()) return
    const sha256 = uploadSha256.value || await sha256Hex(bytes)
    if (!isCurrent()) return
    uploadSha256.value = sha256
    uploadStage.value = 'preparing'
    uploadProgress.value = 25
    const prepared = await prepareCloudUpload(requestAccountId, {
      parentPath,
      name: file.name,
      sizeBytes: file.size,
      sha256,
    }, uploadIdempotencyKey, controller.signal)
    if (!isCurrent()) return
    uploadId.value = prepared.uploadId
    if (['FAILED', 'UNKNOWN'].includes(prepared.status)) throw new Error(`上传准备未完成（${statusLabel(prepared.status)}）。`)
    if (Date.parse(prepared.expiresAt) <= Date.now()) throw new Error('临时上传地址已过期，请重试。')
    uploadStage.value = 'uploading'
    uploadProgress.value = 50
    let response: Response
    try {
      response = await fetch(prepared.uploadUrl, {
        method: 'PUT',
        headers: prepared.uploadHeaders,
        body: bytes,
        credentials: 'omit',
        redirect: 'error',
        signal: controller.signal,
      })
    } finally {
      prepared.uploadUrl = ''
      prepared.uploadHeaders = {}
    }
    if (!isCurrent()) return
    if (!response.ok) throw new Error(`浏览器直传失败（HTTP ${response.status}），未调用完成确认。`)
    putFinished.value = true
    await finishUpload(sequence, requestAccountId, requestEpoch)
  } catch (error) {
    if (!isCurrent()) return
    const detail = handleCloudWorkspaceAccountError(error, requestAccountId)
    if (detail.accountLevel) {
      uploadStage.value = 'error'
      uploadMessage.value = detail.message
      return
    }
    const failedStage = uploadStage.value
    uploadStage.value = 'error'
    uploadMessage.value = failedStage === 'uploading'
      ? '浏览器直传失败，未调用完成确认。'
      : safeError(error, '上传未完成。')
  } finally {
    if (isCurrent() && !putFinished.value) uploadProgress.value = Math.min(uploadProgress.value, 50)
  }
}

watch(accountId, id => {
  accountContextEpoch += 1
  resetDownloadTransfer()
  clearUploadTransfer()
  resetCloudWorkspace(id)
  folderSequence += 1
  folderVisible.value = false
  folderLoading.value = false
  folderError.value = ''
  folderStatus.value = ''
  folderTarget.value = null
  folderIdempotencyKey = ''
  folderKeyContext = ''
  currentPath.value = ''
  activeTab.value = 'directory'
  selectedPaths.value = []
  selectedEntry.value = null
  detailsVisible.value = false
  if (!id) return
  void loadCloudWorkspace(id)
  void loadCloudQuota(id)
  void loadCloudDirectory(id, '')
}, { immediate: true })

watch(() => cloudWorkspaceState.accountError, message => {
  if (!message) return
  accountContextEpoch += 1
  resetDownloadTransfer()
  clearUploadTransfer()
  currentPath.value = ''
  activeTab.value = 'directory'
  selectedPaths.value = []
  selectedEntry.value = null
  detailsVisible.value = false
  folderSequence += 1
  folderVisible.value = false
  folderLoading.value = false
  folderError.value = ''
  folderStatus.value = ''
  folderTarget.value = null
  folderIdempotencyKey = ''
  folderKeyContext = ''
})

onBeforeUnmount(() => {
  accountContextEpoch += 1
  resetDownloadTransfer()
  clearUploadTransfer()
  folderSequence += 1
  resetCloudWorkspace()
})
</script>

<template>
  <div class="cloud-workspace-page">
    <RouterLink class="cloud-back-link" to="/app/storage" data-testid="back-to-storage">
      <ElIcon><ArrowLeft /></ElIcon>
      <span>返回存储空间</span>
    </RouterLink>
    <PageHeader :title="workspace?.account.name || '云盘工作区'">
      <template #badge><StatusTag :status="workspace?.account.type || workspace?.account.provider || '存储类型'" type="info" /></template>
      <template #actions>
        <ElButton :icon="RefreshRight" :loading="pageRefreshing" @click="refreshWorkspace">刷新</ElButton>
      </template>
    </PageHeader>

    <ElAlert v-if="cloudWorkspaceState.accountError" type="error" :closable="false" show-icon :title="cloudWorkspaceState.accountError" class="workspace-alert" data-testid="account-workspace-error">
      <template #default><ElButton text type="primary" :loading="pageRefreshing" @click="reloadAccountWorkspace">重新加载</ElButton></template>
    </ElAlert>
    <template v-else>
    <ElAlert v-if="cloudWorkspaceState.workspaceError" type="error" :closable="false" show-icon :title="cloudWorkspaceState.workspaceError" class="workspace-alert">
      <template #default><ElButton text type="primary" :loading="cloudWorkspaceState.workspaceLoading" @click="loadCloudWorkspace(accountId)">重试工作区</ElButton></template>
    </ElAlert>
    <ElAlert v-if="cloudWorkspaceState.quotaError" type="warning" :closable="false" show-icon :title="cloudWorkspaceState.quotaError" class="workspace-alert">
      <template #default><ElButton text type="primary" :loading="cloudWorkspaceState.quotaLoading" @click="loadCloudQuota(accountId)">重试容量</ElButton></template>
    </ElAlert>

    <section class="metric-grid cloud-workspace-metrics" aria-label="存储概览">
      <MetricCard label="云盘容量" :value="quotaValue" note="" :trend="quotaTrend" :icon="Coin" />
      <MetricCard label="授权状态" :value="authorizationLabel" note="" :trend="authorizationTrend" :tone="authorizationTone" :icon="CircleCheck" />
      <MetricCard label="备份文件" :value="statsValue" note="" :trend="statsTrend" :icon="Document" />
      <MetricCard label="待处理异常" :value="pendingErrorsValue" note="" :trend="pendingErrorsTrend" :tone="pendingErrorsTone" :icon="Warning" />
    </section>
    <div v-if="cloudWorkspaceState.quotaLoaded && !cloudWorkspaceState.quotaLoading && !cloudWorkspaceState.quota && !cloudWorkspaceState.quotaError" class="quota-note">
      <span>容量暂不可用，其他内容不受影响。</span>
      <ElButton text type="primary" @click="loadCloudQuota(accountId)">重试容量</ElButton>
    </div>

    <PanelCard flush>
      <div class="workspace-tabs" role="tablist" aria-label="存储视图">
        <button
          v-for="tab in tabs"
          :id="`cloud-tab-${tab.id}`"
          :key="tab.id"
          type="button"
          role="tab"
          :tabindex="activeTab === tab.id ? 0 : -1"
          :aria-selected="activeTab === tab.id"
          :aria-controls="`cloud-panel-${tab.id}`"
          :class="{ active: activeTab === tab.id }"
          @click="switchTab(tab.id)"
          @keydown="onTabKeydown($event, tab.id)"
        >{{ tab.label }}</button>
      </div>

      <section v-show="activeTab === 'directory'" id="cloud-panel-directory" role="tabpanel" aria-labelledby="cloud-tab-directory" class="workspace-panel">
          <nav class="cloud-breadcrumbs" aria-label="当前目录路径">
            <button type="button" :aria-current="currentPath === '' ? 'location' : undefined" @click="navigate('')">授权根目录</button>
            <template v-for="item in breadcrumbs" :key="item.path">
              <span aria-hidden="true">/</span>
              <button type="button" :aria-current="currentPath === item.path ? 'location' : undefined" @click="navigate(item.path)">{{ item.label }}</button>
            </template>
          </nav>
          <div class="cloud-toolbar">
            <label class="cloud-search">
              <span class="sr-only">搜索当前目录</span>
              <ElInput v-model="search" type="search" clearable placeholder="搜索当前目录" aria-label="搜索当前目录" />
            </label>
            <label>
              <span class="sr-only">文件类型</span>
              <select v-model="typeFilter" class="cloud-select" aria-label="文件类型">
                <option value="all">全部类型</option>
                <option value="directory">目录</option>
                <option value="zip">压缩包</option>
                <option value="document">文档</option>
                <option value="image">图片</option>
              </select>
            </label>
            <label>
              <span class="sr-only">排序方式</span>
              <select v-model="sortBy" class="cloud-select" aria-label="排序方式">
                <option value="name">按名称</option>
                <option value="time">按修改时间</option>
                <option value="size">按大小</option>
              </select>
            </label>
            <ElButton :icon="FolderAdd" @click="openFolder('create')">新建目录</ElButton>
            <ElButton type="primary" :icon="Upload" :disabled="!isRealMode || !canUploadHere" :title="!isRealMode ? '真实上传仅在 Real 模式可用' : !canUploadHere ? '请进入手动文件目录上传' : '上传文件'" @click="openUpload">上传文件</ElButton>
            <ElButton :icon="Download" :loading="downloading" :disabled="!selectedEntries.length || !isRealMode" :title="!isRealMode ? '真实下载仅在 Real 模式可用' : '下载所选文件'" @click="downloadEntries(selectedEntries)">下载{{ selectedEntries.length ? `（${selectedEntries.length}）` : '' }}</ElButton>
            <ElButton :icon="RefreshRight" :loading="cloudWorkspaceState.directoryLoading" aria-label="刷新目录" title="刷新目录" @click="refreshDirectory" />
          </div>

          <ElAlert v-if="downloadProgress" type="info" :closable="false" show-icon :title="downloadProgress" class="workspace-alert" />
          <ElAlert v-if="downloadError" type="error" :closable="false" show-icon :title="downloadError" class="workspace-alert" />
          <ElAlert v-if="cloudWorkspaceState.directoryPending" type="info" :closable="false" show-icon title="目录请求已受理，正在核查最终状态。" class="workspace-alert" />
          <ElAlert v-if="cloudWorkspaceState.directoryError" type="error" :closable="false" show-icon :title="cloudWorkspaceState.directoryError" class="workspace-alert">
            <template #default><ElButton text type="primary" @click="refreshDirectory">重试当前目录</ElButton></template>
          </ElAlert>

          <div v-if="cloudWorkspaceState.directoryLoading && !cloudWorkspaceState.directoryLoaded" class="directory-loading" role="status" aria-label="正在加载目录">
            <ElSkeleton :rows="5" animated />
          </div>
          <div v-else class="cloud-table-wrap" tabindex="0" role="region" aria-label="目录文件表格，可横向滚动">
            <table class="cloud-table cloud-file-table">
              <thead><tr>
                <th class="check-column"><input type="checkbox" :checked="allVisibleSelected" :indeterminate="someVisibleSelected && !allVisibleSelected" :disabled="!visibleFiles.length" aria-label="选择当前筛选结果中的全部文件" @change="toggleAllVisible(($event.target as HTMLInputElement).checked)"></th>
                <th>名称</th><th>类型</th><th class="size-column">大小</th><th>修改时间</th><th class="actions-column">操作</th>
              </tr></thead>
              <tbody>
                <tr v-for="entry in visibleEntries" :key="entryPath(entry)" :data-entry-name="entry.name" :data-entry-path="entryPath(entry)">
                  <td class="check-column"><input v-if="!isDirectory(entry)" type="checkbox" :checked="selectedPaths.includes(entryPath(entry))" :aria-label="`选择 ${entry.name}`" @change="toggleEntry(entry, ($event.target as HTMLInputElement).checked)"></td>
                  <td><div class="entry-name"><ElIcon class="entry-icon" :class="{ directory: isDirectory(entry) }"><component :is="entryIcon(entry)" /></ElIcon><button type="button" @click="openEntry(entry)">{{ entry.name }}</button></div></td>
                  <td class="secondary-cell">{{ typeLabel(entry) }}</td>
                  <td class="size-column numeric">{{ isDirectory(entry) ? '—' : formatSize(entry.sizeBytes) }}</td>
                  <td class="secondary-cell time-column">{{ formatTime(entry.modifiedAt) }}</td>
                  <td class="actions-column"><div class="row-actions">
                    <ElButton text type="primary" :icon="isDirectory(entry) ? Folder : View" @click="openEntry(entry)">{{ isDirectory(entry) ? '打开' : '详情' }}</ElButton>
                    <ElButton v-if="isDirectory(entry)" text type="danger" @click="openFolder('delete', entry)">删除</ElButton>
                  </div></td>
                </tr>
              </tbody>
            </table>
            <ElEmpty v-if="cloudWorkspaceState.directoryLoaded && !visibleEntries.length && !cloudWorkspaceState.directoryError" description="当前目录没有匹配内容" :image-size="64" />
          </div>
          <div v-if="cloudWorkspaceState.nextCursor" class="load-more"><ElButton :loading="cloudWorkspaceState.directoryLoading" @click="loadCloudDirectory(accountId, currentPath, true)">加载下一页</ElButton></div>
          <p v-if="cloudWorkspaceState.truncated && !cloudWorkspaceState.nextCursor" class="pagination-note">服务端标记目录结果已截断。</p>
      </section>

      <section v-show="activeTab === 'recycle'" id="cloud-panel-recycle" role="tabpanel" aria-labelledby="cloud-tab-recycle" class="workspace-panel">
          <div class="recycle-actions"><ElButton :icon="RefreshRight" :loading="cloudWorkspaceState.recycleLoading" @click="loadCloudRecycleBin(accountId)">刷新回收站</ElButton></div>
          <ElAlert v-if="cloudWorkspaceState.recycleError" type="error" :closable="false" show-icon :title="cloudWorkspaceState.recycleError" class="workspace-alert">
            <template #default><ElButton text type="primary" @click="loadCloudRecycleBin(accountId)">重试回收站</ElButton></template>
          </ElAlert>
          <div v-if="cloudWorkspaceState.recycleLoading && !cloudWorkspaceState.recycleLoaded" role="status" aria-label="正在加载回收站"><ElSkeleton :rows="4" animated /></div>
          <div v-else class="cloud-table-wrap" tabindex="0" role="region" aria-label="回收站表格，可横向滚动">
            <table class="cloud-table recycle-table"><thead><tr><th>名称</th><th>原位置</th><th>删除时间</th><th>大小</th></tr></thead>
              <tbody><tr v-for="item in cloudWorkspaceState.recycleItems" :key="item.id">
                <td><div class="entry-name"><ElIcon class="entry-icon"><component :is="item.type === 'directory' ? Folder : Document" /></ElIcon>{{ item.name }}</div></td>
                <td><code class="path-text">{{ item.path || '未知' }}</code></td><td class="secondary-cell">{{ formatTime(item.deletedAt) }}</td><td class="numeric">{{ formatSize(item.sizeBytes) }}</td>
              </tr></tbody>
            </table>
            <ElEmpty v-if="cloudWorkspaceState.recycleLoaded && !cloudWorkspaceState.recycleItems.length && !cloudWorkspaceState.recycleError" description="回收站为空" :image-size="64" />
          </div>
          <div v-if="cloudWorkspaceState.recycleNextCursor" class="load-more"><ElButton :loading="cloudWorkspaceState.recycleLoading" @click="loadCloudRecycleBin(accountId, true)">加载下一页</ElButton></div>
      </section>

      <section v-show="activeTab === 'activity'" id="cloud-panel-activity" role="tabpanel" aria-labelledby="cloud-tab-activity" class="workspace-panel">
        <ol v-if="workspace?.activity?.length" class="cloud-activity-list">
          <li v-for="item in workspace.activity" :key="item.id">
            <time>{{ formatTime(item.time) }}</time><strong>{{ item.type }}</strong><StatusTag :status="activityStatusLabel(item.status)" :type="activityTone(item)" /><span>{{ item.message || '—' }}</span>
          </li>
        </ol>
        <ElEmpty v-else :description="cloudWorkspaceState.workspaceLoading ? '正在读取操作记录' : '暂无操作记录'" :image-size="64" />
      </section>
    </PanelCard>
    </template>

    <ElDialog v-model="detailsVisible" :title="selectedEntry?.name || '文件详情'" width="min(640px, calc(100vw - 32px))" align-center append-to-body class="cloud-workspace-dialog" data-testid="file-details-dialog">
      <dl v-if="selectedEntry" class="file-details">
        <div><dt>类型</dt><dd>{{ typeLabel(selectedEntry) }}</dd></div>
        <div><dt>大小</dt><dd>{{ isDirectory(selectedEntry) ? '—' : formatSize(selectedEntry.sizeBytes) }}</dd></div>
        <div><dt>修改时间</dt><dd>{{ formatTime(selectedEntry.modifiedAt) }}</dd></div>
        <div class="detail-wide"><dt>路径</dt><dd><code>/{{ entryPath(selectedEntry) }}</code></dd></div>
        <div class="detail-wide"><dt>SHA-256</dt><dd><code>{{ selectedEntry.sha256 || selectedEntry.contentHash || '未提供' }}</code></dd></div>
      </dl>
      <template #footer><ElButton @click="detailsVisible = false">关闭</ElButton><ElButton v-if="selectedEntry && !isDirectory(selectedEntry) && isRealMode" type="primary" :icon="Download" :loading="downloading" @click="downloadEntries([selectedEntry])">下载文件</ElButton></template>
    </ElDialog>

    <ElDialog v-model="folderVisible" :title="folderDialogTitle" width="min(520px, calc(100vw - 32px))" align-center append-to-body class="cloud-workspace-dialog" :close-on-click-modal="false" :close-on-press-escape="!folderBusy" :show-close="!folderBusy" @close="closeFolder">
      <template v-if="folderMode === 'create'">
        <label class="dialog-field" for="cloud-folder-name">目录名称</label>
        <ElInput id="cloud-folder-name" v-model="folderName" maxlength="120" :disabled="folderBusy" placeholder="例如：订单库" autofocus @keyup.enter="submitFolder" />
      </template>
      <p v-else class="delete-folder-copy">目录“{{ folderTarget?.name }}”只有在为空时才允许删除。此操作会移入回收站。</p>
      <ElAlert v-if="folderPending && !folderError" type="info" :closable="false" show-icon title="目录操作已受理，正在核查最终状态。" class="dialog-alert" />
      <ElAlert v-if="folderError" type="error" :closable="false" show-icon :title="folderError" class="dialog-alert" />
      <template #footer><ElButton :disabled="folderBusy" @click="closeFolder">取消</ElButton><ElButton :type="folderMode === 'delete' ? 'danger' : 'primary'" :loading="folderBusy" @click="submitFolder">{{ folderMode === 'create' ? '创建目录' : '删除目录' }}</ElButton></template>
    </ElDialog>

    <ElDialog v-model="uploadVisible" title="上传文件" width="min(600px, calc(100vw - 32px))" align-center append-to-body class="cloud-workspace-dialog" :close-on-click-modal="false" :close-on-press-escape="!uploadBusy" :show-close="!uploadBusy" @close="closeUpload">
      <div class="upload-form">
        <div><span class="dialog-field">上传位置</span><code class="upload-target">/{{ uploadTargetPath }}</code></div>
        <label class="file-picker" for="cloud-upload-file"><span>选择文件</span><input id="cloud-upload-file" type="file" :disabled="uploadBusy || putFinished" @change="onFileSelected"><small>单个文件最大 100 MiB</small></label>
        <div v-if="uploadFile" class="upload-file-summary"><ElIcon><Document /></ElIcon><div><strong>{{ uploadFile.name }}</strong><span>{{ formatSize(uploadFile.size) }}</span></div></div>
        <div v-if="uploadStage !== 'idle'" class="upload-status" :data-upload-stage="uploadStage">
          <div class="upload-stage-line"><strong>{{ stageLabel(uploadStage) }}</strong><span v-if="uploadSha256">SHA-256 已计算</span></div>
          <ElProgress :percentage="uploadProgress" :status="uploadStage === 'success' ? 'success' : uploadStage === 'error' ? 'exception' : undefined" :stroke-width="8" />
          <code v-if="uploadSha256" class="upload-hash">{{ uploadSha256 }}</code>
          <ElAlert v-if="uploadMessage" :type="uploadAlertType" :closable="false" show-icon :title="uploadMessage" />
        </div>
      </div>
      <template #footer><ElButton :disabled="uploadBusy" @click="closeUpload">{{ uploadStage === 'success' ? '关闭' : '取消' }}</ElButton><ElButton type="primary" :loading="uploadBusy" :disabled="!uploadFile" @click="startUpload">{{ uploadButtonLabel }}</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.cloud-workspace-page { min-width: 0; }
.cloud-back-link { display: inline-flex; align-items: center; gap: 6px; min-height: 32px; margin-bottom: 12px; color: var(--accent); font-size: 13px; font-weight: 500; }
.cloud-back-link:hover { color: var(--accent-hover); text-decoration: underline; text-underline-offset: 3px; }
.workspace-alert { margin-bottom: 12px; }
.quota-note { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin: -4px 0 12px; padding: 8px 12px; color: var(--muted); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; font-size: 13px; }
.cloud-workspace-metrics { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.workspace-tabs { display: flex; align-items: center; gap: 24px; min-height: 54px; padding: 0 20px; border-bottom: 1px solid var(--line); }
.workspace-tabs button { position: relative; align-self: stretch; min-width: 56px; padding: 0 2px; color: var(--muted); background: transparent; border: 0; cursor: pointer; font-weight: 500; }
.workspace-tabs button::after { content: ''; position: absolute; right: 0; bottom: -1px; left: 0; height: 2px; background: transparent; }
.workspace-tabs button.active { color: var(--accent); }
.workspace-tabs button.active::after { background: var(--accent); }
.workspace-panel { min-width: 0; padding: 16px 20px 20px; }
.cloud-breadcrumbs { display: flex; align-items: center; gap: 6px; min-height: 40px; margin-bottom: 12px; padding: 8px 12px; overflow-x: auto; color: var(--muted); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; }
.cloud-breadcrumbs button { flex: 0 0 auto; max-width: 320px; padding: 2px; overflow-wrap: anywhere; color: var(--accent); text-align: left; background: transparent; border: 0; cursor: pointer; font-size: 13px; }
.cloud-breadcrumbs button[aria-current='location'] { color: var(--ink); font-weight: 600; }
.cloud-toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
.cloud-toolbar .el-button { margin-left: 0; }
.cloud-search { flex: 1 1 220px; min-width: 180px; }
.cloud-select { width: 132px; height: 36px; padding: 0 30px 0 10px; color: var(--ink-secondary); background: var(--surface); border: 1px solid var(--line); border-radius: 6px; }
.cloud-select:hover { border-color: var(--line-strong); }
.cloud-select:focus-visible { border-color: var(--accent); outline: 2px solid var(--accent); outline-offset: 1px; }
.cloud-table-wrap { width: 100%; max-width: 100%; overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; scrollbar-color: #bdc5ce transparent; scrollbar-width: thin; }
.cloud-table { width: 100%; border-spacing: 0; border-collapse: separate; color: var(--ink-secondary); font-size: 13px; }
.cloud-file-table { min-width: 780px; }
.recycle-table { min-width: 760px; }
.cloud-table th { height: 44px; padding: 0 12px; color: #56616e; text-align: left; background: var(--surface-subtle); border-bottom: 1px solid var(--line); font-size: 12px; font-weight: 500; }
.cloud-table td { min-height: 52px; padding: 12px; border-bottom: 1px solid #e7eaee; vertical-align: middle; }
.cloud-table tbody tr:last-child td { border-bottom: 0; }
.cloud-table tbody tr:hover { background: #f6f7ff; }
.check-column { width: 44px; text-align: center !important; }
.check-column input { width: 16px; height: 16px; accent-color: var(--accent); cursor: pointer; }
.size-column { width: 110px; text-align: right !important; white-space: nowrap; }
.time-column { width: 178px; white-space: nowrap; }
.actions-column { width: 150px; text-align: right !important; }
.secondary-cell { color: var(--muted); }
.entry-name { display: flex; align-items: center; gap: 9px; min-width: 0; color: var(--ink); }
.entry-name > button { min-width: 0; padding: 0; overflow-wrap: anywhere; color: var(--ink); text-align: left; background: transparent; border: 0; cursor: pointer; font-weight: 500; }
.entry-name > button:hover { color: var(--accent); }
.entry-icon { flex: 0 0 auto; width: 19px; height: 19px; color: var(--info); font-size: 19px; }
.entry-icon.directory { color: var(--accent); }
.row-actions { display: inline-flex; align-items: center; gap: 4px; }
.row-actions .el-button { margin-left: 0; }
.path-text { font: 12px/1.6 var(--font-mono); overflow-wrap: anywhere; }
.load-more { display: flex; justify-content: center; margin-top: 16px; }
.pagination-note { margin: 12px 0 0; color: var(--muted); font-size: 12px; text-align: center; }
.recycle-actions { display: flex; justify-content: flex-end; margin-bottom: 12px; }
.cloud-activity-list { display: flex; flex-direction: column; margin: 0; padding: 0; list-style: none; }
.cloud-activity-list li { display: grid; grid-template-columns: 170px 120px 100px minmax(0, 1fr); align-items: center; gap: 12px; min-height: 52px; padding: 10px 0; border-bottom: 1px solid var(--line); }
.cloud-activity-list li:last-child { border-bottom: 0; }
.cloud-activity-list time { color: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums; }
.cloud-activity-list strong { font-size: 13px; font-weight: 500; }
.cloud-activity-list li > span:last-child { min-width: 0; overflow-wrap: anywhere; color: var(--ink-secondary); }
.file-details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px 24px; margin: 0; }
.file-details > div { min-width: 0; }
.file-details dt { margin-bottom: 5px; color: var(--muted); font-size: 12px; }
.file-details dd { margin: 0; color: var(--ink); line-height: 1.6; overflow-wrap: anywhere; }
.file-details code { font: 12px/1.7 var(--font-mono); word-break: break-all; }
.detail-wide { grid-column: 1 / -1; }
.dialog-field { display: block; margin-bottom: 8px; color: var(--ink-secondary); font-size: 13px; font-weight: 500; }
.dialog-alert { margin-top: 16px; }
.delete-folder-copy { color: var(--ink-secondary); line-height: 1.7; overflow-wrap: anywhere; }
.upload-form { display: grid; gap: 20px; }
.upload-target { display: block; padding: 10px 12px; overflow-wrap: anywhere; color: var(--ink-secondary); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; font: 12px/1.6 var(--font-mono); }
.file-picker { display: grid; gap: 10px; padding: 16px; background: var(--surface-subtle); border: 1px dashed var(--line-strong); border-radius: 8px; }
.file-picker > span { color: var(--ink); font-weight: 500; }
.file-picker input { width: 100%; min-height: 36px; color: var(--ink-secondary); }
.file-picker input::file-selector-button { min-height: 36px; margin-right: 12px; padding: 6px 12px; color: white; background: var(--accent); border: 1px solid var(--accent); border-radius: 6px; cursor: pointer; font: 500 13px var(--font-sans); }
.file-picker small { color: var(--muted); font-size: 12px; }
.upload-file-summary { display: flex; align-items: center; gap: 10px; min-width: 0; }
.upload-file-summary > .el-icon { flex: 0 0 auto; color: var(--accent); font-size: 22px; }
.upload-file-summary strong, .upload-file-summary span { display: block; overflow-wrap: anywhere; }
.upload-file-summary span { margin-top: 3px; color: var(--muted); font-size: 12px; }
.upload-status { display: grid; gap: 12px; }
.upload-stage-line { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.upload-stage-line span { color: var(--muted); font-size: 12px; }
.upload-hash { color: var(--muted); font: 12px/1.6 var(--font-mono); word-break: break-all; }
.workspace-initial-loading { padding: 20px; background: var(--surface); border: 1px solid var(--line); border-radius: 10px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
:global(.cloud-workspace-dialog) { display: flex; flex-direction: column; max-height: calc(100dvh - 48px); margin: 0; overflow: hidden; }
:global(.cloud-workspace-dialog .el-dialog__body) { min-height: 0; overflow-y: auto; }
:global(.cloud-workspace-dialog .el-dialog__footer) { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
:global(.cloud-workspace-dialog .el-dialog__footer .el-button) { margin-left: 0; }
@media (max-width: 1279px) {
  .cloud-workspace-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 767px) {
  .cloud-back-link { min-height: 44px; margin-bottom: 4px; }
  .cloud-workspace-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .cloud-workspace-metrics :deep(.metric-card) { padding: 14px; }
  .cloud-workspace-metrics :deep(.metric-card__value) { font-size: 20px; letter-spacing: -.02em; overflow-wrap: anywhere; }
  .cloud-workspace-metrics :deep(.metric-card__foot) { align-items: flex-start; min-height: 0; }
  .cloud-workspace-metrics :deep(.metric-card__trend) { white-space: normal; overflow-wrap: anywhere; }
  .workspace-tabs { gap: 12px; min-height: 52px; padding: 0 16px; }
  .workspace-tabs button { min-width: 64px; min-height: 52px; }
  .workspace-panel { padding: 12px 16px 16px; }
  .cloud-search { flex-basis: 100%; }
  .cloud-select { width: calc(50vw - 28px); min-width: 0; height: 44px; }
  .cloud-toolbar .el-button { min-height: 44px; flex: 1 1 auto; }
  .cloud-toolbar .el-button:last-child { flex: 0 0 44px; }
  .cloud-activity-list li { grid-template-columns: 1fr auto; gap: 6px 12px; padding: 14px 0; }
  .cloud-activity-list time { grid-column: 1 / -1; }
  .cloud-activity-list li > span:last-child { grid-column: 1 / -1; }
  .file-details { grid-template-columns: 1fr; }
  .detail-wide { grid-column: auto; }
  :global(.cloud-workspace-dialog) { max-height: calc(100dvh - 32px); }
  :global(.cloud-workspace-dialog .el-dialog__footer .el-button) { min-height: 44px; }
  .file-picker input::file-selector-button { min-height: 44px; }
}
@media (max-width: 359px) {
  .cloud-workspace-metrics { grid-template-columns: 1fr; }
}
</style>
