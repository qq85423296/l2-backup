<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ArrowDown, ArrowRight, Box, Document, Folder, FolderAdd, Headset, Loading, Picture, RefreshRight, VideoCamera } from '@element-plus/icons-vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  browseNodeSourceDirectories,
  browseStorageAccount,
  createStorageFolder,
  deleteStorageFolder,
  createStoragePreview,
  getStoragePreview,
  getStorageFolder,
  storageOperationError,
  type StorageBrowseEntry,
  type StorageFolderOperation,
  type StoragePreview,
} from '../services/storage'
import { statusLabel } from '../utils/status-label'

const props = withDefaults(defineProps<{
  mode: 'source' | 'storage'
  modelValue: string
  nodeId?: string
  accountId?: string
  roots?: string[]
  fixedRoot?: string
  initialPath?: string
  allowCreate?: boolean
  allowDelete?: boolean
  selectionEnabled?: boolean
}>(), {
  nodeId: '',
  accountId: '',
  roots: () => [],
  fixedRoot: '/L2云备份',
  initialPath: '',
  allowCreate: false,
  allowDelete: false,
  selectionEnabled: true,
})
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

interface BrowseContext {
  sequence: number
  mode: 'source' | 'storage'
  nodeId: string
  accountId: string
  fixedRoot: string
  root: string
}
interface ChildRequest extends BrowseContext {
  childSequence: number
  fullPath: string
  relative: string
}
interface ChildListing {
  entries: StorageBrowseEntry[]
  nextCursor: string | null
  truncated: boolean
  loading: boolean
  loadingMore: boolean
  pending: boolean
  error: string
}
type FolderOperationKind = 'CREATE' | 'DELETE'

const root = ref('')
const currentPath = ref('')
const basePath = ref('')
const entries = ref<StorageBrowseEntry[]>([])
const expandedPaths = ref<string[]>([])
const childrenByPath = ref<Record<string, ChildListing>>({})
const childSequences = new Map<string, number>()
const nextCursor = ref<string | null>(null)
const truncated = ref(false)
const loading = ref(false)
const loadingMore = ref(false)
const pending = ref(false)
const error = ref('')
const folderName = ref('')
const folderLoading = ref(false)
const folderError = ref('')
const folderOperation = ref<FolderOperationKind>('CREATE')
const previewVisible = ref(false)
const previewLoading = ref(false)
const previewName = ref('')
const previewError = ref('')
const previewResult = ref<StoragePreview | null>(null)
let previewSequence = 0
let requestSequence = 0
let childRequestSequence = 0
let browseTimer: number | undefined
let folderSequence = 0
let folderTimer: number | undefined
let folderAttempts = 0

const availableRoots = computed(() => props.mode === 'source' ? props.roots : [props.fixedRoot])
const currentRelative = computed(() => relativeFromRoot(currentPath.value))
const baseRelative = computed(() => relativeFromRoot(basePath.value))
const breadcrumbs = computed(() => {
  const parts = currentRelative.value ? currentRelative.value.split('/').filter(Boolean) : []
  const items: { label: string; path: string }[] = []
  let path = root.value
  parts.forEach((part) => {
    path = joinPath(path, part)
    items.push({ label: part, path })
  })
  return items
})
const canBrowse = computed(() => Boolean(root.value) && (props.mode === 'source' ? Boolean(props.nodeId) : Boolean(props.accountId)))
function sortEntries(items: StorageBrowseEntry[]) {
  return items.map((entry, index) => ({ entry, index })).sort((left, right) => {
    const leftDirectory = isDirectory(left.entry) ? 0 : 1
    const rightDirectory = isDirectory(right.entry) ? 0 : 1
    return leftDirectory - rightDirectory || left.entry.name.localeCompare(right.entry.name, 'zh-CN') || left.index - right.index
  }).map(item => item.entry)
}
const visibleTree = computed(() => {
  const rows: { entry: StorageBrowseEntry; depth: number; fullPath: string }[] = []
  function append(items: StorageBrowseEntry[], depth: number) {
    for (const entry of sortEntries(items)) {
      let fullPath = ''
      try { fullPath = normalizeEntryPath(entry) } catch { /* invalid paths are never expanded */ }
      rows.push({ entry, depth, fullPath })
      if (fullPath && isDirectory(entry) && expandedPaths.value.includes(fullPath)) {
        append(childrenByPath.value[fullPath]?.entries || [], depth + 1)
      }
    }
  }
  append(entries.value, 0)
  return rows
})

function isDirectory(entry: StorageBrowseEntry) {
  return ['directory', 'dir', 'folder'].includes(entry.type.toLowerCase())
}
function entryIcon(entry: StorageBrowseEntry) {
  if (isDirectory(entry)) return Folder
  const extension = entry.name.split('.').pop()?.toLowerCase() || ''
  if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'heic'].includes(extension)) return Picture
  if (['mp4', 'mkv', 'avi', 'mov', 'wmv', 'webm'].includes(extension)) return VideoCamera
  if (['mp3', 'wav', 'flac', 'aac', 'ogg'].includes(extension)) return Headset
  if (['zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'bz2', 'xz'].includes(extension)) return Box
  return Document
}
function formatSize(value: number | null) {
  if (value === null || !Number.isFinite(value)) return ''
  const units = ['B', 'KiB', 'MiB', 'GiB']
  let size = Math.max(0, value)
  let index = 0
  while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1 }
  return `${index ? size.toFixed(1) : size} ${units[index]}`
}
function isSelected(entry: StorageBrowseEntry) {
  try {
    const fullPath = normalizeEntryPath(entry)
    return props.modelValue === (props.mode === 'source' ? fullPath : relativeFromRoot(fullPath))
  } catch { return false }
}
function selectEntry(entry: StorageBrowseEntry) {
  if (!isDirectory(entry)) return
  try {
    const fullPath = normalizeEntryPath(entry)
    emit('update:modelValue', props.mode === 'source' ? fullPath : relativeFromRoot(fullPath))
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '目录路径无效'
  }
}

function joinPath(base: string, child: string) {
  return `${base.replace(/\/+$/, '')}/${child.replace(/^\/+/, '')}` || '/'
}
function relativeFromRoot(path: string) {
  if (!root.value || path === root.value) return ''
  const prefix = `${root.value.replace(/\/+$/, '')}/`
  if (path.startsWith(prefix)) return path.slice(prefix.length)
  return path.replace(/^\.\//, '').replace(/^\/+/, '')
}
function normalizeEntryPath(entry: StorageBrowseEntry) {
  const fullPath = entry.path.startsWith('/') ? entry.path : joinPath(root.value, entry.path)
  const prefix = `${root.value.replace(/\/+$/, '')}/`
  if (fullPath !== root.value && !fullPath.startsWith(prefix)) throw new Error(`服务端返回了授权根外目录：${entry.path}`)
  const relative = relativeFromRoot(fullPath)
  if (relative.split('/').includes('..')) throw new Error(`服务端返回了越界目录：${entry.path}`)
  return fullPath
}
function clearBrowseTimer() {
  if (browseTimer !== undefined) window.clearTimeout(browseTimer)
  browseTimer = undefined
}
function clearFolderTimer() {
  if (folderTimer !== undefined) window.clearTimeout(folderTimer)
  folderTimer = undefined
}
function captureBrowseContext(sequence = requestSequence): BrowseContext {
  return {
    sequence,
    mode: props.mode,
    nodeId: props.nodeId,
    accountId: props.accountId,
    fixedRoot: props.fixedRoot,
    root: root.value,
  }
}
function isCurrentBrowseContext(context: BrowseContext) {
  return context.sequence === requestSequence
    && context.mode === props.mode
    && context.nodeId === props.nodeId
    && context.accountId === props.accountId
    && context.fixedRoot === props.fixedRoot
    && context.root === root.value
}
function canBrowseContext(context: BrowseContext) {
  return Boolean(context.root) && (context.mode === 'source' ? Boolean(context.nodeId) : Boolean(context.accountId))
}
function invalidateChildren() {
  childRequestSequence += 1
  childSequences.clear()
  childrenByPath.value = {}
}
function cancelPreview() {
  previewSequence += 1
  previewVisible.value = false
  previewLoading.value = false
  previewError.value = ''
  previewResult.value = null
}
function reset(preferredRoot = '') {
  requestSequence += 1
  clearBrowseTimer()
  invalidateChildren()
  cancelPreview()
  folderSequence += 1
  clearFolderTimer()
  root.value = availableRoots.value.includes(preferredRoot) ? preferredRoot : availableRoots.value[0] || ''
  const initialPath = props.initialPath && (props.initialPath === root.value || props.initialPath.startsWith(`${root.value.replace(/\/+$/, '')}/`))
    ? props.initialPath : root.value
  currentPath.value = initialPath
  basePath.value = initialPath
  entries.value = []
  expandedPaths.value = []
  nextCursor.value = null
  truncated.value = false
  loading.value = false
  loadingMore.value = false
  pending.value = false
  error.value = ''
  folderName.value = ''
  folderLoading.value = false
  folderError.value = ''
  folderAttempts = 0
  const context = captureBrowseContext()
  if (canBrowseContext(context)) void loadDirectory(false, context, '', 0, '', relativeFromRoot(initialPath))
}
function changeRoot() {
  emit('update:modelValue', '')
  reset(root.value)
}
function selectCurrent() {
  if (!root.value) return
  emit('update:modelValue', props.mode === 'source' ? currentPath.value || root.value : currentRelative.value)
}
function navigate(path: string) {
  emit('update:modelValue', '')
  requestSequence += 1
  clearBrowseTimer()
  invalidateChildren()
  loading.value = false
  loadingMore.value = false
  pending.value = false
  currentPath.value = path
  basePath.value = path
  entries.value = []
  expandedPaths.value = []
  nextCursor.value = null
  truncated.value = false
  error.value = ''
  const context = captureBrowseContext()
  void loadDirectory(false, context, '', 0, '', relativeFromRoot(path))
}
function openEntry(entry: StorageBrowseEntry) {
  if (!isDirectory(entry)) return
  try {
    const fullPath = normalizeEntryPath(entry)
    if (expandedPaths.value.includes(fullPath)) {
      expandedPaths.value = expandedPaths.value.filter(item => item !== fullPath)
      return
    }
    expandedPaths.value = [...expandedPaths.value, fullPath]
    currentPath.value = fullPath
    if (!childrenByPath.value[fullPath]) void loadChildren(fullPath)
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '目录路径无效'
  }
}
function refresh() {
  if (!canBrowse.value) return
  requestSequence += 1
  clearBrowseTimer()
  invalidateChildren()
  loadingMore.value = false
  pending.value = false
  error.value = ''
  currentPath.value = basePath.value
  entries.value = []
  expandedPaths.value = []
  nextCursor.value = null
  truncated.value = false
  const context = captureBrowseContext()
  void loadDirectory(false, context, '', 0, '', baseRelative.value)
}
function loadMore() {
  if (loading.value || !nextCursor.value) return
  const cursor = nextCursor.value
  const context = captureBrowseContext()
  void loadDirectory(true, context, '', 0, cursor, baseRelative.value)
}
async function requestDirectory(context: BrowseContext, relative: string, browseId: string, cursor = '') {
  return context.mode === 'source'
    ? browseNodeSourceDirectories(context.nodeId, context.root, relative, cursor, browseId)
    : browseStorageAccount(context.accountId, relative, cursor, browseId)
}
function emptyChildListing(append: boolean, previous?: ChildListing): ChildListing {
  return {
    entries: append ? previous?.entries || [] : [],
    nextCursor: previous?.nextCursor ?? null,
    truncated: previous?.truncated ?? false,
    loading: true,
    loadingMore: append,
    pending: false,
    error: '',
  }
}
function updateChildListing(request: ChildRequest, update: (current: ChildListing) => ChildListing) {
  if (!isCurrentChildRequest(request)) return
  const current = childrenByPath.value[request.fullPath]
  if (!current) return
  childrenByPath.value = { ...childrenByPath.value, [request.fullPath]: update(current) }
}
function isCurrentChildRequest(request: ChildRequest) {
  return isCurrentBrowseContext(request) && childSequences.get(request.fullPath) === request.childSequence
}
async function loadChildren(fullPath: string, append = false) {
  const context = captureBrowseContext()
  if (!canBrowseContext(context)) return
  const previous = childrenByPath.value[fullPath]
  if (previous?.loading) return
  const childSequence = ++childRequestSequence
  childSequences.set(fullPath, childSequence)
  const request: ChildRequest = {
    ...context,
    childSequence,
    fullPath,
    relative: relativeFromRoot(fullPath),
  }
  childrenByPath.value = { ...childrenByPath.value, [fullPath]: emptyChildListing(append, previous) }
  const cursor = append ? previous?.nextCursor || '' : ''
  try {
    let browseId = ''
    let result = await requestDirectory(context, request.relative, browseId, cursor)
    for (let poll = 0; poll < 120 && ['PENDING', 'RUNNING'].includes(result.status.trim().toUpperCase()); poll += 1) {
      if (!isCurrentChildRequest(request)) return
      if (!result.browseId) throw new Error('子目录浏览返回未完成状态但缺少 browseId。')
      browseId = result.browseId
      updateChildListing(request, current => ({ ...current, pending: true }))
      await new Promise(resolve => window.setTimeout(resolve, 1000))
      if (!isCurrentChildRequest(request)) return
      result = await requestDirectory(context, request.relative, browseId, cursor)
    }
    if (!isCurrentChildRequest(request)) return
    const status = result.status.trim().toUpperCase()
    if (['PENDING', 'RUNNING'].includes(status)) throw new Error('子目录浏览等待超时，请重试；未将等待状态当作成功。')
    if (status !== 'SUCCEEDED') throw new Error(result.error || `子目录浏览未成功（${statusLabel(result.status)}）。`)
    childrenByPath.value = {
      ...childrenByPath.value,
      [fullPath]: {
        entries: append ? [...(childrenByPath.value[fullPath]?.entries || []), ...result.entries] : result.entries,
        nextCursor: result.nextCursor,
        truncated: result.truncated,
        loading: false,
        loadingMore: false,
        pending: false,
        error: result.error || '',
      },
    }
  } catch (cause) {
    updateChildListing(request, current => ({
      ...current,
      loading: false,
      loadingMore: false,
      pending: false,
      error: cause instanceof Error ? cause.message : '子目录浏览失败。',
    }))
  } finally {
    updateChildListing(request, current => ({ ...current, loading: false, loadingMore: false }))
  }
}
function loadMoreChildren(fullPath: string) {
  if (childrenByPath.value[fullPath]?.nextCursor) void loadChildren(fullPath, true)
}
function childStatusText(path: string, child: ChildListing) {
  if (child.error) return `${path}：${child.error}`
  if (child.pending) return `${path}：子目录命令已受理，正在使用同一 browseId 查询。`
  if (child.nextCursor) return `${path}：仍有未加载的子目录条目，请继续加载下一页。`
  if (child.truncated) return `${path}：服务端标记子目录结果已截断且没有下一页游标，当前列表不完整。`
  return ''
}
async function loadDirectory(append: boolean, context: BrowseContext, browseId: string, pollCount: number, cursor: string, relative: string) {
  if (!isCurrentBrowseContext(context) || !canBrowseContext(context)) return
  loading.value = true
  loadingMore.value = append
  try {
    const result = await requestDirectory(context, relative, browseId, cursor)
    if (!isCurrentBrowseContext(context)) return
    const status = result.status.trim().toUpperCase()
    pending.value = ['PENDING', 'RUNNING'].includes(status)
    if (['PENDING', 'RUNNING'].includes(status)) {
      if (!result.browseId) throw new Error('目录浏览返回未完成状态但缺少 browseId。')
      if (pollCount >= 120) throw new Error('目录浏览等待超时，请稍后刷新；未将等待状态当作成功。')
      clearBrowseTimer()
      browseTimer = window.setTimeout(() => {
        browseTimer = undefined
        void loadDirectory(append, context, result.browseId || '', pollCount + 1, cursor, relative)
      }, 1500)
      return
    }
    if (status === 'FAILED') throw new Error(result.error || '目录浏览失败。')
    if (status !== 'SUCCEEDED') throw new Error(result.error || `目录浏览未成功（${statusLabel(result.status)}）。`)
    entries.value = append ? [...entries.value, ...result.entries] : result.entries
    nextCursor.value = result.nextCursor
    truncated.value = result.truncated
    error.value = result.error || ''
  } catch (cause) {
    if (isCurrentBrowseContext(context)) {
      pending.value = false
      error.value = cause instanceof Error ? cause.message : '目录浏览失败。'
    }
  } finally {
    if (isCurrentBrowseContext(context)) {
      if (!pending.value) loading.value = false
      loadingMore.value = false
    }
  }
}

async function handleFolder(operation: StorageFolderOperation, sequence: number, accountId: string, kind: FolderOperationKind) {
  if (sequence !== folderSequence || accountId !== props.accountId) return
  const action = kind === 'DELETE' ? '删除' : '创建'
  if (['PENDING', 'RUNNING'].includes(operation.status)) {
    folderAttempts += 1
    if (folderAttempts > 120) {
      folderLoading.value = false
      folderError.value = `目录${action}等待超时，请刷新目录核查；未将未完成状态当作成功。`
      return
    }
    clearFolderTimer()
    folderTimer = window.setTimeout(() => {
      folderTimer = undefined
      void pollFolder(operation.folderId, sequence, accountId, kind)
    }, 1200)
    return
  }
  folderLoading.value = false
  if (operation.status !== 'SUCCEEDED') {
    folderError.value = storageOperationError(operation.error) || `目录${action}未完成（${statusLabel(operation.status)}）。`
    return
  }
  folderName.value = ''
  folderError.value = ''
  ElMessage.success(kind === 'DELETE' ? '存储空目录已由节点确认删除' : '存储目录已由节点确认创建')
  refresh()
}
async function pollFolder(folderId: string, sequence: number, accountId: string, kind: FolderOperationKind) {
  if (sequence !== folderSequence || accountId !== props.accountId) return
  try {
    const operation = await getStorageFolder(accountId, folderId)
    await handleFolder(operation, sequence, accountId, kind)
  } catch (cause) {
    if (sequence === folderSequence && accountId === props.accountId) {
      folderLoading.value = false
      folderError.value = cause instanceof Error ? cause.message : `读取目录${kind === 'DELETE' ? '删除' : '创建'}进度失败`
    }
  }
}
function canDeleteEntry(entry: StorageBrowseEntry) {
  if (props.mode !== 'storage' || !props.allowDelete || !isDirectory(entry)) return false
  try {
    const relative = relativeFromRoot(normalizeEntryPath(entry))
    return relative && relative !== 'yidongyunpan-backup-v1' && !relative.startsWith('yidongyunpan-backup-v1/')
  } catch { return false }
}
async function deleteFolderEntry(entry: StorageBrowseEntry) {
  if (!canDeleteEntry(entry) || folderLoading.value) return
  const accountId = props.accountId
  const browseSequence = requestSequence
  const fullPath = normalizeEntryPath(entry)
  const relative = relativeFromRoot(fullPath)
  const segments = relative.split('/')
  const name = segments.pop() || ''
  const parentPath = segments.join('/')
  try {
    await ElMessageBox.confirm(`仅允许删除空目录；“${relative}”将移入存储回收站，非空目录会被拒绝。`, '删除存储子目录', {
      confirmButtonText: '删除空目录', cancelButtonText: '取消', type: 'warning',
    })
  } catch { return }
  if (browseSequence !== requestSequence || accountId !== props.accountId) return
  folderSequence += 1
  clearFolderTimer()
  folderAttempts = 0
  folderOperation.value = 'DELETE'
  folderError.value = ''
  folderLoading.value = true
  const sequence = folderSequence
  try {
    const operation = await deleteStorageFolder(accountId, { parentPath, name })
    await handleFolder(operation, sequence, accountId, 'DELETE')
  } catch (cause) {
    if (sequence === folderSequence && accountId === props.accountId) {
      folderLoading.value = false
      folderError.value = cause instanceof Error ? cause.message : '创建目录删除请求失败'
    }
  }
}
async function previewFile(entry: StorageBrowseEntry) {
  if (props.mode !== 'storage' || isDirectory(entry) || previewLoading.value) return
  const accountId = props.accountId
  const sequence = ++previewSequence
  previewVisible.value = true
  previewLoading.value = true
  previewName.value = entry.name
  previewError.value = ''
  previewResult.value = null
  try {
    const relative = relativeFromRoot(normalizeEntryPath(entry))
    let preview = await createStoragePreview(accountId, relative)
    for (let attempt = 0; attempt < 120 && ['PENDING', 'RUNNING'].includes(preview.status); attempt += 1) {
      await new Promise(resolve => window.setTimeout(resolve, 1000))
      if (sequence !== previewSequence || accountId !== props.accountId) return
      preview = await getStoragePreview(accountId, preview.previewId)
    }
    if (sequence !== previewSequence || accountId !== props.accountId) return
    const status = preview.status.trim().toUpperCase()
    if (['PENDING', 'RUNNING'].includes(status)) throw new Error('文件预览轮询等待超时，请稍后重试；未将等待状态当作成功。')
    if (status === 'SUCCEEDED' && !preview.result) throw new Error('文件预览 API 协议错误：成功状态的响应缺少 result。')
    if (status !== 'SUCCEEDED') throw new Error(storageOperationError(preview.error) || `文件预览未成功（${statusLabel(preview.status)}）。`)
    previewResult.value = preview
  } catch (cause) {
    if (sequence === previewSequence && accountId === props.accountId) previewError.value = cause instanceof Error ? cause.message : '文件预览失败'
  } finally {
    if (sequence === previewSequence && accountId === props.accountId) previewLoading.value = false
  }
}
async function createFolder() {
  const name = folderName.value.trim()
  if (!props.accountId || folderLoading.value) return
  folderError.value = ''
  if (!name || name === '.' || name === '..' || /[/\\\0]/.test(name)) {
    folderError.value = '目录名称不能为空，且不能包含斜杠、反斜杠、NUL 或 ..。'
    return
  }
  const accountId = props.accountId
  const parentPath = currentRelative.value
  const sequence = ++folderSequence
  clearFolderTimer()
  folderAttempts = 0
  folderOperation.value = 'CREATE'
  folderLoading.value = true
  try {
    const operation = await createStorageFolder(accountId, { parentPath, name })
    await handleFolder(operation, sequence, accountId, 'CREATE')
  } catch (cause) {
    if (sequence === folderSequence && accountId === props.accountId) {
      folderLoading.value = false
      folderError.value = cause instanceof Error ? cause.message : '创建存储目录失败'
    }
  }
}

watch(
  () => [props.mode, props.nodeId, props.accountId, props.fixedRoot] as const,
  () => reset(),
  { immediate: true },
)
// Workspace refreshes may replace the roots array. If the selected root is still
// authorized, keep its current path and entries instead of resetting to the
// first root or re-fetching. Only an explicit refresh or navigation re-reads.
watch(
  () => props.roots,
  () => {
    if (!availableRoots.value.includes(root.value)) reset()
  },
  { deep: true },
)
onBeforeUnmount(() => {
  requestSequence += 1
  invalidateChildren()
  cancelPreview()
  folderSequence += 1
  clearBrowseTimer()
  clearFolderTimer()
})
</script>

<template>
  <div class="directory-picker">
    <div class="directory-toolbar">
      <strong class="directory-title">{{ mode === 'source' ? '授权根目录' : '存储根目录' }}</strong>
      <ElSelect v-if="mode === 'source'" v-model="root" aria-label="来源授权根目录" class="root-select" @change="changeRoot">
        <ElOption v-for="item in availableRoots" :key="item" :label="item" :value="item" />
      </ElSelect>
      <code v-else class="fixed-root">{{ root }}</code>
      <ElButton v-if="selectionEnabled" type="primary" plain :disabled="!canBrowse" @click="selectCurrent">选择当前目录</ElButton>
      <ElButton :icon="RefreshRight" :loading="loading && !loadingMore" :disabled="!canBrowse" @click="refresh">刷新目录</ElButton>
    </div>
    <nav aria-label="目录路径" class="directory-breadcrumbs">
      <span v-if="!breadcrumbs.length" class="breadcrumb-root">当前：授权根目录</span>
      <ol v-else>
        <li v-for="(item, index) in breadcrumbs" :key="item.path">
          <button type="button" :aria-current="index === breadcrumbs.length - 1 ? 'location' : undefined" @click="navigate(item.path)">{{ item.label }}</button>
          <span v-if="index < breadcrumbs.length - 1" aria-hidden="true">/</span>
        </li>
      </ol>
    </nav>
    <ElAlert v-if="error" :title="error" type="error" :closable="false" show-icon class="directory-status" />
    <div v-loading="loading && !loadingMore" element-loading-text="正在读取目录" class="directory-list" role="tree" aria-label="目录和文件">
      <template v-if="visibleTree.length">
        <div v-for="row in visibleTree" :key="row.fullPath || row.entry.path" class="tree-row" :class="{ selected: isSelected(row.entry) }" :style="{ paddingLeft: `${10 + row.depth * 20}px` }" role="treeitem" :aria-expanded="isDirectory(row.entry) ? expandedPaths.includes(row.fullPath) : undefined">
          <button v-if="isDirectory(row.entry)" type="button" class="tree-main" :aria-label="`${expandedPaths.includes(row.fullPath) ? '收起' : '展开'}目录 ${row.entry.name}`" @click="openEntry(row.entry)">
            <Loading v-if="childrenByPath[row.fullPath]?.loading && !childrenByPath[row.fullPath]?.loadingMore" class="tree-caret is-loading" aria-hidden="true" />
            <component :is="expandedPaths.includes(row.fullPath) ? ArrowDown : ArrowRight" v-else class="tree-caret" aria-hidden="true" />
            <component :is="entryIcon(row.entry)" class="tree-icon" aria-hidden="true" />
            <span class="tree-name">{{ row.entry.name }}</span>
          </button>
          <div v-else class="tree-main tree-file">
            <component :is="entryIcon(row.entry)" class="tree-icon" aria-hidden="true" />
            <span class="tree-name">{{ row.entry.name }}</span>
          </div>
          <span class="tree-size">{{ isDirectory(row.entry) ? '' : formatSize(row.entry.sizeBytes) }}</span>
          <div class="tree-actions">
            <ElButton v-if="selectionEnabled && isDirectory(row.entry)" size="small" type="primary" plain class="tree-select" @click.stop="selectEntry(row.entry)">选择</ElButton>
            <ElButton v-if="canDeleteEntry(row.entry)" size="small" type="danger" plain :loading="folderLoading && folderOperation === 'DELETE'" @click.stop="deleteFolderEntry(row.entry)">删除</ElButton>
            <ElButton v-else-if="mode === 'storage' && !isDirectory(row.entry)" size="small" plain @click.stop="previewFile(row.entry)">预览</ElButton>
          </div>
        </div>
      </template>
      <ElEmpty v-else-if="!loading" :description="error ? '未能读取目录' : '当前目录为空'" :image-size="56" />
    </div>
    <template v-for="path in expandedPaths" :key="`${path}:pagination`">
      <div v-if="childrenByPath[path] && childStatusText(path, childrenByPath[path])" class="child-pagination" :data-child-path="path">
        <span>{{ childStatusText(path, childrenByPath[path]) }}</span>
        <ElButton v-if="childrenByPath[path].nextCursor" size="small" :loading="childrenByPath[path].loadingMore" @click="loadMoreChildren(path)">加载子目录下一页</ElButton>
        <ElButton v-else-if="childrenByPath[path].error" size="small" @click="loadChildren(path)">重试子目录</ElButton>
      </div>
    </template>
    <div v-if="nextCursor" class="directory-more"><ElButton :loading="loadingMore" @click="loadMore">加载下一页</ElButton></div>
    <p v-if="nextCursor" class="directory-note">当前目录还有未加载条目；加载下一页前，列表不完整。</p>
    <p v-else-if="truncated" class="directory-note">服务端标记结果已截断且未提供下一页游标，当前列表不完整。</p>
    <template v-if="mode === 'storage' && allowCreate">
      <div class="folder-create">
        <label :for="`folder-name-${accountId}`">在当前目录新建文件夹</label>
        <div><ElInput :id="`folder-name-${accountId}`" v-model="folderName" maxlength="120" :disabled="folderLoading" placeholder="例如：订单库" @keyup.enter="createFolder" /><ElButton :icon="FolderAdd" :loading="folderLoading" :disabled="!folderName.trim()" @click="createFolder">新建目录</ElButton></div>
      </div>
      <ElAlert v-if="folderError" :title="folderError" type="error" :closable="false" show-icon class="directory-status" />
    </template>
    <p class="directory-note">{{ mode === 'source' ? '目录可进入或选择；文件仅展示类型和大小。点击面包屑可返回上级。' : selectionEnabled ? '目录可展开或选择；文件可在线预览。目录管理操作仅在对应入口开放。' : '只读目录预览；此处的浏览结果不会修改任务目标路径。' }}</p>
    <ElDialog v-model="previewVisible" :title="previewName" width="min(720px, 90vw)" append-to-body @close="cancelPreview">
      <div v-loading="previewLoading" class="file-preview">
        <ElAlert v-if="previewError" :title="previewError" type="error" :closable="false" show-icon />
        <template v-else-if="previewResult?.result">
          <img v-if="previewResult.result.dataUri" :src="previewResult.result.dataUri" :alt="previewResult.result.name" class="file-preview__image" />
          <pre v-else-if="previewResult.result.text !== undefined" class="file-preview__text">{{ previewResult.result.text }}</pre>
          <ElEmpty v-else description="该二进制文件暂不支持在线预览" :image-size="64" />
          <p class="file-preview__meta">{{ previewResult.result.mimeType }} · {{ formatSize(previewResult.result.sizeBytes) }}</p>
        </template>
      </div>
    </ElDialog>
  </div>
</template>

<style scoped>
.directory-picker { display: grid; gap: 12px; width: 100%; min-width: 0; }
.directory-toolbar { display: grid; grid-template-columns: auto minmax(0, 1fr) auto auto; align-items: center; gap: 12px; width: 100%; }
.directory-title { color: var(--ink); font-size: 14px; font-weight: 600; white-space: nowrap; }
.root-select { width: 100%; min-width: 0; }
.directory-toolbar > .el-button { margin-left: 0; white-space: nowrap; }
.fixed-root { font: 12px/1.6 var(--font-mono); overflow-wrap: anywhere; }
.directory-breadcrumbs { display: flex; align-items: center; width: 100%; height: 40px; min-height: 40px; max-width: 100%; overflow-x: auto; overflow-y: hidden; padding: 8px 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; box-sizing: border-box; }
.breadcrumb-root { color: var(--ink-secondary); font-size: 13px; }
.directory-breadcrumbs ol { display: flex; align-items: center; gap: 4px; min-width: max-content; margin: 0; padding: 0; list-style: none; }
.directory-breadcrumbs li { display: flex; align-items: center; gap: 4px; }
.directory-breadcrumbs button { padding: 2px; color: var(--accent); background: transparent; border: 0; cursor: pointer; overflow-wrap: anywhere; text-align: left; font-size: 13px; line-height: 20px; }
.directory-breadcrumbs button[aria-current='location'] { color: var(--ink); font-weight: 600; }
.directory-list { width: 100%; height: 320px; overflow: auto; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); box-sizing: border-box; }
.tree-row { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; align-items: center; gap: 10px; min-height: 44px; padding: 5px 10px; border-bottom: 1px solid var(--line); }
.tree-row:last-child { border-bottom: 0; }
.tree-row.selected { background: var(--accent-soft); }
.tree-main { display: flex; align-items: center; gap: 8px; min-width: 0; padding: 4px 0; color: var(--ink); text-align: left; background: transparent; border: 0; cursor: pointer; }
.tree-main.tree-file { cursor: default; }
.tree-main:hover, .tree-main:focus-visible { color: var(--accent); outline: none; }
.tree-icon { flex: 0 0 auto; width: 18px; height: 18px; color: var(--accent); }
.tree-caret { flex: 0 0 auto; width: 12px; height: 12px; color: var(--muted); }
.tree-caret.is-loading { animation: tree-spin 1s linear infinite; }
@keyframes tree-spin { to { transform: rotate(360deg); } }
.tree-name { min-width: 0; overflow-wrap: anywhere; font-size: 13px; line-height: 1.5; }
.tree-size { color: var(--muted); font: 12px var(--font-mono); white-space: nowrap; }
.tree-select { flex: 0 0 auto; width: 52px; min-width: 52px; }
.tree-actions { display: flex; align-items: center; justify-content: flex-end; gap: 6px; min-width: 52px; }
.tree-actions .el-button + .el-button { margin-left: 0; }
.file-preview { min-height: 160px; }
.file-preview__image { display: block; max-width: 100%; max-height: 420px; margin: 0 auto; object-fit: contain; }
.file-preview__text { max-height: 420px; overflow: auto; margin: 0; padding: 12px; color: var(--ink); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 6px; white-space: pre-wrap; overflow-wrap: anywhere; }
.file-preview__meta { margin: 12px 0 0; color: var(--muted); font-size: 12px; }
.directory-more { text-align: center; }
.child-pagination { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; color: var(--warning); background: var(--surface-subtle); border-top: 1px solid var(--line); font-size: 12px; line-height: 1.6; }
.child-pagination span { min-width: 0; overflow-wrap: anywhere; }
.child-pagination .el-button { flex: 0 0 auto; }
.directory-note { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.6; }
.directory-status { margin: 0; }
.folder-create label { display: block; margin-bottom: 8px; font-size: 13px; font-weight: 500; }
.folder-create > div { display: flex; gap: 8px; }
@media (max-width: 767px) {
  .directory-toolbar { grid-template-columns: auto minmax(0, 1fr); gap: 8px; }
  .directory-title { grid-column: 1; grid-row: 1; }
  .root-select, .fixed-root { grid-column: 2; grid-row: 1; }
  .directory-toolbar > .el-button:nth-last-child(2) { grid-column: 1; grid-row: 2; }
  .directory-toolbar > .el-button:last-child { grid-column: 2; grid-row: 2; justify-self: start; }
  .tree-row { grid-template-columns: minmax(0, 1fr) auto; gap: 6px; }
  .tree-size { display: none; }
  .tree-select, .directory-toolbar .el-button { min-height: 40px; }
  .folder-create > div { flex-direction: column; }
}
@media (prefers-reduced-motion: reduce) {
  .tree-caret.is-loading { animation: none; }
}
</style>
