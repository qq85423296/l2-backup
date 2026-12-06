<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { ArrowLeft, Document, Download, Folder, Lock, RefreshRight, View, Warning } from '@element-plus/icons-vue'
import BaseDrawer from './BaseDrawer.vue'
import StatusTag from './StatusTag.vue'
import { useMediaQuery } from '../composables/useMediaQuery'
import type { StorageAccount } from '../stores/workspace'
import { resolveAccountProviderUi, ensureProviderCatalog, providerCatalogCache, type ResolvedProviderUi } from '../services/provider-catalog'
import { browseStorageAccount, createStorageDownload, createStoragePreview, getStorageDownload, getStoragePreview, storageOperationError, type StorageBrowseEntry, type StorageDownload, type StoragePreview } from '../services/storage'
import { statusLabel } from '../utils/status-label'

const visible = defineModel<boolean>({ default: false })
const props = defineProps<{ account: StorageAccount | null }>()
const isMobile = useMediaQuery('(max-width: 767px)')

const entries = ref<StorageBrowseEntry[]>([])
const currentPath = ref('')
const pathHistory = ref<string[]>([])
const nextCursor = ref<string | null>(null)
const truncated = ref(false)
const loading = ref(false)
const loadingMore = ref(false)
const browseError = ref('')
const responseProvider = ref('')
const responseStatus = ref('')
const currentDownload = ref<StorageDownload | null>(null)
const downloadError = ref('')
const downloadingPath = ref('')
let downloadSequence = 0
let requestSequence = 0

/** 当前账号的 Provider 行为（由类型元数据推导，随账号切换刷新）。 */
const providerUi = ref<ResolvedProviderUi | null>(null)
const canDownloadToNode = computed(() => providerUi.value?.nodeStagingDownload === true)

async function loadProviderUi(account: StorageAccount | null) {
  if (!account) {
    providerUi.value = null
    return
  }
  providerUi.value = resolveAccountProviderUi({
    provider: account.provider,
    providerName: account.providerName,
  }, providerCatalogCache())
  if (providerUi.value.meta) return
  // 账号 DTO 未内嵌元数据时读取一次目录快照补齐。
  try {
    const catalog = await ensureProviderCatalog()
    providerUi.value = resolveAccountProviderUi({
      provider: account.provider,
      providerName: account.providerName,
    }, catalog)
  } catch {
    // 目录暂不可用时保留通用默认值，下载入口按能力缺失处理。
  }
}

const currentLocation = computed(() => currentPath.value || props.account?.root || '/')
const hasIncompleteListing = computed(() => truncated.value && !nextCursor.value)
const previewVisible = ref(false)
const currentPreview = ref<StoragePreview | null>(null)
const previewEntry = ref<StorageBrowseEntry | null>(null)
const previewError = ref('')
const previewLoading = ref(false)
const previewingPath = ref('')
let previewSequence = 0
let previewTimer: number | undefined
let previewAttempts = 0

const previewResult = computed(() => currentPreview.value?.status === 'SUCCEEDED' ? currentPreview.value.result ?? null : null)
const previewPending = computed(() => ['PENDING', 'RUNNING'].includes(currentPreview.value?.status || ''))
const previewStatusText = computed(() => {
  const status = currentPreview.value?.status
  if (!status) return previewLoading.value ? '正在创建预览' : '等待预览'
  return ({
    PENDING: '等待节点预览',
    RUNNING: '节点正在预览',
    SUCCEEDED: '预览成功',
    FAILED: '预览失败',
    EXPIRED: '预览已过期',
    UNKNOWN: '预览结果未知',
  } as Record<string, string>)[status] || statusLabel(status)
})
const previewText = computed(() => {
  const result = previewResult.value
  if (!result || result.kind !== 'text') return ''
  const text = result.text ?? ''
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return text
  }
})
const previewImageDataUri = computed(() => {
  const value = previewResult.value?.dataUri || ''
  // Never bind arbitrary URLs or active SVG/HTML content to an image element.
  return /^data:image\/(?:png|jpeg|jpg|gif|webp);base64,[a-z0-9+/=\r\n]+$/i.test(value) ? value : ''
})

function isDirectory(entry: StorageBrowseEntry) {
  return ['directory', 'dir', 'folder'].includes(entry.type.toLowerCase())
}
function shouldRecheckDownload(path: string) {
  const current = currentDownload.value
  return current?.path === path && ['PENDING', 'UNKNOWN'].includes(current.status)
}

function formatBytes(value: number | null, directory: boolean) {
  if (directory) return '—'
  if (value === null) return '未知'
  if (value < 1024) return `${value} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB']
  let size = value
  let unit = 'B'
  for (const nextUnit of units) {
    if (size < 1024) break
    size /= 1024
    unit = nextUnit
  }
  return `${size >= 100 ? size.toFixed(0) : size >= 10 ? size.toFixed(1) : size.toFixed(2)} ${unit}`
}

function formatTime(value: string | null) {
  if (!value) return '未知'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', { hour12: false })
}

function resetDirectory() {
  entries.value = []
  currentPath.value = ''
  pathHistory.value = []
  nextCursor.value = null
  truncated.value = false
  browseError.value = ''
  responseProvider.value = ''
  responseStatus.value = ''
  loading.value = false
  loadingMore.value = false
}

async function loadDirectory(append = false) {
  const account = props.account
  if (!account || loading.value) return
  if (append && !nextCursor.value) return
  const sequence = ++requestSequence
  const path = currentPath.value
  const cursor = append ? nextCursor.value ?? '' : ''
  loading.value = true
  loadingMore.value = append
  browseError.value = ''
  try {
    let browseId = ''
    let pollCount = 0
    while (true) {
      const result = await browseStorageAccount(account.id, path, cursor, browseId)
      if (sequence !== requestSequence) return
      responseProvider.value = result.provider
      responseStatus.value = result.status
      const status = result.status.trim().toUpperCase()

      if (status === 'PENDING') {
        if (!result.browseId) throw new Error('目录浏览返回等待处理状态但缺少 browseId，无法核查最终结果。')
        browseId = result.browseId
        pollCount += 1
        if (pollCount > 120) throw new Error('目录浏览轮询超过 60 秒仍未收到终态；未将等待处理当作成功，请稍后重试。')
        await new Promise<void>((resolve) => window.setTimeout(resolve, 500))
        if (sequence !== requestSequence) return
        continue
      }

      entries.value = append ? [...entries.value, ...result.entries] : result.entries
      nextCursor.value = result.nextCursor
      truncated.value = result.truncated
      if (status === 'FAILED') {
        browseError.value = `目录浏览失败：${result.error || '服务端未提供错误详情。'}`
      } else if (status !== 'SUCCEEDED') {
        browseError.value = `目录浏览未成功：${result.error || '后端能力可能尚未验收，请核对服务端状态。'}`
      } else if (result.error) {
        browseError.value = `服务端返回目录错误：${result.error}`
      }
      return
    }
  } catch (error) {
    if (sequence === requestSequence) browseError.value = error instanceof Error ? error.message : '真实目录浏览失败。'
  } finally {
    if (sequence === requestSequence) {
      loading.value = false
      loadingMore.value = false
    }
  }
}

function openDirectory(entry: StorageBrowseEntry) {
  if (!isDirectory(entry) || loading.value) return
  pathHistory.value.push(currentPath.value)
  currentPath.value = entry.path
  entries.value = []
  nextCursor.value = null
  truncated.value = false
  browseError.value = ''
  void loadDirectory()
}

function goBack() {
  if (!pathHistory.value.length || loading.value) return
  currentPath.value = pathHistory.value.pop() ?? ''
  entries.value = []
  nextCursor.value = null
  truncated.value = false
  browseError.value = ''
  void loadDirectory()
}

async function recheckDownload() {
  const account = props.account
  const previous = currentDownload.value
  if (!account || !previous || downloadingPath.value) return
  const sequence = ++downloadSequence
  downloadingPath.value = previous.path
  downloadError.value = ''
  try {
    const current = await getStorageDownload(account.id, previous.downloadId)
    if (sequence !== downloadSequence) return
    currentDownload.value = current
    if (current.status === 'PENDING') downloadError.value = '原下载仍在等待节点回执；请稍后继续核查同一 downloadId，不会新建下载。'
    if (current.status === 'UNKNOWN') downloadError.value = '原下载结果未知，请核查 Agent 暂存区；不会重新下载或覆盖现有文件。'
    if (current.status === 'FAILED') downloadError.value = typeof current.error === 'string' ? current.error : current.error?.message || '原下载失败。'
  } catch (error) {
    if (sequence === downloadSequence) downloadError.value = error instanceof Error ? error.message : '核查原下载失败。'
  } finally {
    if (sequence === downloadSequence) downloadingPath.value = ''
  }
}
async function downloadEntry(entry: StorageBrowseEntry) {
  const account = props.account
  if (!account || !canDownloadToNode.value || isDirectory(entry) || downloadingPath.value) return
  if (currentDownload.value?.path === entry.path && ['PENDING', 'UNKNOWN', 'SUCCEEDED'].includes(currentDownload.value.status)) {
    await recheckDownload()
    return
  }
  const sequence = ++downloadSequence
  downloadingPath.value = entry.path
  downloadError.value = ''
  currentDownload.value = null
  try {
    let current = await createStorageDownload(account.id, entry.path)
    for (let attempt = 0; attempt < 120 && current.status === 'PENDING'; attempt += 1) {
      await new Promise<void>(resolve => window.setTimeout(resolve, 500))
      if (sequence !== downloadSequence) return
      current = await getStorageDownload(account.id, current.downloadId)
    }
    if (sequence !== downloadSequence) return
    currentDownload.value = current
    if (current.status === 'PENDING') downloadError.value = `原下载 ${current.downloadId} 仍在等待节点回执；后续只会核查该记录，不会盲目新建。`
    if (current.status === 'UNKNOWN') downloadError.value = `原下载 ${current.downloadId} 结果未知，请核查 Agent 暂存区；不会重新下载或覆盖。`
    if (current.status === 'FAILED') downloadError.value = typeof current.error === 'string' ? current.error : current.error?.message || '下载未成功。'
  } catch (error) {
    if (sequence === downloadSequence) downloadError.value = error instanceof Error ? error.message : '创建密文下载失败。'
  } finally {
    if (sequence === downloadSequence) downloadingPath.value = ''
  }
}

function clearPreviewTimer() {
  if (previewTimer !== undefined) window.clearTimeout(previewTimer)
  previewTimer = undefined
}
function closePreview() {
  previewSequence += 1
  clearPreviewTimer()
  previewVisible.value = false
  previewLoading.value = false
  previewingPath.value = ''
}
function schedulePreviewPoll(accountId: string, previewId: string, sequence: number) {
  clearPreviewTimer()
  if (previewAttempts >= 120) {
    previewError.value = `预览 ${previewId} 等待超时；等待处理未被视为成功，可稍后使用同一记录重新检查。`
    previewingPath.value = ''
    return
  }
  previewTimer = window.setTimeout(() => {
    previewTimer = undefined
    void pollPreview(accountId, previewId, sequence)
  }, 1500)
}
function handlePreviewResult(preview: StoragePreview, accountId: string, sequence: number) {
  if (sequence !== previewSequence) return
  currentPreview.value = preview
  previewError.value = ''
  if (['PENDING', 'RUNNING'].includes(preview.status)) {
    previewAttempts += 1
    schedulePreviewPoll(accountId, preview.previewId, sequence)
    return
  }
  previewingPath.value = ''
  if (preview.status === 'SUCCEEDED') {
    if (!preview.result) previewError.value = '预览已结束但服务端未返回 result，未将空结果当作可展示内容。'
    return
  }
  const fallback = preview.status === 'EXPIRED'
    ? '预览记录已过期，请重新发起预览。'
    : preview.status === 'UNKNOWN'
      ? '预览结果未知，请核查节点状态后重试。'
      : '文件预览失败。'
  previewError.value = storageOperationError(preview.error) || fallback
}
async function pollPreview(accountId: string, previewId: string, sequence: number) {
  if (sequence !== previewSequence || !previewVisible.value || previewLoading.value) return
  previewLoading.value = true
  try {
    const preview = await getStoragePreview(accountId, previewId)
    if (sequence !== previewSequence) return
    handlePreviewResult(preview, accountId, sequence)
  } catch (error) {
    if (sequence === previewSequence) {
      previewError.value = error instanceof Error ? error.message : '读取文件预览失败。'
      previewingPath.value = ''
    }
  } finally {
    if (sequence === previewSequence) previewLoading.value = false
  }
}
async function previewFile(entry: StorageBrowseEntry) {
  const account = props.account
  if (!account || isDirectory(entry) || previewingPath.value) return
  const sequence = ++previewSequence
  clearPreviewTimer()
  previewAttempts = 0
  previewEntry.value = entry
  currentPreview.value = null
  previewError.value = ''
  previewVisible.value = true
  previewingPath.value = entry.path
  previewLoading.value = true
  try {
    const preview = await createStoragePreview(account.id, entry.path)
    if (sequence !== previewSequence) return
    handlePreviewResult(preview, account.id, sequence)
  } catch (error) {
    if (sequence === previewSequence) {
      previewError.value = error instanceof Error ? error.message : '创建文件预览失败。'
      previewingPath.value = ''
    }
  } finally {
    if (sequence === previewSequence) previewLoading.value = false
  }
}
function retryPreview() {
  const account = props.account
  const entry = previewEntry.value
  const current = currentPreview.value
  if (!account || !entry || previewLoading.value || previewingPath.value) return
  if (current && ['PENDING', 'RUNNING'].includes(current.status) && previewError.value) {
    const sequence = ++previewSequence
    clearPreviewTimer()
    previewError.value = ''
    previewingPath.value = entry.path
    void pollPreview(account.id, current.previewId, sequence)
    return
  }
  void previewFile(entry)
}

watch(() => [visible.value, props.account?.id] as const, ([open, accountId]) => {
  requestSequence += 1
  downloadSequence += 1
  closePreview()
  currentDownload.value = null
  downloadError.value = ''
  downloadingPath.value = ''
  if (!open || !accountId) {
    loading.value = false
    loadingMore.value = false
    providerUi.value = null
    return
  }
  void loadProviderUi(props.account)
  resetDirectory()
  void loadDirectory()
}, { immediate: true })

onBeforeUnmount(() => {
  requestSequence += 1
  downloadSequence += 1
  previewSequence += 1
  clearPreviewTimer()
})
</script>

<template>
  <BaseDrawer v-model="visible" :title="props.account ? `${props.account.name} · 目录浏览` : '目录浏览'" subtitle="查看目录元数据；密文下载到节点独立暂存区" :width="isMobile ? '100%' : '880px'">
    <template v-if="props.account">
      <ElAlert type="info" :closable="false" show-icon :title="canDownloadToNode ? '目录为只读元数据。可请求服务端预览文本、图片或对象信息；支持下载到节点的对象会下载到节点独立暂存区，控制面不转发下载文件字节。' : '目录为只读元数据。可请求服务端预览文本、图片或对象信息；当前存储类型未提供节点暂存下载能力。'" class="browser-alert" />
      <ElAlert v-if="currentDownload?.status === 'SUCCEEDED'" type="success" :closable="false" show-icon title="加密备份文件已保存到节点暂存区" class="browser-alert">
        <template #default>
          <p>文件：{{ currentDownload.name }} · 大小：{{ formatBytes(currentDownload.sizeBytes ?? null, false) }}</p>
          <p>位置：节点恢复暂存根 / {{ currentDownload.targetPath }}</p>
          <p class="download-hash">SHA-256：{{ currentDownload.sha256 }}</p>
        </template>
      </ElAlert>
      <ElAlert v-if="downloadError" type="error" :closable="false" show-icon :title="downloadError" class="browser-alert" />
      <ElAlert v-if="browseError" type="error" :closable="false" show-icon :title="browseError" class="browser-alert">
        <template #default><ElButton text type="primary" :loading="loading" @click="loadDirectory(false)">重试当前目录</ElButton></template>
      </ElAlert>
      <ElAlert v-else-if="responseStatus.toUpperCase() === 'PENDING'" type="info" :closable="false" show-icon title="目录任务已受理，正在使用 browseId 轮询真实结果；等待处理不会显示为成功。" class="browser-alert" />

      <div class="browser-summary">
        <div><span>Provider</span><strong>{{ responseProvider || props.account.provider }}</strong></div>
        <div><span>后端状态</span><StatusTag :status="responseStatus || '等待响应'" :type="browseError ? 'warning' : responseStatus === 'SUCCEEDED' ? 'success' : 'info'" /></div>
        <div><span>账号根目录</span><code>{{ props.account.root }}</code></div>
      </div>

      <div class="browser-toolbar">
        <ElButton :icon="ArrowLeft" :disabled="!pathHistory.length || loading" @click="goBack">返回上级</ElButton>
        <ElButton :icon="RefreshRight" :loading="loading && !loadingMore" @click="loadDirectory(false)">刷新</ElButton>
        <span v-if="pathHistory.length" class="directory-depth">已返回可回到根目录 · 当前层级 {{ pathHistory.length + 1 }}</span>
      </div>
      <div class="current-path"><span>当前目录</span><code>{{ currentLocation }}</code></div>

      <ElTable v-loading="loading && !loadingMore" :data="entries" row-key="path" class="browser-table">
        <ElTableColumn label="名称" min-width="280">
          <template #default="{ row }">
            <button v-if="isDirectory(row)" class="entry-name entry-link" type="button" @click="openDirectory(row)"><ElIcon><Folder /></ElIcon><span>{{ row.name }}</span></button>
            <span v-else class="entry-name"><ElIcon><Document /></ElIcon><span>{{ row.name }}</span></span>
          </template>
        </ElTableColumn>
        <ElTableColumn label="类型" width="105"><template #default="{ row }">{{ isDirectory(row) ? '目录' : row.type }}</template></ElTableColumn>
        <ElTableColumn label="文件大小" width="130" align="right"><template #default="{ row }">{{ formatBytes(row.sizeBytes, isDirectory(row)) }}</template></ElTableColumn>
        <ElTableColumn label="修改时间" min-width="180"><template #default="{ row }">{{ formatTime(row.modifiedAt) }}</template></ElTableColumn>
        <ElTableColumn label="操作" :width="canDownloadToNode ? 250 : 110" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }">
            <template v-if="!isDirectory(row)">
              <ElButton text type="primary" :icon="View" :loading="previewingPath === row.path" :disabled="Boolean(previewingPath)" @click="previewFile(row)">预览</ElButton>
              <ElButton v-if="canDownloadToNode" text type="primary" :icon="Download" :loading="downloadingPath === row.path" :disabled="Boolean(downloadingPath)" @click="downloadEntry(row)">{{ shouldRecheckDownload(row.path) ? '核查原下载' : '下载到节点' }}</ElButton>
            </template>
          </template>
        </ElTableColumn>
        <template #empty><ElEmpty :description="browseError ? '未能读取目录内容' : '当前目录为空或没有可见目录项'" :image-size="72" /></template>
      </ElTable>

      <div v-if="nextCursor && !browseError" class="load-more"><ElButton :loading="loadingMore" @click="loadDirectory(true)">加载下一页</ElButton><span>服务端仍有后续目录项</span></div>
      <ElAlert v-if="hasIncompleteListing" type="warning" :closable="false" show-icon title="结果已截断且服务端未提供下一页游标，当前列表不能视为完整目录。" class="browser-alert" />
      <div class="browser-footnote"><ElIcon><Warning /></ElIcon><span>{{ browseError ? '当前内容不能作为完整或成功的目录证据。' : truncated ? '服务端标记本目录结果已截断。' : '当前页由服务端真实返回。' }} 目录可进入；文件预览是否可用以 Provider 回执为准，加密备份对象可下载到节点。</span></div>
      <div class="privacy-note"><ElIcon><Lock /></ElIcon><span>目录浏览只接收元数据；选择预览时仅接收服务端返回的文本或受限 data URI，不执行 HTML、不访问外部图片 URL。主密钥与长期云盘凭据不会进入此页面。</span></div>
    </template>
  </BaseDrawer>

  <ElDialog v-model="previewVisible" :title="previewEntry ? `预览 · ${previewEntry.name}` : '文件预览'" :width="isMobile ? '94%' : '720px'" top="5vh" append-to-body class="storage-preview-dialog" @close="closePreview">
    <div v-if="previewEntry" class="preview-panel">
      <div class="preview-heading"><div><strong>{{ previewEntry.name }}</strong><code>{{ previewEntry.path }}</code></div><StatusTag :status="previewStatusText" :type="currentPreview?.status === 'SUCCEEDED' ? 'success' : previewError ? 'danger' : 'info'" /></div>
      <ElSkeleton v-if="previewLoading && !currentPreview" :rows="5" animated />
      <ElAlert v-if="previewPending && !previewError" type="info" :closable="false" show-icon title="预览任务已受理，正在使用同一 previewId 轮询；未完成状态不会显示为成功。" />
      <ElAlert v-if="previewError" type="error" :closable="false" show-icon :title="previewError" />
      <template v-if="previewResult">
        <dl class="description-grid preview-metadata">
          <div class="description-item"><dt>名称</dt><dd>{{ previewResult.name }}</dd></div>
          <div class="description-item"><dt>大小</dt><dd>{{ formatBytes(previewResult.sizeBytes, false) }}</dd></div>
          <div class="description-item"><dt>MIME</dt><dd><code>{{ previewResult.mimeType || '未提供' }}</code></dd></div>
          <div class="description-item preview-hash"><dt>SHA-256</dt><dd><code>{{ previewResult.sha256 || '未提供' }}</code></dd></div>
        </dl>
        <pre v-if="previewResult.kind === 'text'" class="preview-text" tabindex="0">{{ previewText || '（空文本文件）' }}</pre>
        <template v-else-if="previewResult.kind === 'image'">
          <img v-if="previewImageDataUri" class="preview-image" :src="previewImageDataUri" :alt="previewResult.name">
          <ElAlert v-else type="warning" :closable="false" show-icon title="服务端未返回受支持的图片 data URI；为避免任意外部请求或主动内容，未渲染该图片。" />
        </template>
        <ElAlert v-else-if="previewResult.kind === 'binary'" type="info" :closable="false" show-icon title="加密备份对象不解密预览，可下载到节点" />
        <ElAlert v-else type="info" :closable="false" show-icon title="该对象仅提供元数据，不支持浏览器内容预览。" />
      </template>
      <ElEmpty v-else-if="!previewLoading && !previewError && !previewPending" description="服务端未返回可展示的预览内容" :image-size="64" />
    </div>
    <template #footer>
      <ElButton @click="closePreview">关闭</ElButton>
      <ElButton v-if="previewEntry && !previewLoading && !previewingPath" type="primary" @click="retryPreview">{{ currentPreview && previewPending ? '重新检查预览' : '重新预览' }}</ElButton>
    </template>
  </ElDialog>
</template>

<style scoped>
.browser-alert { margin-bottom: 14px; }
.browser-summary { display: grid; grid-template-columns: minmax(120px, .8fr) minmax(130px, .8fr) minmax(220px, 1.4fr); gap: 10px; margin: 18px 0; }
.browser-summary > div { display: flex; flex-direction: column; align-items: flex-start; gap: 7px; min-width: 0; padding: 12px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 7px; }
.browser-summary span, .current-path span { color: var(--muted); font-size: 12px; }
.browser-summary code, .current-path code { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.browser-toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.directory-depth { color: var(--muted); font-size: 12px; }
.current-path { display: grid; gap: 6px; margin: 14px 0; padding: 10px 12px; border-left: 3px solid var(--accent); background: var(--surface-subtle); }
.browser-table { margin-bottom: 14px; }
.download-hash { font-family: var(--font-mono); font-size: 12px; overflow-wrap: anywhere; }
.entry-name { display: inline-flex; align-items: center; gap: 8px; min-width: 0; color: var(--ink); }
.entry-name span { overflow-wrap: anywhere; }
.entry-link { padding: 0; border: 0; background: transparent; cursor: pointer; text-align: left; }
.entry-link:hover { color: var(--accent); }
.load-more { display: flex; align-items: center; justify-content: center; gap: 12px; margin: 16px 0; }
.load-more span { color: var(--muted); font-size: 12px; }
.browser-footnote, .privacy-note { display: flex; align-items: flex-start; gap: 8px; margin-top: 12px; color: var(--ink-secondary); font-size: 12px; line-height: 1.6; }
.browser-footnote .el-icon, .privacy-note .el-icon { margin-top: 3px; flex: 0 0 auto; }
.preview-panel { display: grid; gap: 16px; }
.preview-heading { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.preview-heading > div { min-width: 0; }
.preview-heading strong, .preview-heading code { display: block; overflow-wrap: anywhere; }
.preview-heading code { margin-top: 5px; color: var(--muted); font: 11px/1.5 var(--font-mono); }
.preview-metadata { margin: 0; }
.preview-metadata code { font: 12px/1.6 var(--font-mono); overflow-wrap: anywhere; }
.preview-hash { grid-column: 1 / -1; }
.preview-hash code { word-break: break-all; }
.preview-text { max-height: 48vh; margin: 0; padding: 14px; overflow: auto; color: var(--ink-secondary); background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 7px; font: 12px/1.7 var(--font-mono); white-space: pre-wrap; overflow-wrap: anywhere; }
.preview-image { display: block; max-width: 100%; max-height: 55vh; margin: 0 auto; object-fit: contain; border: 1px solid var(--line); border-radius: 7px; }
:deep(.storage-preview-dialog .el-dialog__body) { overflow-y: auto; }
@media (max-width: 767px) {
  .preview-heading { flex-direction: column; gap: 8px; }
  .preview-text { max-height: 45vh; font-size: 11px; }
  :deep(.storage-preview-dialog .el-dialog__footer .el-button) { min-height: 44px; }
}
@media (max-width: 767px) {
  .browser-summary { grid-template-columns: 1fr; }
  .browser-toolbar .el-button { margin-left: 0; }
}
</style>
