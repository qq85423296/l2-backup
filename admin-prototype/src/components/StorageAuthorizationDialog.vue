<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { Link } from '@element-plus/icons-vue'
import StatusTag from './StatusTag.vue'
import { useMediaQuery } from '../composables/useMediaQuery'
import { authorizeStorageAccount, getStorageAuthorization, type StorageAuthorization } from '../services/storage'
import { pauseWorkspacePolling } from '../stores/live'
import { statusLabel } from '../utils/status-label'

interface AuthorizationAccount {
  id: string
  name: string
  provider?: string
  providerName?: string
  authorizationId?: string | null
}

const visible = defineModel<boolean>({ default: false })
const props = defineProps<{ account: AuthorizationAccount | null }>()
const emit = defineEmits<{ succeeded: [accountId: string, authorization: StorageAuthorization] }>()
const isMobile = useMediaQuery('(max-width: 767px)')

const submitting = ref(false)
const authorization = ref<StorageAuthorization | null>(null)
const authorizationAccountId = ref('')
const authorizationError = ref('')
const qrImageFailed = ref(false)
type AuthorizationPhase = 'idle' | 'waiting-entry' | 'waiting-scan' | 'waiting-confirmation' | 'succeeded' | 'failed'
const authorizationPhase = ref<AuthorizationPhase>('idle')
let authorizationTimer: number | undefined
let authorizationInFlight = false
let authorizationAttempts = 0
let authorizationRequest = 0
let succeededAuthId = ''
let resumeWorkspacePolling: (() => void) | undefined

function errorMessage(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}
function authorizationFailure(error: StorageAuthorization['error']) {
  if (typeof error === 'string') return error
  return error?.message || ''
}
function isAuthorizationExpired(value: StorageAuthorization | null) {
  const error = value?.error
  const code = typeof error === 'object' && error ? error.code || '' : ''
  const message = authorizationFailure(error)
  return /AUTH_EXPIRED|EXPIRED|过期/i.test(`${code} ${message}`)
}

const authorizationExpired = computed(() => isAuthorizationExpired(authorization.value))
const driveName = computed(() => props.account?.providerName || props.account?.provider || '存储类型')
const dialogTitle = computed(() => props.account ? `授权${driveName.value} · ${props.account.name}` : `授权${driveName.value}`)
const authorizationNotice = computed(() => '页面始终使用同一 authId 和最新授权会话检查进度。二维码或授权页只来自服务端，待授权、过期与失败都不会被当作成功。')
const hasAuthorizationEntry = computed(() => Boolean(authorization.value?.qrImageDataUri || authorization.value?.authPageUrl))
const canRestartAuthorization = computed(() => ['FAILED', 'UNKNOWN'].includes(authorization.value?.status || '') || authorizationExpired.value)
const canRecheckAuthorization = computed(() => {
  const current = authorization.value
  const authId = current?.authId || props.account?.authorizationId
  return Boolean(authId) && Boolean(authorizationError.value) && !authorizationExpired.value
    && !['SUCCEEDED', 'FAILED', 'UNKNOWN'].includes(current?.status || '')
})
const authorizationStatusText = computed(() => {
  const current = authorization.value
  if (!current) return submitting.value ? '正在发起授权' : '等待发起授权'
  if (authorizationExpired.value) return '授权已过期'
  if (current.status === 'SUCCEEDED') return '授权成功'
  if (current.status === 'AUTH_REQUIRED') return '等待授权确认'
  if (current.status === 'PENDING') return '正在核查授权结果'
  if (current.status === 'FAILED') return authorizationFailure(current.error) || '授权失败'
  return authorizationFailure(current.error) || '授权结果未知'
})

function clearAuthorizationTimer() {
  if (authorizationTimer !== undefined) window.clearTimeout(authorizationTimer)
  authorizationTimer = undefined
}
function presentAuthorization(current: StorageAuthorization) {
  const previous = authorization.value
  const sameAuthorization = previous?.authId === current.authId
  authorization.value = sameAuthorization ? {
    ...current,
    authPageUrl: current.authPageUrl || previous.authPageUrl,
    qrImageDataUri: current.qrImageDataUri || previous.qrImageDataUri,
  } : current
  if (!sameAuthorization || previous.qrImageDataUri !== current.qrImageDataUri) qrImageFailed.value = false
  if (current.status === 'AUTH_REQUIRED') authorizationPhase.value = 'waiting-scan'
  else if (current.status === 'PENDING') {
    authorizationPhase.value = 'waiting-entry'
  } else if (current.status === 'SUCCEEDED') authorizationPhase.value = 'succeeded'
  else authorizationPhase.value = 'failed'
}
function scheduleAuthorizationStep(kind: 'get' | 'advance', accountId: string, authId: string, request: number) {
  clearAuthorizationTimer()
  if (authorizationAttempts >= 120) {
    authorizationError.value = '授权等待已超过本轮检查时限；可继续使用同一授权记录重新检查，不会重新生成二维码。'
    return
  }
  authorizationTimer = window.setTimeout(() => {
    authorizationTimer = undefined
    void runAuthorizationStep(kind, accountId, authId, request)
  }, 2000)
}
async function runAuthorizationStep(kind: 'create' | 'get' | 'advance', accountId: string, authId: string, request: number) {
  if (request !== authorizationRequest || !visible.value || props.account?.id !== accountId || authorizationInFlight) return
  authorizationInFlight = true
  submitting.value = true
  try {
    const current = kind === 'create'
      ? await authorizeStorageAccount(accountId)
      : kind === 'advance'
        ? await authorizeStorageAccount(accountId, authId)
        : await getStorageAuthorization(accountId, authId)
    if (request !== authorizationRequest || !visible.value || props.account?.id !== accountId) return
    if (!current?.authId) throw new Error('授权接口响应缺少 authId，无法继续核查同一授权记录。')
    authorizationAttempts += 1
    presentAuthorization(current)
    authorizationError.value = ''

    if (isAuthorizationExpired(current)) {
      authorizationError.value = authorizationFailure(current.error) || '本次授权已过期，请重新发起授权。'
      return
    }
    if (current.status === 'SUCCEEDED') {
      if (succeededAuthId !== current.authId) {
        succeededAuthId = current.authId
        emit('succeeded', accountId, current)
      }
      return
    }
    if (current.status === 'PENDING') {
      scheduleAuthorizationStep('get', accountId, current.authId, request)
      return
    }
    if (current.status === 'AUTH_REQUIRED') {
      // Advance the same authId so the QR code and upstream authorization are never replaced by polling.
      scheduleAuthorizationStep('advance', accountId, current.authId, request)
      return
    }
    if (current.status === 'FAILED' || current.status === 'UNKNOWN') {
      authorizationError.value = authorizationFailure(current.error) || (current.status === 'FAILED' ? '授权失败，可重新发起。' : '授权结果未知，请核查后重新发起。')
      return
    }
    authorizationError.value = '服务端返回了未识别的授权状态，已停止自动检查。'
  } catch (error) {
    if (request === authorizationRequest) authorizationError.value = errorMessage(error, kind === 'create' ? '授权请求失败' : '读取原授权记录失败')
  } finally {
    authorizationInFlight = false
    if (request === authorizationRequest) submitting.value = false
  }
}
function startAuthorizationStep(kind: 'create' | 'get' | 'advance', authId = '') {
  const account = props.account
  if (!account || !visible.value) return
  if (authorizationInFlight) {
    clearAuthorizationTimer()
    authorizationTimer = window.setTimeout(() => startAuthorizationStep(kind, authId), 100)
    return
  }
  authorizationAccountId.value = account.id
  const request = ++authorizationRequest
  clearAuthorizationTimer()
  authorizationAttempts = 0
  authorizationError.value = ''
  void runAuthorizationStep(kind, account.id, authId, request)
}
function stopAuthorization() {
  authorizationRequest += 1
  clearAuthorizationTimer()
  submitting.value = false
}
function closeAuthorization() {
  stopAuthorization()
  visible.value = false
}
function recheckAuthorization() {
  const authId = authorization.value?.authId || props.account?.authorizationId
  if (!authId || submitting.value) return
  startAuthorizationStep('get', authId)
}
function initiateAuthorization() {
  if (!props.account || submitting.value) return
  authorization.value = null
  authorizationPhase.value = 'waiting-entry'
  qrImageFailed.value = false
  succeededAuthId = ''
  startAuthorizationStep('create')
}

watch(() => [visible.value, props.account?.id] as const, ([open, accountId]) => {
  if (open && accountId && !resumeWorkspacePolling) resumeWorkspacePolling = pauseWorkspacePolling()
  if (!open && resumeWorkspacePolling) {
    resumeWorkspacePolling()
    resumeWorkspacePolling = undefined
  }
  if (!open || !accountId) {
    stopAuthorization()
    return
  }
  if (authorizationAccountId.value !== accountId) {
    authorizationAccountId.value = accountId
    authorization.value = null
    authorizationPhase.value = 'idle'
    qrImageFailed.value = false
    succeededAuthId = ''
  }
  const authId = authorization.value?.authId || props.account?.authorizationId
  startAuthorizationStep(authId ? 'get' : 'create', authId || '')
}, { immediate: true })

onBeforeUnmount(() => {
  stopAuthorization()
  resumeWorkspacePolling?.()
  resumeWorkspacePolling = undefined
})
</script>

<template>
  <ElDialog v-model="visible" :title="dialogTitle" :width="isMobile ? '94%' : '560px'" :close-on-click-modal="false" append-to-body class="cloud-auth-dialog" @close="stopAuthorization">
    <div class="auth-panel">
      <ElAlert :title="authorizationNotice" type="info" :closable="false" show-icon />
      <ElSkeleton v-if="submitting && !authorization" :rows="4" animated />
      <template v-if="authorization">
        <div class="auth-status">
          <div><span>当前状态</span><code class="auth-status-code">{{ statusLabel(authorization.status) }}</code></div>
          <StatusTag :status="authorizationStatusText" :type="authorization.status === 'SUCCEEDED' ? 'success' : authorization.status === 'AUTH_REQUIRED' || authorization.status === 'PENDING' ? 'warning' : authorization.status === 'FAILED' ? 'danger' : 'info'" />
        </div>
        <template v-if="['PENDING', 'AUTH_REQUIRED'].includes(authorization.status) && !authorizationExpired">
          <div v-if="authorization.qrImageDataUri && !qrImageFailed" class="auth-qr-block">
            <img class="auth-qr" :src="authorization.qrImageDataUri" :alt="`${driveName}授权二维码`" @error="qrImageFailed = true">
            <p>使用该存储类型的官方应用完成本次授权（二维码内容由服务端返回）</p>
          </div>
          <template v-if="hasAuthorizationEntry && !authorization.qrImageDataUri">
            <ElLink :href="authorization.authPageUrl" target="_blank" rel="noopener noreferrer" type="primary">打开{{ driveName }}授权页</ElLink>
            <p class="auth-link">{{ authorization.authPageUrl }}</p>
          </template>
          <p class="auth-progress-copy">{{ authorization.status === 'AUTH_REQUIRED'
            ? '请按服务端返回的二维码或授权页完成授权；页面会使用同一 authId 和最新会话静默检查，不会重复创建授权。'
            : '正在通过同一授权记录核查授权结果，请勿重复创建授权。' }}</p>
          <ElAlert v-if="authorization.status === 'AUTH_REQUIRED' && (!authorization.qrImageDataUri || qrImageFailed) && !authorization.authPageUrl" title="服务端要求授权，但没有可用的二维码或授权入口；请重新检查或重新发起。" type="warning" :closable="false" show-icon />
        </template>
        <dl v-if="authorization.status === 'SUCCEEDED'" class="description-grid auth-result">
          <div class="description-item"><dt>授权目录</dt><dd>{{ authorization.namePath || '已确认授权，服务端未返回目录名称' }}</dd></div>
          <div v-if="authorization.namePath" class="description-item"><dt>固定备份目录</dt><dd><code>/L2云备份</code><span class="cell-sub">由服务端管理</span></dd></div>
        </dl>
        <ElAlert v-if="authorizationFailure(authorization.error) && authorizationFailure(authorization.error) !== authorizationError" :title="authorizationFailure(authorization.error)" type="error" :closable="false" show-icon />
      </template>
      <ElAlert v-if="authorizationError" :title="authorizationError" type="error" :closable="false" show-icon class="auth-error" />
    </div>
    <template #footer>
      <ElButton @click="closeAuthorization">关闭</ElButton>
      <ElButton v-if="canRestartAuthorization" type="warning" :icon="Link" :loading="submitting" @click="initiateAuthorization">重新发起授权</ElButton>
      <ElButton v-if="canRecheckAuthorization" type="primary" :icon="Link" :loading="submitting" :disabled="submitting" @click="recheckAuthorization">重新检查授权</ElButton>
      <ElButton v-if="!authorization && authorizationError" type="primary" :icon="Link" :loading="submitting" :disabled="submitting" @click="initiateAuthorization">重新发起授权</ElButton>
    </template>
  </ElDialog>
</template>

<style scoped>
.auth-panel { display: grid; gap: 16px; min-height: 120px; }
.auth-status { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.auth-link { margin: 0; color: var(--muted); font: 12px/1.6 var(--font-mono); overflow-wrap: anywhere; }
.auth-qr-block { display: grid; justify-items: center; gap: 10px; padding: 16px; background: #fff; border: 1px solid var(--line); border-radius: 10px; text-align: center; }
.auth-qr { display: block; width: 240px; height: 240px; max-width: 100%; object-fit: contain; }
.auth-qr-block p { margin: 0; color: var(--ink-secondary); font-size: 13px; }
.auth-result { margin: 0; }
.auth-error { margin-top: 4px; }
.auth-status-code { display: block; margin-top: 4px; color: var(--muted); font: 12px var(--font-mono); }
.auth-progress-copy { margin: 0; color: var(--ink-secondary); font-size: 13px; line-height: 1.7; }
@media (max-width: 767px) {
  .auth-status { align-items: flex-start; flex-direction: column; }
  .auth-panel .el-button { min-height: 44px; }
  :deep(.cloud-auth-dialog .el-dialog__footer) { display: flex; flex-wrap: wrap; gap: 8px; }
  :deep(.cloud-auth-dialog .el-dialog__footer .el-button) { min-height: 44px; margin-left: 0; }
}
</style>
