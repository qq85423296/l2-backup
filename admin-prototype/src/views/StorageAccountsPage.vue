<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useMediaQuery } from '../composables/useMediaQuery'
import { ElMessage } from 'element-plus'
import {
  Cloudy, Connection, Download, FolderOpened, Key, Link, Plus, RefreshRight, User,
} from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import PanelCard from '../components/PanelCard.vue'
import StatusTag from '../components/StatusTag.vue'
import TableToolbar from '../components/TableToolbar.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import { downloadCsv, mockInfo, mockSuccess } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { ApiError, apiFetch } from '../services/api'
import { createRequestId } from '../utils/id'

type TabName = 'accounts' | 'grants' | 'refresh'
type CenterState = string

interface AccountItem {
  id: string
  name: string
  provider: string
  organization: string
  ownerGroup: string
  ownerUser?: string
  centerState: CenterState
  providerState: string
  refreshState: string
  refreshOwner: string
  generation: number
  credentialRef: string
  rootRef: string
  rootName: string
  rootEvidence: string
  rootExpiresAt: string
  quotaUsed: string
  quotaTotal: string
  quotaPercent: number | null
  nodes: string[]
  expiresAt: string
  lastRefresh: string
  nextRefresh: string
  authMode: string
}

interface NodeItem {
  id: string
  name: string
}

interface AuthorizationBody {
  name: string
  ownerGroup: string
  provider: string
  rootRef: string
  nodeIds: string[]
  authMethod: string
}

const nodeNames: Record<string, string> = {
  'demo-node-sh-01': '演示·上海数据库01',
  'demo-node-hz-02': '演示·杭州网站02',
  'demo-node-dr-01': '演示·恢复演练01',
}

const accounts = ref<AccountItem[]>([
  { id: 'demo-acc-prod', name: '生产备份存储 DEMO', provider: 'demo-plugin-a', organization: '默认组织', ownerGroup: '华东备份组', centerState: '已授权（模拟）', providerState: '授权有效（模拟）', refreshState: '中心单航班 · 正常（模拟）', refreshOwner: '中心 Worker / CAS', generation: 12, credentialRef: 'credential://demo/prod（仅引用）', rootRef: 'demo-root-a', rootName: '/智能体专属目录/统一备份中心（DEMO）', rootEvidence: '父链与可写范围已记录（模拟）', rootExpiresAt: '2026-11-18 14:00', quotaUsed: '2.4 TiB', quotaTotal: '5 TiB', quotaPercent: 48, nodes: ['demo-node-sh-01', 'demo-node-hz-02'], expiresAt: '2026-11-22 14:00', lastRefresh: '2026-11-16 13:40（模拟）', nextRefresh: '2026-11-16 15:40（模拟）', authMode: 'DEMO 受限委派' },
  { id: 'demo-acc-dr', name: '恢复演练账号 DEMO', provider: 'demo-plugin-b', organization: '默认组织', ownerGroup: '恢复演练组', centerState: '授权即将到期', providerState: '授权有效（模拟）', refreshState: '刷新失败 · 需重新授权', refreshOwner: '中心 Worker / CAS', generation: 8, credentialRef: 'credential://demo/recovery（仅引用）', rootRef: 'demo-root-b', rootName: '/智能体专属目录/恢复演练（DEMO）', rootEvidence: '父链有效，读权限待 P0 实证', rootExpiresAt: '2026-11-16 22:00', quotaUsed: '1.8 TiB', quotaTotal: '2 TiB', quotaPercent: 90, nodes: ['demo-node-dr-01'], expiresAt: '剩余 6 小时（DEMO）', lastRefresh: '2026-11-16 12:05（模拟）', nextRefresh: '已阻塞', authMode: 'DEMO 短期授权' },
  { id: 'demo-acc-shared', name: '共享授权包风险示例 DEMO', provider: 'demo-plugin-b', organization: '默认组织', ownerGroup: '平台治理组', centerState: '授权失效（模拟）', providerState: '失效状态待 Provider 核查', refreshState: '不支持自动刷新 · 已阻塞', refreshOwner: '无唯一刷新者', generation: 5, credentialRef: 'credential://demo/shared-risk（仅引用）', rootRef: 'demo-root-c', rootName: '/智能体专属目录/历史共享（DEMO）', rootEvidence: '范围证据已过期', rootExpiresAt: '已过期', quotaUsed: '未知', quotaTotal: '未知', quotaPercent: null, nodes: [], expiresAt: '已失效（DEMO）', lastRefresh: '2026-11-15 18:20（模拟）', nextRefresh: '不可用', authMode: '长期共享授权包 · 风险示例' },
  { id: 'demo-acc-revoked', name: '已停用旧账号 DEMO', provider: 'fake', organization: '默认组织', ownerGroup: '平台治理组', centerState: '中心已吊销', providerState: '撤销已请求 · 待回执（模拟）', refreshState: '中心已停止刷新', refreshOwner: '已冻结', generation: 3, credentialRef: 'credential://demo/revoked（仅引用）', rootRef: 'demo-root-fake-old', rootName: '/fake/legacy（仅测试）', rootEvidence: '仅 Fake 测试目录', rootExpiresAt: '不适用', quotaUsed: '20 GiB', quotaTotal: '100 GiB', quotaPercent: 20, nodes: [], expiresAt: '中心已吊销', lastRefresh: '2026-11-14 09:00（模拟）', nextRefresh: '已冻结', authMode: 'Fake 测试授权' },
])

if (isRealMode) accounts.value = []

const realNodeNames = ref<Record<string, string>>({})
const isMobile = useMediaQuery('(max-width: 767px)')
const activeTab = ref<TabName>('accounts')
const search = ref('')
const stateFilter = ref('全部状态')
const providerFilter = ref('全部 Provider')
const refreshing = ref(false)
const loadError = ref('')
const nodesError = ref('')
const drawerOpen = ref(false)
const selectedAccount = ref<AccountItem | null>(null)
const authDialogOpen = ref(false)
const authMode = ref<'create' | 'reauth'>('create')
const authSubmitting = ref(false)
const authTargetId = ref('')
const authError = ref('')
const revokeOpen = ref(false)
const revoking = ref(false)
const revokeError = ref('')
const revokeStep = ref(1)
const revokeAcknowledged = ref(false)
const revokePhrase = ref('')
const revokeProvider = ref(true)
const revokeTarget = ref<AccountItem | null>(null)
const testingAccountIds = ref<string[]>([])
const testResults = ref<Record<string, string>>({})
const deleteDialogOpen = ref(false)
const deleteTarget = ref<AccountItem | null>(null)
const deleteContents = ref(false)
const deletingAccount = ref(false)
const deleteError = ref('')
const authForm = reactive({ name: '', ownerGroup: '华东备份组', provider: 'demo-plugin-a', rootRef: 'demo-root-a', nodes: [] as string[], authMethod: '中心交互授权（DEMO）' })

const filteredAccounts = computed(() => accounts.value.filter((account) => {
  const query = search.value.trim().toLowerCase()
  const matchQuery = !query || `${account.name} ${account.id} ${account.ownerGroup} ${account.rootName}`.toLowerCase().includes(query)
  const matchState = stateFilter.value === '全部状态' || account.centerState === stateFilter.value
  const matchProvider = providerFilter.value === '全部 Provider' || account.provider === providerFilter.value
  return matchQuery && matchState && matchProvider
}))
const grantRows = computed(() => accounts.value.flatMap((account) => account.nodes.map((node) => ({ account, node }))).filter(({ account, node }) => `${account.name} ${nodeLabel(node)} ${account.rootName}`.toLowerCase().includes(search.value.trim().toLowerCase())))
const refreshRows = computed(() => accounts.value.filter((account) => `${account.name} ${account.refreshState} ${account.generation}`.toLowerCase().includes(search.value.trim().toLowerCase())))
const actionNeeded = computed(() => accounts.value.filter((account) => /即将到期|失效/.test(account.centerState) && !/吊销/.test(account.centerState)).length)
const quotaRisks = computed(() => accounts.value.filter((account) => account.quotaPercent !== null && account.quotaPercent >= 85).length)
const placeholder = computed(() => ({ accounts: '搜索账号、归属或可写根', grants: '搜索账号、节点或授权根', refresh: '搜索账号、刷新状态或代数' })[activeTab.value])
const accountStates = computed(() => Array.from(new Set(accounts.value.map((account) => account.centerState))))
const accountProviders = computed(() => Array.from(new Set(accounts.value.map((account) => account.provider))))

function providerLabel(provider: string) {
  // 类型显示名来自服务端 Provider 目录；未知类型直接展示其 ID，不内置品牌映射。
  return provider
}

function nodeLabel(nodeId: string) {
  return (isRealMode ? realNodeNames.value[nodeId] : nodeNames[nodeId]) ?? nodeId
}

function cloudRestriction(account: AccountItem) {
  return isRealMode && account.provider !== 'local-fs'
    ? `${account.provider} 的真实授权、吊销、刷新与重新授权能力尚未验证，已禁用直接操作`
    : ''
}

function testDisabledReason(account: AccountItem) {
  if (!isRealMode) return ''
  if (account.provider !== 'local-fs') return '只有 local-fs 已接入真实目录检查；其他存储类型的检查能力尚未验证'
  if (/吊销/.test(account.centerState)) return '已吊销账号不能发起真实检查'
  return ''
}

function grantRowKey(row: { account: AccountItem; node: string }) {
  return `${row.account.id}-${row.node}`
}

function errorMessage(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}

async function loadNodes() {
  if (!isRealMode) return
  nodesError.value = ''
  try {
    const data = await apiFetch<{ items: NodeItem[] }>('/api/v1/nodes')
    if (!Array.isArray(data.items)) throw new Error('节点 API 响应缺少 items 数组。')
    realNodeNames.value = Object.fromEntries(data.items.map((node) => [node.id, node.name]))
  } catch (error) {
    nodesError.value = errorMessage(error, '真实节点列表加载失败，新增账号时无法核对节点授权。')
  }
}

async function loadAccounts(showSuccess = false) {
  if (!isRealMode) return true
  refreshing.value = true
  loadError.value = ''
  try {
    const data = await apiFetch<{ items: AccountItem[] }>('/api/admin/v1/storage-accounts')
    if (!Array.isArray(data.items)) throw new Error('存储账号 API 响应缺少 items 数组。')
    accounts.value = data.items.map(item => ({ ...item, ownerUser: item.ownerUser ?? '' }))
    if (selectedAccount.value) selectedAccount.value = accounts.value.find((account) => account.id === selectedAccount.value?.id) ?? null
    if (revokeTarget.value) revokeTarget.value = accounts.value.find((account) => account.id === revokeTarget.value?.id) ?? null
    if (showSuccess) ElMessage.success('已刷新真实存储账号快照')
    return true
  } catch (error) {
    loadError.value = errorMessage(error, '真实存储账号加载失败。')
    if (showSuccess) ElMessage.error(loadError.value)
    return false
  } finally {
    refreshing.value = false
  }
}

function refresh() {
  if (isRealMode) {
    void Promise.all([loadAccounts(true), loadNodes()])
    return
  }
  refreshing.value = true
  window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新 DEMO 存储账号视图') }, 500)
}

onMounted(() => {
  if (isRealMode) void Promise.all([loadAccounts(), loadNodes()])
})

function openAccount(account: AccountItem) {
  selectedAccount.value = account
  drawerOpen.value = true
}

function openCreate() {
  authMode.value = 'create'
  authTargetId.value = ''
  authError.value = ''
  Object.assign(authForm, isRealMode
    ? { name: '', ownerGroup: '默认组', provider: 'local-fs', rootRef: '', nodes: [], authMethod: '本地目录（无 OAuth）' }
    : { name: '', ownerGroup: '华东备份组', provider: 'demo-plugin-a', rootRef: 'demo-root-a', nodes: [], authMethod: '中心交互授权（DEMO）' })
  authDialogOpen.value = true
}

function openReauth(account: AccountItem) {
  if (account.centerState === '中心已吊销') {
    if (isRealMode) ElMessage.warning('已吊销记录不可直接恢复，请新建账号以保留完整审计链')
    else mockInfo('已吊销记录不可直接恢复，请新建授权以保留完整审计链')
    return
  }
  if (isRealMode && account.provider !== 'local-fs') {
    ElMessage.warning('该存储类型的重新授权尚未验证，不能在前端发起或模拟授权流程')
    return
  }
  authMode.value = 'reauth'
  authTargetId.value = account.id
  authError.value = ''
  Object.assign(authForm, {
    name: account.name,
    ownerGroup: account.ownerGroup,
    provider: account.provider,
    rootRef: account.rootRef,
    nodes: [...account.nodes],
    authMethod: isRealMode ? account.authMode : '中心交互授权（DEMO）',
  })
  authDialogOpen.value = true
}

async function submitAuthorization() {
  if (!authForm.name.trim() || !authForm.rootRef || !authForm.nodes.length || (isRealMode && !authForm.ownerGroup.trim())) {
    if (isRealMode) ElMessage.warning('请填写账号名称、归属、可写根，并至少授权一个真实节点')
    else mockInfo('请填写账号名称、可写根，并至少授权一个节点')
    return
  }
  if (isRealMode) {
    if (authForm.provider !== 'local-fs') {
      authError.value = '真实模式暂未开放该存储类型账号的创建；能力以服务端返回为准，不能模拟成功。'
      return
    }
    if (!authForm.rootRef.startsWith('/') || authForm.rootRef.includes('\0')) {
      authError.value = 'local-fs 根目录必须是不含 NUL 的绝对路径。'
      return
    }
    const body: AuthorizationBody = {
      name: authForm.name.trim(),
      ownerGroup: authForm.ownerGroup.trim(),
      provider: authForm.provider,
      rootRef: authForm.rootRef,
      nodeIds: [...authForm.nodes],
      authMethod: authForm.authMethod,
    }
    authSubmitting.value = true
    authError.value = ''
    try {
      const path = authMode.value === 'reauth'
        ? `/api/admin/v1/storage-accounts/${encodeURIComponent(authTargetId.value)}/reauth`
        : '/api/admin/v1/storage-accounts'
      await apiFetch(path, { method: 'POST', json: body })
      const loaded = await loadAccounts()
      authDialogOpen.value = false
      if (loaded) ElMessage.success(authMode.value === 'reauth' ? '真实重新授权请求已完成，状态以服务端快照为准' : '真实存储账号已创建，状态以服务端快照为准')
      else ElMessage.warning('写请求已被服务端接受，但最新账号列表刷新失败，请重试刷新')
    } catch (error) {
      authError.value = error instanceof ApiError && error.status === 501
        ? `服务端不支持重新授权（HTTP 501）：${error.message}`
        : errorMessage(error, '真实账号请求失败。')
      ElMessage.error(authError.value)
    } finally {
      authSubmitting.value = false
    }
    return
  }
  if (authForm.provider === 'fake' && !authForm.rootRef.startsWith('demo-root-fake')) {
    mockInfo('Fake Provider 只能选择 Fake 测试根目录')
    return
  }
  if (authForm.provider !== 'demo-plugin-a' && authForm.provider !== 'demo-plugin-b' && !authForm.rootRef.startsWith('demo-root')) {
    mockInfo('该演示账号不能使用 Fake 测试根目录')
    return
  }
  authSubmitting.value = true
  window.setTimeout(() => {
    if (authMode.value === 'reauth') {
      const account = accounts.value.find((item) => item.id === authTargetId.value)
      if (account) {
        account.centerState = '已授权（模拟）'
        account.providerState = '重新授权已记录（模拟）'
        account.refreshState = '中心单航班 · 正常（模拟）'
        account.generation += 1
        account.nodes = [...authForm.nodes]
        account.rootRef = authForm.rootRef
        account.lastRefresh = '2026-11-16 16:50（模拟）'
        account.nextRefresh = '2026-11-16 18:50（模拟）'
        account.expiresAt = '2026-11-23 16:50（DEMO）'
      }
    } else {
      const id = `demo-acc-${Date.now()}`
      accounts.value.push({ id, name: `演示·${authForm.name.trim().replace(/^演示·/, '')}`, provider: authForm.provider, organization: '默认组织', ownerGroup: authForm.ownerGroup, centerState: '已授权（模拟）', providerState: '授权流程已完成（模拟）', refreshState: authForm.authMethod.includes('长期') ? '长期授权包 · 风险待确认' : '中心单航班 · 正常（模拟）', refreshOwner: '中心 Worker / CAS', generation: 1, credentialRef: `credential://demo/${id}（仅引用）`, rootRef: authForm.rootRef, rootName: authForm.provider === 'fake' ? '/fake/new-account（仅测试）' : '/智能体专属目录/新授权账号（DEMO）', rootEvidence: 'DEMO 根范围证据 · 未替代 P0', rootExpiresAt: '2026-11-18 16:50', quotaUsed: '未知', quotaTotal: '未知', quotaPercent: null, nodes: [...authForm.nodes], expiresAt: '2026-11-23 16:50（DEMO）', lastRefresh: '2026-11-16 16:50（模拟）', nextRefresh: '2026-11-16 18:50（模拟）', authMode: authForm.authMethod })
    }
    authSubmitting.value = false
    authDialogOpen.value = false
    mockSuccess(authMode.value === 'reauth' ? '已完成 DEMO 重新授权并递增凭据代数' : '已创建 DEMO 存储授权')
  }, 600)
}

function openRevoke(account: AccountItem) {
  const restriction = cloudRestriction(account)
  if (restriction) {
    ElMessage.warning(restriction)
    return
  }
  revokeTarget.value = account
  revokeStep.value = 1
  revokeAcknowledged.value = false
  revokePhrase.value = ''
  revokeError.value = ''
  revokeProvider.value = !isRealMode
  revokeOpen.value = true
}

async function confirmRevoke() {
  const account = revokeTarget.value
  if (!account || revokePhrase.value !== '吊销' || !revokeAcknowledged.value) return
  if (isRealMode) {
    revoking.value = true
    revokeError.value = ''
    try {
      await apiFetch(`/api/admin/v1/storage-accounts/${encodeURIComponent(account.id)}/revoke`, {
        method: 'POST',
        json: { revokeProvider: revokeProvider.value, acknowledged: revokeAcknowledged.value },
      })
      const loaded = await loadAccounts()
      revokeOpen.value = false
      drawerOpen.value = false
      if (loaded) ElMessage.success('真实中心吊销请求已完成；Provider 状态以独立快照为准')
      else ElMessage.warning('吊销请求已被服务端接受，但账号快照刷新失败，请重试刷新')
    } catch (error) {
      revokeError.value = error instanceof ApiError && error.status === 501
        ? `服务端不支持该吊销操作（HTTP 501）：${error.message}`
        : errorMessage(error, '真实吊销请求失败。')
      ElMessage.error(revokeError.value)
    } finally {
      revoking.value = false
    }
    return
  }
  account.centerState = '中心已吊销'
  account.providerState = revokeProvider.value ? '撤销已请求 · 待 Provider 回执（模拟）' : '未请求撤销 · 凭据可能仍有效'
  account.refreshState = '中心已停止刷新'
  account.refreshOwner = '已冻结'
  account.nextRefresh = '已冻结'
  account.nodes = []
  revokeOpen.value = false
  drawerOpen.value = false
  mockSuccess('中心已吊销；Provider 状态独立记录为待核查')
}

function openDeleteAccount(account: AccountItem) {
  deleteTarget.value = account
  deleteContents.value = false
  deleteError.value = ''
  deleteDialogOpen.value = true
}

async function confirmDeleteAccount() {
  const account = deleteTarget.value
  if (!account || deletingAccount.value) return
  const contents = deleteContents.value
  deletingAccount.value = true
  deleteError.value = ''
  try {
    if (isRealMode) {
      await apiFetch(`/api/v1/storage-accounts/${encodeURIComponent(account.id)}`, {
        method: 'DELETE',
        headers: { 'Idempotency-Key': createRequestId() },
        json: { deleteContents: contents },
      })
      deleteDialogOpen.value = false
      drawerOpen.value = false
      selectedAccount.value = null
      const loaded = await loadAccounts()
      if (loaded) ElMessage.success(contents ? '存储账号及关联备份内容删除请求已受理' : '存储账号删除请求已受理，关联备份内容保留')
      else ElMessage.warning('删除请求已受理，但账号快照刷新失败，请重试刷新')
    } else {
      accounts.value = accounts.value.filter((item) => item.id !== account.id)
      deleteDialogOpen.value = false
      drawerOpen.value = false
      selectedAccount.value = null
      mockSuccess('已删除 DEMO 存储账号')
    }
  } catch (error) {
    deleteError.value = errorMessage(error, '删除存储账号失败。')
    ElMessage.error(deleteError.value)
  } finally {
    deletingAccount.value = false
  }
}

function simulateRefresh(account: AccountItem) {
  if (isRealMode) {
    ElMessage.warning('自动或手动凭据刷新接口未提供；local-fs 不使用 OAuth，其他存储类型的刷新能力尚未验证。')
    return
  }
  if (account.centerState === '中心已吊销' || account.centerState === '授权失效（模拟）' || account.refreshState.includes('不支持')) {
    mockInfo('当前授权状态不允许刷新，请先重新授权或查看吊销状态')
    return
  }
  account.generation += 1
  account.lastRefresh = '2026-11-16 16:55（模拟）'
  account.nextRefresh = '2026-11-16 18:55（模拟）'
  account.refreshState = '中心单航班 · 正常（模拟）'
  mockSuccess(`已完成 DEMO 刷新，凭据代数更新为 ${account.generation}`)
}

async function testAccount(account: AccountItem) {
  const reason = testDisabledReason(account)
  if (reason) {
    if (isRealMode) ElMessage.warning(reason)
    return
  }
  if (!isRealMode) return
  testingAccountIds.value = [...testingAccountIds.value, account.id]
  delete testResults.value[account.id]
  try {
    const result = await apiFetch<{ ok?: boolean; message?: string }>(`/api/admin/v1/storage-accounts/${encodeURIComponent(account.id)}/test`, { method: 'POST', json: {} })
    if (result.ok === false) throw new Error(result.message || 'local-fs 真实检查未通过。')
    const loaded = await loadAccounts()
    testResults.value[account.id] = result.message || (loaded ? 'local-fs 检查请求已完成，详细状态以服务端快照为准。' : '检查请求已完成，但最新账号快照刷新失败。')
    if (loaded) ElMessage.success('local-fs 检查请求已完成，结果以服务端快照为准')
    else ElMessage.warning('检查请求已完成，但账号快照刷新失败，请重试刷新')
  } catch (error) {
    testResults.value[account.id] = errorMessage(error, 'local-fs 真实检查失败。')
    ElMessage.error(testResults.value[account.id])
  } finally {
    testingAccountIds.value = testingAccountIds.value.filter((id) => id !== account.id)
  }
}

function downloadRealCsv(filename: string, headers: string[], rows: Array<Array<string | number>>) {
  const escape = (value: string | number) => `"${String(value).replaceAll('"', '""')}"`
  const content = [headers, ...rows].map((row) => row.map(escape).join(',')).join('\n')
  const url = URL.createObjectURL(new Blob([`\uFEFF${content}`], { type: 'text/csv;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}

function exportAccounts() {
  const headers = ['账号', 'Provider', '归属', '中心状态', 'Provider状态', '凭据代数', '固定目录', '节点数']
  const rows = filteredAccounts.value.map((account) => [account.name, account.provider, `${account.organization}/${account.ownerGroup}`, account.centerState, account.providerState, account.generation, account.rootName, account.nodes.length])
  if (isRealMode) {
    downloadRealCsv('storage-accounts-redacted.csv', headers, rows)
    ElMessage.success('已从真实账号快照导出脱敏 CSV')
    return
  }
  downloadCsv('demo-storage-accounts-redacted.csv', headers, rows)
}
</script>

<template>
  <div class="storage-accounts-page">
    <PageHeader title="存储账号" description="查看归属、授权、刷新健康、凭据代数、可写根、配额和节点授权；中心状态与 Provider 实际状态分别记录。">
      <template #actions><ElButton :icon="Download" @click="exportAccounts">导出脱敏账号</ElButton><ElButton type="primary" :icon="Plus" @click="openCreate">新增存储账号</ElButton></template>
    </PageHeader>

    <ElAlert v-if="isRealMode && loadError" type="error" :closable="false" show-icon :title="loadError" class="real-load-error">
      <template #default><ElButton text type="primary" :loading="refreshing" @click="loadAccounts(true)">重试真实请求</ElButton></template>
    </ElAlert>
    <ElAlert v-if="isRealMode && nodesError" type="warning" :closable="false" show-icon :title="nodesError" class="real-load-error" />

    <div class="metric-grid">
      <MetricCard :label="isRealMode ? '真实存储账号' : '演示存储账号'" :value="String(accounts.length)" note="仅展示凭据引用，不展示 token" :icon="Cloudy" />
      <MetricCard label="授权待处理" :value="String(actionNeeded)" note="临期或失效，需要重新授权" :icon="Key" :tone="actionNeeded ? 'warning' : 'success'" />
      <MetricCard label="配额风险" :value="String(quotaRisks)" note="未知配额单独标识，不按 0 计算" :icon="FolderOpened" :tone="quotaRisks ? 'warning' : 'success'" />
      <MetricCard label="节点授权" :value="String(accounts.reduce((sum, item) => sum + item.nodes.length, 0))" note="按账号、节点和范围授权" :icon="Connection" />
    </div>


    <PanelCard flush>
      <ElTabs v-model="activeTab" class="account-tabs"><ElTabPane label="存储账号" name="accounts" /><ElTabPane label="节点授权" name="grants" /><ElTabPane label="刷新与凭据代数" name="refresh" /></ElTabs>
      <TableToolbar v-model:search="search" :placeholder="placeholder" :refreshing="refreshing" @refresh="refresh">
        <template v-if="activeTab === 'accounts'" #filters><ElSelect v-model="stateFilter" aria-label="筛选授权状态"><ElOption label="全部状态" value="全部状态" /><ElOption v-for="state in accountStates" :key="state" :label="state" :value="state" /></ElSelect><ElSelect v-model="providerFilter" aria-label="筛选 Provider"><ElOption label="全部 Provider" value="全部 Provider" /><ElOption v-for="provider in accountProviders" :key="provider" :label="provider" :value="provider" /></ElSelect></template>
      </TableToolbar>

      <ElTable v-if="activeTab === 'accounts'" :data="filteredAccounts" row-key="id">
        <ElTableColumn label="名称" min-width="180" show-overflow-tooltip><template #default="{ row }"><button class="text-link cell-main" @click="openAccount(row)">{{ row.name }}</button></template></ElTableColumn>
        <ElTableColumn label="归属用户" min-width="120" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.ownerUser || row.ownerGroup || '—' }}</span></template></ElTableColumn>
        <ElTableColumn label="类型" width="110"><template #default="{ row }"><span class="cell-main">{{ providerLabel(row.provider) }}</span></template></ElTableColumn>
        <ElTableColumn label="授权状态" width="120"><template #default="{ row }"><StatusTag :status="row.centerState" :type="row.centerState.includes('已授权') ? 'success' : row.centerState.includes('吊销') ? 'neutral' : 'warning'" /></template></ElTableColumn>
        <ElTableColumn label="已用 / 总存储" width="130"><template #default="{ row }"><span class="cell-main">{{ row.quotaUsed }} / {{ row.quotaTotal }}</span></template></ElTableColumn>
        <ElTableColumn label="固定备份目录" min-width="200" show-overflow-tooltip><template #default="{ row }"><code class="cell-main code-text">{{ row.rootName }}</code></template></ElTableColumn>
        <ElTableColumn :label="isRealMode ? '配额（真实快照）' : '配额（DEMO）'" min-width="170"><template #default="{ row }"><template v-if="row.quotaPercent !== null"><div class="quota-label"><span>{{ row.quotaUsed }} / {{ row.quotaTotal }}</span><strong>{{ row.quotaPercent }}%</strong></div><ElProgress :percentage="row.quotaPercent" :show-text="false" :status="row.quotaPercent >= 85 ? 'warning' : undefined" /></template><StatusTag v-else status="配额暂不可获取" type="neutral" /></template></ElTableColumn>
        <ElTableColumn label="节点" width="80" align="right"><template #default="{ row }">{{ row.nodes.length }}</template></ElTableColumn>
        <ElTableColumn label="操作" width="315" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><div class="inline-actions"><ElButton text type="primary" @click="openAccount(row)">详情</ElButton><ElTooltip v-if="isRealMode" :disabled="!testDisabledReason(row)" :content="testDisabledReason(row)"><span><ElButton text :loading="testingAccountIds.includes(row.id)" :disabled="Boolean(testDisabledReason(row))" @click="testAccount(row)">真实检查</ElButton></span></ElTooltip><ElTooltip :disabled="row.centerState !== '中心已吊销' && (!isRealMode || row.provider === 'local-fs')" :content="row.centerState === '中心已吊销' ? '已吊销记录不可恢复，请新建授权' : '该存储类型的重新授权尚未验证，已禁用'"><span><ElButton text :disabled="row.centerState === '中心已吊销' || (isRealMode && row.provider !== 'local-fs')" @click="openReauth(row)">重新授权</ElButton></span></ElTooltip><ElButton v-if="row.centerState !== '中心已吊销'" text type="danger" :disabled="isRealMode && Boolean(cloudRestriction(row))" :title="cloudRestriction(row) || undefined" @click="openRevoke(row)">吊销</ElButton></div></div></template></ElTableColumn>
      </ElTable>

      <ElTable v-else-if="activeTab === 'grants'" :data="grantRows" :row-key="grantRowKey">
        <ElTableColumn label="节点" min-width="210"><template #default="{ row }"><span class="cell-title"><ElIcon><User /></ElIcon> {{ nodeLabel(row.node) }}</span><span class="cell-sub code-text">{{ row.node }}</span></template></ElTableColumn>
        <ElTableColumn label="存储账号" min-width="230"><template #default="{ row }">{{ row.account.name }}</template></ElTableColumn>
        <ElTableColumn label="授权范围" min-width="230"><template #default="{ row }"><span class="cell-title code-text">{{ row.account.rootName }}</span><span class="cell-sub">仅该目录及后代 · {{ row.account.provider }}</span></template></ElTableColumn>
        <ElTableColumn label="有效期" min-width="180"><template #default="{ row }">{{ row.account.expiresAt }}</template></ElTableColumn>
        <ElTableColumn label="授权状态" width="150"><template #default="{ row }"><StatusTag :status="row.account.centerState" :type="row.account.centerState.includes('已授权') ? 'success' : 'warning'" /></template></ElTableColumn>
        <ElTableColumn label="操作" width="140" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><ElButton text type="primary" @click="openAccount(row.account)">查看账号授权</ElButton></div></template></ElTableColumn>
        <template #empty><ElEmpty description="当前筛选没有节点授权；可在账号详情或新增授权中分配节点" /></template>
      </ElTable>

      <ElTable v-else :data="refreshRows" row-key="id">
        <ElTableColumn label="账号" min-width="235"><template #default="{ row }"><span class="cell-title">{{ row.name }}</span><span class="cell-sub">{{ row.authMode }}</span></template></ElTableColumn>
        <ElTableColumn prop="refreshOwner" label="唯一刷新所有者" min-width="175" />
        <ElTableColumn label="凭据代数" width="125"><template #default="{ row }"><span class="generation-badge">gen {{ row.generation ?? '未实现' }}</span></template></ElTableColumn>
        <ElTableColumn prop="refreshState" label="刷新健康" min-width="210" />
        <ElTableColumn prop="lastRefresh" :label="isRealMode ? '最近刷新（真实快照）' : '最近刷新（模拟）'" min-width="190" />
        <ElTableColumn prop="nextRefresh" label="下次刷新" min-width="180" />
        <ElTableColumn label="操作" width="210" :fixed="isMobile ? false : 'right'"><template #default="{ row }"><div class="table-actions"><div class="inline-actions"><ElTooltip v-if="!isRealMode" :disabled="!isRealMode && row.centerState !== '中心已吊销' && row.centerState !== '授权失效（模拟）' && !row.refreshState.includes('不支持')" :content="isRealMode ? '真实自动/手动刷新接口未提供；local-fs 无 OAuth，其他存储类型刷新尚未验证' : '失效、吊销或不支持刷新的授权不可直接刷新'"><span><ElButton text type="primary" :icon="RefreshRight" :disabled="isRealMode || row.centerState === '中心已吊销' || row.centerState === '授权失效（模拟）' || row.refreshState.includes('不支持')" @click="simulateRefresh(row)">{{ isRealMode ? '刷新凭据' : '模拟刷新' }}</ElButton></span></ElTooltip><ElButton text @click="openAccount(row)">刷新详情</ElButton></div></div></template></ElTableColumn>
      </ElTable>
      <div class="pagination-bar"><span>凭据字段仅显示引用与代数</span><span>{{ isRealMode ? '创建、检查与中心吊销使用真实 API；未验证能力保持禁用' : '所有授权、刷新和吊销均为原型模拟' }}</span></div>
    </PanelCard>

    <BaseDrawer v-model="drawerOpen" :title="selectedAccount?.name ?? '存储账号详情'" :subtitle="isRealMode ? '真实授权、范围、配额与节点访问快照' : '授权、范围、配额与节点访问 · DEMO'" width="720px">
      <template v-if="selectedAccount">
        <div class="state-pair"><div><span>中心授权状态</span><StatusTag :status="selectedAccount.centerState" :type="selectedAccount.centerState.includes('已授权') ? 'success' : selectedAccount.centerState.includes('吊销') ? 'neutral' : 'warning'" /></div><div><span>Provider 实际状态</span><strong>{{ selectedAccount.providerState }}</strong></div></div>
        <ElAlert type="info" :closable="false" title="中心标记吊销不等于 Provider 凭据已即时失效，必须保存独立回执或继续核查。" />
        <dl class="description-grid detail-grid-spaced"><div class="description-item"><dt>组织 / 归属</dt><dd>{{ selectedAccount.organization }} · {{ selectedAccount.ownerGroup }}</dd></div><div class="description-item"><dt>Provider</dt><dd>{{ selectedAccount.provider }} {{ selectedAccount.provider === 'fake' ? '· 仅测试' : '' }}</dd></div><div class="description-item"><dt>凭据引用</dt><dd class="code-text">{{ selectedAccount.credentialRef }}</dd></div><div class="description-item"><dt>凭据代数</dt><dd class="code-text">gen {{ selectedAccount.generation ?? '未实现' }}</dd></div><div class="description-item"><dt>授权方式</dt><dd>{{ selectedAccount.authMode }}</dd></div><div class="description-item"><dt>到期时间</dt><dd>{{ selectedAccount.expiresAt }}</dd></div></dl>
        <section class="detail-section"><h3>固定目录</h3><code>{{ selectedAccount.rootName }}</code></section>
        <section class="detail-section"><h3>{{ isRealMode ? '配额（真实快照）' : '配额（模拟）' }}</h3><template v-if="selectedAccount.quotaPercent !== null"><div class="quota-label"><span>{{ selectedAccount.quotaUsed }} / {{ selectedAccount.quotaTotal }}</span><strong>{{ selectedAccount.quotaPercent }}%</strong></div><ElProgress :percentage="selectedAccount.quotaPercent" :status="selectedAccount.quotaPercent >= 85 ? 'warning' : undefined" /></template><ElAlert v-else type="info" :closable="false" title="Provider 未返回配额；显示“暂不可获取”，不按充足或 0 处理。" /></section>
        <section class="detail-section"><h3>刷新健康</h3><ul class="info-list"><li class="info-list__row"><span class="info-list__label">唯一所有者</span><span class="info-list__value">{{ selectedAccount.refreshOwner }}</span></li><li class="info-list__row"><span class="info-list__label">当前状态</span><span class="info-list__value">{{ selectedAccount.refreshState }}</span></li><li class="info-list__row"><span class="info-list__label">最近 / 下次</span><span class="info-list__value">{{ selectedAccount.lastRefresh }}<br>{{ selectedAccount.nextRefresh }}</span></li></ul></section>
        <section class="detail-section"><div class="section-heading"><h3>节点授权（{{ selectedAccount.nodes.length }}）</h3></div><div v-if="selectedAccount.nodes.length" class="node-grants"><div v-for="node in selectedAccount.nodes" :key="node"><span><ElIcon><Link /></ElIcon>{{ nodeLabel(node) }}</span><small>{{ selectedAccount.rootName }} · {{ isRealMode ? '服务端授权范围' : '最小范围（DEMO）' }}</small></div></div><ElEmpty v-else description="当前没有节点授权，不会执行自动备份" :image-size="72" /></section>
        <ElAlert v-if="isRealMode && testResults[selectedAccount.id]" type="info" :closable="false" :title="testResults[selectedAccount.id]" class="test-result" />
      </template>
      <template v-if="selectedAccount" #footer>
        <template v-if="selectedAccount.centerState !== '中心已吊销'">
          <ElTooltip v-if="isRealMode" :disabled="!testDisabledReason(selectedAccount)" :content="testDisabledReason(selectedAccount)"><span><ElButton type="primary" :loading="testingAccountIds.includes(selectedAccount.id)" :disabled="Boolean(testDisabledReason(selectedAccount))" @click="testAccount(selectedAccount)">真实检查</ElButton></span></ElTooltip>
          <ElButton :disabled="isRealMode && selectedAccount.provider !== 'local-fs'" :title="isRealMode && selectedAccount.provider !== 'local-fs' ? '该存储类型的重新授权尚未验证' : undefined" @click="openReauth(selectedAccount)">重新授权</ElButton>
          <ElButton type="danger" plain :disabled="isRealMode && Boolean(cloudRestriction(selectedAccount))" :title="cloudRestriction(selectedAccount) || undefined" @click="openRevoke(selectedAccount)">吊销授权</ElButton>
        </template>
        <ElButton type="danger" :loading="deletingAccount" @click="openDeleteAccount(selectedAccount)">删除存储账号</ElButton>
      </template>
    </BaseDrawer>

    <ElDialog v-model="deleteDialogOpen" title="删除存储账号" width="560px" append-to-body :close-on-click-modal="false" :close-on-press-escape="!deletingAccount" :show-close="!deletingAccount" class="admin-delete-dialog">
      <template v-if="deleteTarget">
        <dl class="description-grid delete-resource-summary">
          <div class="description-item"><dt>存储账号</dt><dd>{{ deleteTarget.name }}</dd></div>
          <div class="description-item"><dt>账号 ID</dt><dd class="code-text">{{ deleteTarget.id }}</dd></div>
        </dl>
        <ElRadioGroup v-model="deleteContents" :disabled="deletingAccount" class="delete-options" aria-label="存储账号删除范围">
          <ElRadio :value="false" data-testid="admin-account-delete-preserve">仅删除存储账号，保留备份内容</ElRadio>
          <ElRadio :value="true" data-testid="admin-account-delete-contents">同时删除账号关联的备份内容</ElRadio>
        </ElRadioGroup>
        <ElAlert v-if="deleteContents" title="关联备份内容将被永久删除，且无法恢复。" type="error" :closable="false" show-icon class="delete-warning" />
        <ElAlert v-if="deleteError" :title="deleteError" type="error" :closable="false" show-icon class="delete-warning" />
      </template>
      <template #footer>
        <ElButton :disabled="deletingAccount" @click="deleteDialogOpen = false">取消</ElButton>
        <ElButton type="danger" :loading="deletingAccount" @click="confirmDeleteAccount">{{ deleteContents ? '确认删除账号及内容' : '确认删除存储账号' }}</ElButton>
      </template>
    </ElDialog>

    <ElDialog v-model="authDialogOpen" :title="isRealMode ? (authMode === 'create' ? '新增真实 local-fs 存储账号' : '请求真实重新授权') : (authMode === 'create' ? '新增 DEMO 存储账号' : '重新授权 DEMO 存储账号')" width="640px" :close-on-click-modal="false">
      <ElAlert v-if="isRealMode" type="warning" :closable="false" :title="authMode === 'create' ? '仅创建 local-fs 本地目录账号；不会收集 token，也不会伪装授权成功。' : '表单仅核对本地账号元数据；重新授权由管理 API 决定，当前不支持时 HTTP 501 会在此展示。'" />
      <ElAlert v-else type="warning" :closable="false" title="此流程不连接真实存储服务，不收集或展示 token；完成仅表示模拟授权状态更新。" />
      <ElAlert v-if="isRealMode && authError" type="error" :closable="false" show-icon :title="authError" class="form-error" />
      <ElForm label-position="top" class="auth-form">
        <ElFormItem label="账号显示名称" required><ElInput v-model="authForm.name" :disabled="authMode === 'reauth'" placeholder="例如：华南生产备份" /></ElFormItem>
        <div class="form-two-columns"><ElFormItem label="Provider"><ElSelect v-model="authForm.provider" class="full-width" :disabled="isRealMode || authMode === 'reauth'"><ElOption v-if="isRealMode" label="local-fs · 本地文件系统（已接入）" value="local-fs" /><template v-else><ElOption label="示例插件 A（演示）" value="demo-plugin-a" /><ElOption label="示例插件 B（演示）" value="demo-plugin-b" /></template></ElSelect></ElFormItem><ElFormItem label="归属用户组"><ElInput v-if="isRealMode" v-model="authForm.ownerGroup" placeholder="例如：平台治理组" /><ElSelect v-else v-model="authForm.ownerGroup" class="full-width"><ElOption label="华东备份组" value="华东备份组" /><ElOption label="恢复演练组" value="恢复演练组" /><ElOption label="平台治理组" value="平台治理组" /></ElSelect></ElFormItem></div>
        <ElFormItem :label="isRealMode ? 'local-fs 仓库根目录（服务端绝对路径）' : '可写根（由 Provider 返回的不透明引用）'" required><ElInput v-if="isRealMode" v-model="authForm.rootRef" class="code-text" placeholder="例如：/srv/backup-repository" /><ElSelect v-else v-model="authForm.rootRef" class="full-width"><ElOption label="demo-root-a · 智能体专属目录" value="demo-root-a" :disabled="authForm.provider === 'fake'" /><ElOption label="demo-root-b · 恢复演练目录" value="demo-root-b" :disabled="authForm.provider === 'fake'" /><ElOption label="demo-root-fake-test · 仅测试" value="demo-root-fake-test" :disabled="authForm.provider !== 'fake'" /></ElSelect></ElFormItem>
        <ElFormItem label="授权节点（至少一个）" required><ElSelect v-model="authForm.nodes" multiple class="full-width" :loading="isRealMode && !Object.keys(realNodeNames).length && !nodesError"><ElOption v-for="(name, id) in isRealMode ? realNodeNames : nodeNames" :key="id" :label="isRealMode ? `${name} · ${id}` : name" :value="id" /></ElSelect></ElFormItem>
        <ElFormItem v-if="!isRealMode" label="授权方式"><ElRadioGroup v-model="authForm.authMethod"><ElRadio value="中心交互授权（DEMO）">中心交互授权（DEMO）</ElRadio><ElRadio value="长期共享授权包（DEMO）">长期共享授权包（风险示例）</ElRadio></ElRadioGroup></ElFormItem>
        <ElAlert v-if="authForm.authMethod.includes('长期')" type="warning" :closable="false" title="共享长期授权包可能允许互刷、踢下线或扩大权限；仅用于风险展示，不是推荐方案。" />
      </ElForm>
      <template #footer><ElButton @click="authDialogOpen = false">取消</ElButton><ElButton type="primary" :loading="authSubmitting" @click="submitAuthorization">{{ isRealMode ? (authMode === 'create' ? '创建真实账号' : '请求重新授权') : (authMode === 'create' ? '完成模拟授权' : '完成模拟重新授权') }}</ElButton></template>
    </ElDialog>

    <ElDialog v-model="revokeOpen" title="吊销存储授权 · 二次确认" width="600px" :close-on-click-modal="false">
      <template v-if="revokeTarget">
        <ElSteps :active="revokeStep - 1" simple class="revoke-steps"><ElStep title="确认影响" /><ElStep title="输入确认" /></ElSteps>
        <div v-if="revokeStep === 1" class="revoke-content"><ElAlert type="warning" :closable="false" :title="`将冻结 ${revokeTarget.name}，并移除 ${revokeTarget.nodes.length} 个节点授权。`" /><ul class="impact-list"><li>中心将停止新授权和自动刷新，相关任务停止新上传。</li><li>Provider 撤销是独立外部操作，结果可能延迟或未知。</li><li>已有备份、审计和恢复索引不会因吊销而删除。</li></ul><ElRadioGroup v-model="revokeProvider" class="provider-revoke-options"><ElRadio :value="true" :disabled="isRealMode" :title="isRealMode ? 'Provider 撤销尚未验证；local-fs 没有可撤销的 OAuth 凭据' : undefined">同时请求 Provider 撤销（状态待独立回执）</ElRadio><ElRadio :value="false">仅中心冻结（Provider 凭据可能仍有效）</ElRadio></ElRadioGroup><ElCheckbox v-model="revokeAcknowledged">我已理解中心与 Provider 状态可能暂时不一致</ElCheckbox></div>
        <div v-else class="revoke-content"><p>当前将分别写入：</p><div class="revoke-state-preview"><span>中心：中心已吊销</span><span>Provider：{{ revokeProvider ? '撤销已请求 · 待回执' : '未请求撤销 · 可能仍有效' }}</span></div><ElFormItem label="请输入“吊销”完成第二次确认" required><ElInput v-model="revokePhrase" placeholder="吊销" autocomplete="off" /></ElFormItem></div>
      </template>
      <ElAlert v-if="isRealMode && revokeError" type="error" :closable="false" show-icon :title="revokeError" class="form-error" />
      <template #footer><ElButton @click="revokeOpen = false">取消</ElButton><ElButton v-if="revokeStep === 2" @click="revokeStep = 1">上一步</ElButton><ElButton v-if="revokeStep === 1" type="primary" :disabled="!revokeAcknowledged" :title="!revokeAcknowledged ? '请先确认理解状态差异' : ''" @click="revokeStep = 2">继续核对</ElButton><ElButton v-else type="danger" :loading="revoking" :disabled="revokePhrase !== '吊销'" :title="revokePhrase !== '吊销' ? '请输入“吊销”' : ''" @click="confirmRevoke">{{ isRealMode ? '确认真实中心吊销' : '确认吊销' }}</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.real-load-error, .form-error, .test-result { margin-bottom: 16px; }
.form-error { margin-top: 14px; }
.account-tabs { padding: 0 20px; border-bottom: 1px solid var(--line); }
.account-tabs :deep(.el-tabs__header) { margin: 0; }
.account-tabs :deep(.el-tabs__nav-wrap::after) { display: none; }
.account-tabs :deep(.el-tabs__item) { height: 52px; }
.account-name { display: block; padding: 0; border: 0; background: none; cursor: pointer; text-align: left; }
.account-name strong, .account-name small { display: block; }
.account-name strong { color: var(--ink); font-weight: 500; }
.account-name small { margin-top: 3px; color: var(--muted); }
.account-name:hover strong { color: var(--accent); }
.quota-label { display: flex; justify-content: space-between; gap: 8px; margin-bottom: 6px; color: var(--ink-secondary); font-size: 13px; }
.quota-label strong { font-variant-numeric: tabular-nums; }
.generation-badge { display: inline-flex; padding: 4px 8px; color: var(--accent); background: var(--accent-soft); border-radius: 5px; font-family: var(--font-mono); font-size: 12px; }
.state-pair { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px; }
.state-pair > div { display: flex; flex-direction: column; gap: 8px; padding: 14px; background: var(--surface-subtle); border: 1px solid var(--line); border-radius: 8px; }
.state-pair > div > span { color: var(--muted); font-size: 13px; }
.detail-grid-spaced { margin-top: 20px; }
.section-heading { display: flex; align-items: center; justify-content: space-between; }
.node-grants { display: grid; gap: 8px; }
.node-grants > div { padding: 12px; border: 1px solid var(--line); border-radius: 7px; }
.node-grants span { display: flex; align-items: center; gap: 7px; font-weight: 500; }
.node-grants small { display: block; margin-top: 5px; color: var(--muted); }
.auth-form { margin-top: 18px; }
.form-two-columns { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.full-width { width: 100%; }
.revoke-steps { margin-bottom: 20px; }
.revoke-content { display: grid; gap: 16px; }
.impact-list { margin: 0; padding-left: 20px; color: var(--ink-secondary); line-height: 1.8; }
.provider-revoke-options { display: grid; gap: 10px; }
.revoke-state-preview { display: grid; gap: 8px; padding: 14px; color: var(--ink-secondary); background: var(--warning-soft); border-radius: 7px; }
.delete-resource-summary { margin: 0 0 18px; }
.delete-options { display: grid; gap: 12px; }
.delete-options :deep(.el-radio) { height: auto; min-height: 32px; white-space: normal; }
.delete-warning { margin-top: 16px; }
@media (max-width: 767px) {
  .account-tabs { padding: 0 12px; }
  .form-two-columns, .state-pair { grid-template-columns: 1fr; gap: 0; }
  .state-pair { gap: 12px; }
}
</style>
