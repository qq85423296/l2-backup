<script setup lang="ts">
import { computed, nextTick, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { FormInstance, FormRules } from 'element-plus'
import {
  Avatar,
  CircleCheck,
  Monitor,
} from '@element-plus/icons-vue'
import PageHeader from '../../components/PageHeader.vue'
import PanelCard from '../../components/PanelCard.vue'
import StatusTag from '../../components/StatusTag.vue'
import TableToolbar from '../../components/TableToolbar.vue'
import { useMediaQuery } from '../../composables/useMediaQuery'
import { mockInfo, mockSuccess } from '../../utils/prototype'
import { workspaceState } from '../../stores/workspace'
import type { SessionItem } from '../../stores/workspace'
import { ElMessage } from 'element-plus'
import { isRealMode } from '../../config/runtime'
import { apiFetch } from '../../services/api'
import { clearLiveSession, refreshWorkspace } from '../../stores/live'

interface SecurityActionResponse {
  requiresLogin: boolean
}

const router = useRouter()
const isMobile = useMediaQuery('(max-width: 767px)')
const passwordFormRef = ref<FormInstance>()
const passwordCheckedAt = ref('')
const passwordSubmitting = ref(false)
const passwordForm = reactive({ currentPassword: '', newPassword: '', confirmPassword: '' })
const passwordRules: FormRules = {
  currentPassword: [{ required: true, message: isRealMode ? '请输入当前密码验证身份' : '请输入当前密码以演示表单校验', trigger: 'blur' }],
  newPassword: [
    { required: true, message: '请输入新密码', trigger: 'blur' },
    { min: 6, max: 64, message: '新密码需为 6–64 个字符', trigger: 'blur' },
    {
      validator: (_rule, value: string, callback) => {
        if (isRealMode && value && value.length < 6) callback(new Error('真实新密码至少需要 6 个字符'))
        else if (value && (!/[A-Za-z]/.test(value) || !/\d/.test(value))) callback(new Error(isRealMode ? '新密码需同时包含字母和数字' : 'DEMO 规则要求同时包含字母和数字'))
        else if (value && value === passwordForm.currentPassword) callback(new Error('新密码不能与当前密码相同'))
        else callback()
      },
      trigger: 'blur',
    },
  ],
  confirmPassword: [
    { required: true, message: '请再次输入新密码', trigger: 'blur' },
    {
      validator: (_rule, value: string, callback) => {
        if (value !== passwordForm.newPassword) callback(new Error('两次输入的新密码不一致'))
        else callback()
      },
      trigger: 'blur',
    },
  ],
}
const sessionSearch = ref('')
const sessionTypeFilter = ref('全部会话')
const sessionRefreshing = ref(false)
const revokeOpen = ref(false)
const revokeTarget = ref<SessionItem | null>(null)
const activitySearch = ref('')
const activityResultFilter = ref('全部结果')
const activityRefreshing = ref(false)

const filteredSessions = computed(() => {
  const keyword = sessionSearch.value.trim().toLowerCase()
  return workspaceState.sessions.filter((session) => {
    const matchesKeyword = !keyword || `${session.id} ${session.device} ${session.ip} ${session.lastActive}`.toLowerCase().includes(keyword)
    const matchesType = sessionTypeFilter.value === '全部会话'
      || (sessionTypeFilter.value === '仅当前会话' ? session.current : !session.current)
    return matchesKeyword && matchesType
  })
})
const activityResults = computed(() => ['全部结果', ...new Set(workspaceState.activities.map(activity => activity.result))])
const filteredActivities = computed(() => {
  const keyword = activitySearch.value.trim().toLowerCase()
  return workspaceState.activities.filter((activity) => {
    const matchesKeyword = !keyword || `${activity.id} ${activity.action} ${activity.resource} ${activity.requestId}`.toLowerCase().includes(keyword)
    const matchesResult = activityResultFilter.value === '全部结果' || activity.result === activityResultFilter.value
    return matchesKeyword && matchesResult
  })
})

function securityError(error: unknown, fallback: string) {
  return error instanceof Error ? error.message : fallback
}

function redirectForSecurityChange(requiresLogin: boolean) {
  if (!isRealMode || !requiresLogin) return
  clearLiveSession()
  void router.replace({ path: '/login', query: { reason: 'security-changed' } })
}

function clearPasswordForm() {
  passwordForm.currentPassword = ''
  passwordForm.newPassword = ''
  passwordForm.confirmPassword = ''
  nextTick(() => passwordFormRef.value?.clearValidate())
}

async function submitPassword() {
  if (!isRealMode) return validatePasswordDemo()
  if (!passwordFormRef.value || passwordSubmitting.value) return
  const valid = await passwordFormRef.value.validate().catch(() => false)
  if (!valid) return
  passwordSubmitting.value = true
  try {
    const result = await apiFetch<SecurityActionResponse>('/api/v1/auth/password', {
      method: 'POST',
      json: {
        currentPassword: passwordForm.currentPassword,
        newPassword: passwordForm.newPassword,
      },
    })
    clearPasswordForm()
    ElMessage.success('真实密码已修改，所有会话已撤销')
    redirectForSecurityChange(result.requiresLogin)
  } catch (error) {
    passwordForm.currentPassword = ''
    ElMessage.error(securityError(error, '修改真实密码失败'))
  } finally {
    passwordSubmitting.value = false
  }
}

async function validatePasswordDemo() {
  if (isRealMode || !passwordFormRef.value) return
  const valid = await passwordFormRef.value.validate().catch(() => false)
  if (!valid) return
  passwordCheckedAt.value = '2026-11-17 09:48（仅前端 DEMO 校验）'
  passwordForm.currentPassword = ''
  passwordForm.newPassword = ''
  passwordForm.confirmPassword = ''
  nextTick(() => passwordFormRef.value?.clearValidate())
  mockInfo('DEMO 表单校验通过：未校验真实当前密码、未修改密码，也未撤销任何会话')
}

function openRevoke(session: SessionItem) {
  if (session.current) {
    mockInfo(isRealMode ? '当前会话不可从此列表撤销，请使用退出登录结束当前会话。' : '当前会话不可从此列表撤销；本原型不会提供当前会话自撤销操作')
    return
  }
  revokeTarget.value = session
  revokeOpen.value = true
}

const revoking = ref(false)
async function confirmRevoke() {
  const target = revokeTarget.value
  if (!target || target.current) return
  if (isRealMode) {
    revoking.value = true
    try {
      await apiFetch(`/api/v1/auth/sessions/${encodeURIComponent(target.id)}`, { method: 'DELETE' })
      await refreshWorkspace()
      revokeOpen.value = false
      revokeTarget.value = null
      ElMessage.success('真实非当前会话已撤销')
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '撤销真实会话失败')
    } finally {
      revoking.value = false
    }
    return
  }
  const index = workspaceState.sessions.findIndex(session => session.id === target.id && !session.current)
  if (index < 0) {
    revokeOpen.value = false
    mockInfo('该 DEMO 会话已不在活动列表中')
    return
  }
  workspaceState.sessions.splice(index, 1)
  workspaceState.activities.unshift({
    id: `DEMO-ACT-REVOKE-${target.id}`,
    time: '2026-11-17 09:48',
    action: '撤销其他活动会话',
    resource: target.device,
    result: '已撤销 DEMO 会话',
    requestId: `demo-req-revoke-${target.id}`,
  })
  revokeOpen.value = false
  revokeTarget.value = null
  mockSuccess('已从共享 DEMO 状态撤销该会话，未操作真实登录服务')
}

async function refreshSessions() {
  if (!isRealMode) {
    sessionRefreshing.value = true
    window.setTimeout(() => { sessionRefreshing.value = false; mockSuccess('已刷新本地 DEMO 会话视图') }, 450)
    return
  }
  sessionRefreshing.value = true
  try { await refreshWorkspace(); ElMessage.success('已刷新真实会话快照') }
  catch (error) { ElMessage.error(error instanceof Error ? error.message : '刷新真实会话失败') }
  finally { sessionRefreshing.value = false }
}

async function refreshActivities() {
  if (!isRealMode) {
    activityRefreshing.value = true
    window.setTimeout(() => { activityRefreshing.value = false; mockSuccess('已刷新本地 DEMO 活动视图') }, 450)
    return
  }
  activityRefreshing.value = true
  try { await refreshWorkspace(); ElMessage.success('已刷新真实个人操作记录') }
  catch (error) { ElMessage.error(error instanceof Error ? error.message : '刷新真实操作记录失败') }
  finally { activityRefreshing.value = false }
}
</script>

<template>
  <div class="settings-page">
    <PageHeader title="个人设置" />

    <div class="settings-grid">
      <PanelCard title="内部身份" subtitle="只读资料；姓名、邮箱、角色与资源范围由管理员维护。">
        <div class="profile-heading"><span class="profile-avatar"><ElIcon :size="24"><Avatar /></ElIcon></span><div><h3>{{ workspaceState.profile.name }}</h3><p>{{ workspaceState.profile.email }}</p></div><StatusTag status="内部用户" type="info" /></div>
        <dl class="description-grid profile-details">
          <div class="description-item"><dt>所属组织</dt><dd>{{ workspaceState.profile.organization }}</dd></div>
          <div class="description-item"><dt>分配角色</dt><dd>{{ workspaceState.profile.role }}</dd></div>
          <div class="description-item profile-wide"><dt>资源范围</dt><dd>{{ workspaceState.profile.scope }}</dd></div>
        </dl>
      </PanelCard>

      <PanelCard title="登录密码" :subtitle="isRealMode ? '通过当前密码验证后修改；成功后需要重新登录。' : '只演示表单校验，不校验或修改真实密码。'">
        <ElForm ref="passwordFormRef" :model="passwordForm" :rules="passwordRules" label-position="top" @submit.prevent="submitPassword">
          <ElFormItem :label="isRealMode ? '当前密码' : '当前密码（DEMO 输入）'" prop="currentPassword"><ElInput v-model="passwordForm.currentPassword" type="password" show-password autocomplete="current-password" :placeholder="isRealMode ? '输入当前密码' : '仅用于演示必填校验'" :disabled="passwordSubmitting" /></ElFormItem>
          <ElFormItem :label="isRealMode ? '新密码' : '新密码（DEMO 输入）'" prop="newPassword"><ElInput v-model="passwordForm.newPassword" type="password" show-password autocomplete="new-password" placeholder="6–64 位，包含字母和数字" :disabled="passwordSubmitting" /></ElFormItem>
          <ElFormItem label="确认新密码" prop="confirmPassword"><ElInput v-model="passwordForm.confirmPassword" type="password" show-password autocomplete="new-password" placeholder="再次输入新密码" :disabled="passwordSubmitting" /></ElFormItem>
          <ElButton native-type="submit" type="primary" class="password-submit" :loading="passwordSubmitting" :disabled="passwordSubmitting">{{ isRealMode ? '修改密码并重新登录' : '验证 DEMO 密码表单' }}</ElButton>
        </ElForm>
        <p v-if="passwordCheckedAt" class="demo-result"><CircleCheck :size="15" /> 最近校验：{{ passwordCheckedAt }}；未改密。</p>
      </PanelCard>
    </div>

    <PanelCard title="活动会话" :subtitle="isRealMode ? '真实活动会话；仅非当前会话可撤销，操作后立即刷新快照。' : '仅非当前会话可撤销；操作直接修改共享 DEMO sessions 并记录个人活动。'" flush class="table-panel">
      <TableToolbar v-model:search="sessionSearch" placeholder="搜索设备、IP、会话 ID 或活跃时间" :refreshing="sessionRefreshing" @refresh="refreshSessions">
        <template #filters><ElSelect v-model="sessionTypeFilter" aria-label="按会话类型筛选"><ElOption label="全部会话" value="全部会话" /><ElOption label="仅当前会话" value="仅当前会话" /><ElOption label="仅其他会话" value="仅其他会话" /></ElSelect></template>
        <template #actions><ElButton @click="sessionSearch = ''; sessionTypeFilter = '全部会话'">重置筛选</ElButton></template>
      </TableToolbar>
      <ElTable :data="filteredSessions" row-key="id">
        <ElTableColumn label="设备 / 会话" min-width="285">
          <template #default="{ row }"><span class="session-device"><ElIcon><Monitor /></ElIcon><span><strong>{{ row.device }}</strong><small class="code-text">{{ row.id }}</small></span></span></template>
        </ElTableColumn>
        <ElTableColumn prop="ip" :label="isRealMode ? '来源 IP' : '来源 IP（DEMO）'" min-width="190" />
        <ElTableColumn prop="lastActive" label="最近活跃" min-width="170" />
        <ElTableColumn label="会话类型" width="125"><template #default="{ row }"><StatusTag :status="row.current ? '当前会话' : '其他会话'" :type="row.current ? 'success' : 'neutral'" /></template></ElTableColumn>
        <ElTableColumn label="操作" width="135" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }"><ElTooltip :disabled="!row.current" content="当前会话不可从此列表撤销" placement="top"><span><ElButton text type="danger" :disabled="row.current" @click="openRevoke(row)">撤销会话</ElButton></span></ElTooltip></template>
        </ElTableColumn>
        <template #empty><ElEmpty :description="isRealMode ? '当前筛选下没有真实活动会话' : '当前筛选下没有 DEMO 活动会话'" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredSessions.length }} 个会话</span></div>
    </PanelCard>

    <PanelCard title="个人操作记录" :subtitle="isRealMode ? '来自真实工作区快照的脱敏个人操作记录。' : '共享 workspaceState.activities；均为脱敏 DEMO 记录。'" flush>
      <TableToolbar v-model:search="activitySearch" placeholder="搜索动作、资源、活动或请求 ID" :refreshing="activityRefreshing" @refresh="refreshActivities">
        <template #filters><ElSelect v-model="activityResultFilter" aria-label="按活动结果筛选"><ElOption v-for="result in activityResults" :key="result" :label="result" :value="result" /></ElSelect></template>
        <template #actions><ElButton @click="activitySearch = ''; activityResultFilter = '全部结果'">重置筛选</ElButton></template>
      </TableToolbar>
      <ElTable :data="filteredActivities" row-key="id">
        <ElTableColumn label="时间 / 活动 ID" min-width="205"><template #default="{ row }"><span class="numeric">{{ row.time }}</span><span class="cell-sub code-text">{{ row.id }}</span></template></ElTableColumn>
        <ElTableColumn prop="action" label="动作" min-width="165" />
        <ElTableColumn prop="resource" label="资源" min-width="260" show-overflow-tooltip />
        <ElTableColumn label="结果" min-width="165"><template #default="{ row }"><StatusTag :status="row.result" :type="/失败|拒绝/.test(row.result) ? 'danger' : /待/.test(row.result) ? 'warning' : 'info'" /></template></ElTableColumn>
        <ElTableColumn label="请求 ID" min-width="220"><template #default="{ row }"><span class="code-text">{{ row.requestId }}</span></template></ElTableColumn>
        <template #empty><ElEmpty :description="isRealMode ? '当前筛选下没有真实个人操作记录' : '当前筛选下没有 DEMO 个人操作记录'" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredActivities.length }} 条记录</span></div>
    </PanelCard>

    <ElDialog v-model="revokeOpen" :title="isRealMode ? '撤销其他真实会话' : '撤销其他 DEMO 会话'" width="500px">
      <p v-if="revokeTarget" class="dialog-copy">{{ isRealMode ? '将通过真实认证 API 撤销' : '将从共享活动会话中移除' }}「{{ revokeTarget.device }}」（{{ revokeTarget.ip }}）{{ isRealMode ? '，随后刷新会话与活动快照。' : '，并新增一条个人 DEMO 活动记录。' }}</p>
      <ElAlert type="warning" :closable="false" :title="isRealMode ? '仅允许撤销非当前会话；当前会话不会通过此流程撤销。' : '此操作不连接真实登录服务；当前会话永远不会通过此流程撤销。'" />
      <template #footer><ElButton @click="revokeOpen = false">取消</ElButton><ElButton type="danger" :loading="revoking" @click="confirmRevoke">{{ isRealMode ? '确认撤销真实会话' : '确认撤销 DEMO 会话' }}</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.page-alert { margin-bottom: 20px; }
.settings-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; margin-bottom: 20px; }
.profile-heading { display: flex; align-items: center; gap: 12px; padding-bottom: 20px; border-bottom: 1px solid var(--line); }
.profile-avatar { display: grid; place-items: center; width: 48px; height: 48px; flex: 0 0 48px; color: var(--accent); background: var(--accent-soft); border-radius: 50%; }
.profile-heading > div { flex: 1; min-width: 0; }
.profile-heading h3 { font-size: 16px; }
.profile-heading p { margin-top: 3px; color: var(--muted); overflow-wrap: anywhere; }
.profile-details { margin-top: 20px; }
.profile-wide { grid-column: 1 / -1; }
.password-alert { margin: 0 0 16px; padding-bottom: 16px; color: var(--warning); border-bottom: 1px solid var(--line); font-size: 13px; line-height: 1.65; }
.password-alert strong { font-weight: 600; }
.password-submit { margin-top: 4px; }
.demo-result { display: flex; align-items: center; gap: 6px; margin-top: 12px; color: var(--success); font-size: 12px; }
.table-panel { margin-bottom: 20px; }
.session-device { display: flex; align-items: center; gap: 10px; }
.session-device > .el-icon { width: 32px; height: 32px; color: var(--info); background: var(--info-soft); border-radius: 7px; }
.session-device strong, .session-device small { display: block; }
.session-device strong { color: var(--ink); font-weight: 500; }
.session-device small { margin-top: 3px; color: var(--muted); }
.dialog-copy { margin-bottom: 16px; color: var(--ink-secondary); line-height: 1.7; }
@media (max-width: 1100px) {
  .settings-grid { grid-template-columns: 1fr; }
}
@media (max-width: 767px) {
  .profile-heading { align-items: flex-start; flex-wrap: wrap; }
  .password-submit, .el-dialog__footer .el-button { width: 100%; min-height: 44px; }
}
</style>
