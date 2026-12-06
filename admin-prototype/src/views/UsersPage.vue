<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { isRealMode } from '../config/runtime'
import { apiFetch } from '../services/api'
import { useMediaQuery } from '../composables/useMediaQuery'
import { Download, Key, Plus, Switch } from '@element-plus/icons-vue'
import PageHeader from '../components/PageHeader.vue'
import PanelCard from '../components/PanelCard.vue'
import StatusTag from '../components/StatusTag.vue'
import TableToolbar from '../components/TableToolbar.vue'
import BaseDrawer from '../components/BaseDrawer.vue'
import { downloadCsv, mockInfo, mockSuccess } from '../utils/prototype'
import { formatDateTime } from '../utils/format'

type UserStatus = '正常' | '停用'

interface UserItem {
  id: string
  name: string
  email: string
  isAdmin: boolean
  role: string
  status: UserStatus | string
  createdAt: string
  lastLoginAt: string
}

const isMobile = useMediaQuery('(max-width: 767px)')
const search = ref('')
const statusFilter = ref('全部状态')
const typeFilter = ref('全部类型')
const refreshing = ref(false)
const createOpen = ref(false)
const editOpen = ref(false)
const editSaving = ref(false)
const editError = ref('')
const resetOpen = ref(false)
const resetSaving = ref(false)
const resetError = ref('')
const drawerOpen = ref(false)
const selectedUser = ref<UserItem | null>(null)
const nextDemoUserId = ref(5)

const users = ref<UserItem[]>(isRealMode ? [] : [
  { id: 'demo-u-001', name: '演示·管理员', email: 'demo.admin@example.cn', isAdmin: true, role: 'admin', status: '正常', createdAt: '2026-11-01 09:00:00', lastLoginAt: '2026-11-16 14:32:00' },
  { id: 'demo-u-003', name: '演示·周启', email: 'demo.zhouqi@example.cn', isAdmin: false, role: 'user', status: '正常', createdAt: '2026-11-05 10:12:00', lastLoginAt: '2026-11-16 11:06:00' },
  { id: 'demo-u-004', name: '演示·许宁', email: 'demo.xuning@example.cn', isAdmin: false, role: 'user', status: '停用', createdAt: '2026-11-08 15:40:00', lastLoginAt: '2026-11-12 17:40:00' },
])

const newUser = reactive({ name: '', email: '', password: '', isAdmin: false })
const editForm = reactive({ name: '', isAdmin: false })
const resetForm = reactive({ password: '' })

const filteredUsers = computed(() => users.value.filter((user) => {
  const query = search.value.trim().toLowerCase()
  const matchQuery = !query || `${user.name} ${user.email}`.toLowerCase().includes(query)
  const matchStatus = statusFilter.value === '全部状态' || user.status === statusFilter.value
  const matchType = typeFilter.value === '全部类型' || (typeFilter.value === '管理员' ? user.isAdmin : !user.isAdmin)
  return matchQuery && matchStatus && matchType
}))
const activeAdmins = computed(() => users.value.filter((user) => user.status === '正常' && user.isAdmin))

function isAdminRow(user: UserItem) {
  return user.isAdmin || user.role === 'admin'
}
function isLastAdmin(user: UserItem) {
  return user.status === '正常' && isAdminRow(user) && activeAdmins.value.length === 1
}
async function refresh() {
  refreshing.value = true
  if (!isRealMode) {
    window.setTimeout(() => { refreshing.value = false; mockSuccess('已刷新当前 DEMO 视图') }, 500)
    return
  }
  try {
    const data = await apiFetch<{ items: UserItem[] }>('/api/admin/v1/users')
    if (!Array.isArray(data.items)) throw new Error('用户列表响应缺少 items。')
    users.value = data.items.map(user => ({
      ...user,
      isAdmin: user.isAdmin ?? isAdminRow(user),
      status: (user.status === 'disabled' || user.status === '停用' ? '停用' : '正常') as UserStatus,
      createdAt: formatDateTime(user.createdAt),
      lastLoginAt: user.lastLoginAt ? formatDateTime(user.lastLoginAt) : '尚未登录',
    }))
    if (selectedUser.value) selectedUser.value = users.value.find(user => user.id === selectedUser.value?.id) ?? null
    ElMessage.success('已刷新真实用户列表')
  } catch (error) {
    ElMessage.error(error instanceof Error ? error.message : '加载真实用户列表失败')
  } finally {
    refreshing.value = false
  }
}

function openUser(user: UserItem) {
  selectedUser.value = user
  drawerOpen.value = true
}
function resetCreate() {
  Object.assign(newUser, { name: '', email: '', password: '', isAdmin: false })
}
async function createUser() {
  if (!newUser.name.trim() || !newUser.email.trim() || (isRealMode && newUser.password.length < 6)) {
    mockInfo(isRealMode ? '请填写姓名、邮箱和至少 6 位的初始密码' : '请填写姓名和邮箱')
    return
  }
  if (isRealMode) {
    try {
      await apiFetch('/api/admin/v1/users', {
        method: 'POST',
        json: {
          name: newUser.name.trim(),
          email: newUser.email.trim(),
          password: newUser.password,
          role: newUser.isAdmin ? 'admin' : 'user',
        },
      })
      createOpen.value = false
      resetCreate()
      ElMessage.success('已创建真实用户')
      await refresh()
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '创建真实用户失败')
    }
    return
  }
  users.value.push({
    id: `demo-u-${String(nextDemoUserId.value++).padStart(3, '0')}`,
    name: `演示·${newUser.name.trim()}`,
    email: newUser.email.trim(),
    isAdmin: newUser.isAdmin,
    role: newUser.isAdmin ? 'admin' : 'user',
    status: '正常',
    createdAt: new Date().toISOString().slice(0, 19).replace('T', ' '),
    lastLoginAt: '尚未登录',
  })
  createOpen.value = false
  mockSuccess('已创建 DEMO 用户')
  resetCreate()
}

function openEdit(user: UserItem) {
  selectedUser.value = user
  editForm.name = user.name
  editForm.isAdmin = isAdminRow(user)
  editError.value = ''
  editOpen.value = true
}
async function saveEdit() {
  const user = selectedUser.value
  if (!user || editSaving.value) return
  if (isLastAdmin(user) && !editForm.isAdmin) {
    editError.value = '需要至少保留一位可登录的管理员'
    return
  }
  if (isRealMode) {
    editSaving.value = true
    editError.value = ''
    try {
      await apiFetch(`/api/admin/v1/users/${encodeURIComponent(user.id)}`, {
        method: 'PATCH',
        json: { name: editForm.name.trim(), role: editForm.isAdmin ? 'admin' : 'user' },
      })
      editOpen.value = false
      ElMessage.success('用户信息已保存')
      await refresh()
    } catch (error) {
      editError.value = error instanceof Error ? error.message : '保存用户信息失败'
    } finally {
      editSaving.value = false
    }
    return
  }
  user.name = editForm.name.trim()
  user.isAdmin = editForm.isAdmin
  user.role = editForm.isAdmin ? 'admin' : 'user'
  editOpen.value = false
  mockSuccess('已保存 DEMO 用户信息')
}

function openReset(user: UserItem) {
  selectedUser.value = user
  resetForm.password = ''
  resetError.value = ''
  resetOpen.value = true
}
async function saveReset() {
  const user = selectedUser.value
  if (!user || resetSaving.value) return
  if (resetForm.password.length < 6) {
    resetError.value = '新密码至少需要 6 位'
    return
  }
  if (isRealMode) {
    resetSaving.value = true
    try {
      await apiFetch(`/api/admin/v1/users/${encodeURIComponent(user.id)}`, {
        method: 'PATCH',
        json: { password: resetForm.password },
      })
      resetOpen.value = false
      ElMessage.success('密码已重置，该用户全部会话已撤销')
      await refresh()
    } catch (error) {
      resetError.value = error instanceof Error ? error.message : '重置密码失败'
    } finally {
      resetSaving.value = false
    }
    return
  }
  resetOpen.value = false
  mockSuccess('已重置 DEMO 用户密码')
}

async function toggleUser(user: UserItem) {
  if (user.status === '正常' && isLastAdmin(user)) {
    mockInfo('不能停用最后一名可登录管理员')
    return
  }
  try {
    await ElMessageBox.confirm(user.status === '正常' ? `停用后「${user.name}」将无法登录，现有会话全部失效。` : `恢复「${user.name}」的登录能力。`, user.status === '正常' ? '停用用户' : '启用用户', { type: 'warning', confirmButtonText: '确认', cancelButtonText: '取消' })
  } catch { return }
  if (isRealMode) {
    try {
      await apiFetch(`/api/admin/v1/users/${encodeURIComponent(user.id)}`, {
        method: 'PATCH',
        json: { enabled: user.status !== '正常' },
      })
      ElMessage.success(`已${user.status === '正常' ? '停用' : '启用'}真实用户`)
      await refresh()
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '更新用户状态失败')
    }
    return
  }
  user.status = user.status === '正常' ? '停用' : '正常'
  mockSuccess(`已${user.status === '正常' ? '启用' : '停用'} DEMO 用户`)
}

async function removeUser(user: UserItem) {
  if (isLastAdmin(user)) {
    mockInfo('无法删除最后一名可登录管理员')
    return
  }
  try {
    await ElMessageBox.confirm(`删除「${user.name}」将撤销其全部会话并移除账号，历史审计保留。`, '删除用户', { type: 'warning', confirmButtonText: '确认删除', cancelButtonText: '取消' })
  } catch { return }
  if (isRealMode) {
    try {
      await apiFetch(`/api/admin/v1/users/${encodeURIComponent(user.id)}`, { method: 'DELETE' })
      drawerOpen.value = false
      ElMessage.success('已删除真实用户')
      await refresh()
    } catch (error) {
      ElMessage.error(error instanceof Error ? error.message : '删除用户失败')
    }
    return
  }
  users.value = users.value.filter((item) => item.id !== user.id)
  drawerOpen.value = false
  mockSuccess('已删除 DEMO 用户')
}

function exportCurrent() {
  const rows = filteredUsers.value.map(user => [user.email, user.name, user.isAdmin ? '管理员' : '普通用户', user.status, user.createdAt, user.lastLoginAt])
  downloadCsv('users.csv', ['邮箱', '名称', '是否管理员', '账号状态', '创建时间', '最近登录'], rows)
}

onMounted(() => { if (isRealMode) void refresh() })
</script>

<template>
  <div class="users-page">
    <PageHeader title="用户管理">
      <template #actions>
        <ElButton :icon="Download" @click="exportCurrent">导出当前视图</ElButton>
        <ElButton type="primary" :icon="Plus" @click="createOpen = true">新增用户</ElButton>
      </template>
    </PageHeader>

    <PanelCard flush>
      <TableToolbar v-model:search="search" placeholder="搜索姓名或邮箱" :refreshing="refreshing" @refresh="refresh">
        <template #filters>
          <ElSelect v-model="statusFilter" aria-label="筛选账号状态">
            <ElOption label="全部状态" value="全部状态" /><ElOption label="正常" value="正常" /><ElOption label="停用" value="停用" />
          </ElSelect>
          <ElSelect v-model="typeFilter" aria-label="筛选账号类型">
            <ElOption label="全部类型" value="全部类型" /><ElOption label="管理员" value="管理员" /><ElOption label="普通用户" value="普通用户" />
          </ElSelect>
        </template>
      </TableToolbar>

      <ElTable :data="filteredUsers" row-key="id">
        <ElTableColumn label="用户邮箱" min-width="200" show-overflow-tooltip><template #default="{ row }"><button class="text-link cell-main" @click="openUser(row)">{{ row.email }}</button></template></ElTableColumn>
        <ElTableColumn label="名称" min-width="140" show-overflow-tooltip><template #default="{ row }"><span class="cell-main">{{ row.name }}</span></template></ElTableColumn>
        <ElTableColumn label="是否管理员" width="110"><template #default="{ row }"><StatusTag :status="isAdminRow(row) ? '管理员' : '普通用户'" :type="isAdminRow(row) ? 'primary' : 'neutral'" /></template></ElTableColumn>
        <ElTableColumn label="账号状态" width="100"><template #default="{ row }"><StatusTag :status="row.status" :type="row.status === '正常' ? 'success' : 'neutral'" /></template></ElTableColumn>
        <ElTableColumn label="创建时间" width="170" prop="createdAt" />
        <ElTableColumn label="最近登录" width="170" prop="lastLoginAt" />
        <ElTableColumn label="操作" width="340" :fixed="isMobile ? false : 'right'">
          <template #default="{ row }"><div class="table-actions">
            <ElButton text type="primary" @click="openEdit(row)">编辑</ElButton>
            <ElButton text type="primary" :icon="Switch" @click="toggleUser(row)">{{ row.status === '正常' ? '停用' : '启用' }}</ElButton>
            <ElButton text type="primary" :icon="Key" @click="openReset(row)">重置密码</ElButton>
            <ElTooltip :disabled="!isLastAdmin(row)" content="至少保留一位可登录的管理员"><span><ElButton text type="danger" :disabled="isLastAdmin(row)" @click="removeUser(row)">删除</ElButton></span></ElTooltip>
          </div></template>
        </ElTableColumn>
        <template #empty><ElEmpty :description="isRealMode ? '没有匹配的真实用户' : '没有匹配的 DEMO 用户'" /></template>
      </ElTable>
      <div class="pagination-bar"><span>共 {{ filteredUsers.length }} 个用户</span></div>
    </PanelCard>

    <BaseDrawer v-model="drawerOpen" :title="selectedUser ? `${selectedUser.name} · 用户详情` : '用户详情'" :width="isMobile ? '94%' : '560px'">
      <template v-if="selectedUser">
        <dl class="description-grid">
          <div class="description-item"><dt>邮箱</dt><dd>{{ selectedUser.email }}</dd></div>
          <div class="description-item"><dt>名称</dt><dd>{{ selectedUser.name }}</dd></div>
          <div class="description-item"><dt>账号类型</dt><dd><StatusTag :status="isAdminRow(selectedUser) ? '管理员' : '普通用户'" :type="isAdminRow(selectedUser) ? 'primary' : 'neutral'" /></dd></div>
          <div class="description-item"><dt>账号状态</dt><dd><StatusTag :status="selectedUser.status" :type="selectedUser.status === '正常' ? 'success' : 'neutral'" /></dd></div>
          <div class="description-item"><dt>创建时间</dt><dd>{{ selectedUser.createdAt }}</dd></div>
          <div class="description-item"><dt>最近登录</dt><dd>{{ selectedUser.lastLoginAt }}</dd></div>
        </dl>
        <ElAlert v-if="isAdminRow(selectedUser)" title="管理员管理全部用户及其节点、存储账号和存储类型；普通用户仅访问自己拥有的资源。" type="info" :closable="false" show-icon class="drawer-alert" />
      </template>
      <template #footer>
        <ElButton @click="drawerOpen = false">关闭</ElButton>
        <ElButton v-if="selectedUser" type="primary" @click="openEdit(selectedUser)">编辑</ElButton>
        <ElButton v-if="selectedUser" :icon="Key" @click="openReset(selectedUser)">重置密码</ElButton>
      </template>
    </BaseDrawer>

    <ElDialog v-model="createOpen" title="新增用户" width="520px" @closed="resetCreate">
      <ElForm label-position="top" @submit.prevent="createUser">
        <ElFormItem label="姓名" required><ElInput v-model="newUser.name" placeholder="例如：陈晨" /></ElFormItem>
        <ElFormItem label="邮箱" required><ElInput v-model="newUser.email" placeholder="chen@example.cn" /></ElFormItem>
        <template v-if="isRealMode">
          <ElFormItem label="初始密码" required><ElInput v-model="newUser.password" type="password" autocomplete="new-password" placeholder="至少 6 位，仅本次创建使用" /></ElFormItem>
          <ElFormItem><ElCheckbox v-model="newUser.isAdmin">设为管理员</ElCheckbox></ElFormItem>
          <ElAlert type="info" :closable="false" title="普通用户创建并管理自己的资源；管理员管理全局资源。" />
        </template>
        <template v-else>
          <ElFormItem><ElCheckbox v-model="newUser.isAdmin">设为管理员</ElCheckbox></ElFormItem>
          <ElAlert type="info" :closable="false" title="创建仅改变本地原型数据，不创建真实账号。" />
        </template>
      </ElForm>
      <template #footer><ElButton @click="createOpen = false">取消</ElButton><ElButton type="primary" @click="createUser">创建用户</ElButton></template>
    </ElDialog>

    <ElDialog v-model="editOpen" :title="`编辑用户 · ${selectedUser?.name ?? ''}`" width="520px" :close-on-click-modal="false">
      <template v-if="selectedUser">
        <ElForm label-position="top" @submit.prevent="saveEdit">
          <ElFormItem label="邮箱"><ElInput :model-value="selectedUser.email" readonly /></ElFormItem>
          <ElFormItem label="名称" required><ElInput v-model="editForm.name" maxlength="200" :disabled="editSaving" /></ElFormItem>
          <ElFormItem><ElCheckbox v-model="editForm.isAdmin" :disabled="editSaving || (isLastAdmin(selectedUser) && editForm.isAdmin)">设为管理员</ElCheckbox></ElFormItem>
        </ElForm>
        <ElAlert v-if="isLastAdmin(selectedUser)" type="warning" :closable="false" show-icon title="需要至少保留一位可登录的管理员。" class="drawer-alert" />
        <ElAlert v-if="editError" :title="editError" type="error" :closable="false" show-icon class="drawer-alert" />
      </template>
      <template #footer><ElButton :disabled="editSaving" @click="editOpen = false">取消</ElButton><ElButton type="primary" :loading="editSaving" @click="saveEdit">保存</ElButton></template>
    </ElDialog>

    <ElDialog v-model="resetOpen" :title="`重置密码 · ${selectedUser?.name ?? ''}`" width="480px" :close-on-click-modal="false">
      <ElForm label-position="top" @submit.prevent="saveReset">
        <ElFormItem label="新密码" required><ElInput v-model="resetForm.password" type="password" autocomplete="new-password" placeholder="至少 6 位" /></ElFormItem>
      </ElForm>
      <ElAlert v-if="isRealMode" type="info" :closable="false" show-icon title="重置后该用户的全部现有会话失效，需要用新密码重新登录。" />
      <ElAlert v-if="resetError" :title="resetError" type="error" :closable="false" show-icon />
      <template #footer><ElButton :disabled="resetSaving" @click="resetOpen = false">取消</ElButton><ElButton type="primary" :loading="resetSaving" @click="saveReset">重置密码</ElButton></template>
    </ElDialog>
  </div>
</template>

<style scoped>
.text-link { padding: 0; border: 0; background: none; cursor: pointer; text-align: left; }
.drawer-alert { margin-top: 16px; }
</style>
