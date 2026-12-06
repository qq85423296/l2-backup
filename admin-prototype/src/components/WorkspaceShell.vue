<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ArrowDown, Bell, Close, Fold, Expand, Menu as MenuIcon, Search, User, Setting, SwitchButton,
} from '@element-plus/icons-vue'
import SidebarNav from './SidebarNav.vue'
import StatusTag from './StatusTag.vue'
import { workspaceMenuItems, workspaceMenuSections } from '../config/workspaceMenu'
import { workspaceState } from '../stores/workspace'
import { useMediaQuery } from '../composables/useMediaQuery'
import { isRealMode } from '../config/runtime'
import {
  liveState,
  logoutLiveSession,
  refreshWorkspace,
  startWorkspacePolling,
} from '../stores/live'

const route = useRoute()
const router = useRouter()
const collapsed = ref(false)
const mobileOpen = ref(false)
const searchOpen = ref(false)
const searchQuery = ref('')
const isMobile = useMediaQuery('(max-width: 767px)')
const currentTitle = computed(() => workspaceMenuItems.find((item) => item.path === route.path)?.label ?? '用户工作台')
const displayName = computed(() => isRealMode
  ? workspaceState.profile.name || liveState.user?.name || liveState.user?.email || '内部用户'
  : '演示·周启')
const organizationLabel = computed(() => isRealMode
  ? `${workspaceState.profile.organization || '内部组织'} · 真实环境`
  : '默认组织 · 内部使用')
const workspaceViewReady = computed(() => !isRealMode || liveState.workspaceReady)
const workspacePlaceholder = computed(() => liveState.workspaceError
  ? `真实工作区加载失败：${liveState.workspaceError}`
  : '正在加载真实工作区快照…')
const pendingAlerts = computed(() => workspaceState.alerts.filter((alert) => ['未处理', '跟进中'].includes(alert.status)))
const searchResults = computed(() => {
  const query = searchQuery.value.trim().toLowerCase()
  return query ? workspaceMenuItems.filter((item) => `${item.label} ${item.section}`.toLowerCase().includes(query)) : workspaceMenuItems
})

function openSearch() {
  searchOpen.value = true
  searchQuery.value = ''
}
function navigate(path: string) {
  searchOpen.value = false
  mobileOpen.value = false
  void router.push(path)
}
let logoutInFlight = false
async function logout() {
  if (!isRealMode) {
    sessionStorage.removeItem('backup-demo-session')
    void router.push('/login')
    return
  }
  if (logoutInFlight) return
  logoutInFlight = true
  try {
    await logoutLiveSession()
  } catch {
    // Local state is still cleared in finally inside logoutLiveSession.
  } finally {
    logoutInFlight = false
    void router.replace('/login')
  }
}
async function retryWorkspace() {
  await refreshWorkspace().catch(() => undefined)
}
function onKeydown(event: KeyboardEvent) {
  const target = event.target as HTMLElement | null
  const isTyping = target?.matches('input, textarea, [contenteditable="true"]')
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault()
    openSearch()
  } else if (event.key === '/' && !isTyping) {
    event.preventDefault()
    openSearch()
  }
}
watch(() => route.fullPath, () => { mobileOpen.value = false })
let stopWorkspacePolling: (() => void) | undefined
onMounted(() => {
  window.addEventListener('keydown', onKeydown)
  if (isRealMode) stopWorkspacePolling = startWorkspacePolling()
})
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown)
  stopWorkspacePolling?.()
})
</script>

<template>
  <div class="app-shell workspace-shell" :class="{ 'app-shell--collapsed': collapsed }">
    <a class="skip-link" href="#main-content">跳转到主内容</a>
    <aside v-if="!isMobile" class="app-sidebar">
      <SidebarNav :collapsed="collapsed" :items="workspaceMenuItems" :sections="workspaceMenuSections" area="workspace" />
    </aside>
    <ElDrawer v-model="mobileOpen" direction="ltr" size="280px" :with-header="false" class="mobile-nav-drawer">
      <SidebarNav mobile :items="workspaceMenuItems" :sections="workspaceMenuSections" area="workspace" @navigate="mobileOpen = false" />
    </ElDrawer>

    <div class="app-frame">
      <header class="topbar">
        <div class="topbar__leading">
          <ElButton text class="topbar__icon" :aria-label="isMobile ? '打开菜单' : collapsed ? '展开侧栏' : '收起侧栏'" @click="isMobile ? mobileOpen = true : collapsed = !collapsed">
            <ElIcon :size="20"><MenuIcon v-if="isMobile" /><Expand v-else-if="collapsed" /><Fold v-else /></ElIcon>
          </ElButton>
          <div class="topbar__context">
            <strong>{{ currentTitle }}</strong>
            <span class="topbar__divider" />
            <span class="org-button workspace-org">{{ organizationLabel }}</span>
          </div>
        </div>
        <div class="topbar__actions">
          <button class="global-search" aria-label="搜索用户菜单" title="搜索用户菜单（Ctrl K）" @click="openSearch">
            <ElIcon><Search /></ElIcon><span>搜索用户菜单</span><kbd>Ctrl K</kbd>
          </button>
          <ElPopover placement="bottom-end" :width="360" trigger="click" popper-class="notification-popover">
            <template #reference>
              <ElButton text class="topbar__icon" aria-label="查看通知"><ElBadge :value="pendingAlerts.length" :max="99"><ElIcon :size="19"><Bell /></ElIcon></ElBadge></ElButton>
            </template>
            <div class="notification-head"><strong>待处理通知</strong><span>{{ pendingAlerts.length }} 条未读</span></div>
            <button v-for="alert in pendingAlerts.slice(0, 4)" :key="alert.id" class="notification-item" @click="navigate(alert.route)">
              <StatusTag :status="alert.level === '高' ? '高优先级' : alert.status" :type="alert.tone" />
              <div><strong>{{ alert.title }}</strong><span>{{ alert.time }} · 点击查看处理页面</span></div>
            </button>
            <ElEmpty v-if="pendingAlerts.length === 0" description="当前没有待处理通知" :image-size="64" />
          </ElPopover>
          <ElDropdown trigger="click">
            <button class="user-button" aria-label="打开个人菜单"><span class="user-avatar"><ElIcon><User /></ElIcon></span><span class="user-button__name">{{ displayName }}</span><ElIcon><ArrowDown /></ElIcon></button>
            <template #dropdown>
              <ElDropdownMenu>
                <ElDropdownItem :icon="Setting" @click="navigate('/app/settings')">个人设置</ElDropdownItem>
                <ElDropdownItem :icon="SwitchButton" divided @click="logout">{{ isRealMode ? '退出登录' : '退出演示会话' }}</ElDropdownItem>
              </ElDropdownMenu>
            </template>
          </ElDropdown>
        </div>
      </header>
      <main id="main-content" class="app-main" tabindex="-1">
        <RouterView v-if="workspaceViewReady" />
        <ElEmpty v-else :description="workspacePlaceholder">
          <ElButton v-if="liveState.workspaceError" type="primary" :loading="liveState.workspaceLoading" @click="retryWorkspace">重新加载</ElButton>
        </ElEmpty>
      </main>
    </div>

    <ElDialog v-model="searchOpen" title="搜索用户菜单" :show-close="false" class="search-dialog" width="560px" append-to-body>
      <ElInput v-model="searchQuery" size="large" autofocus placeholder="输入菜单名称，例如“备份版本”" aria-label="搜索用户菜单">
        <template #prefix><ElIcon><Search /></ElIcon></template>
        <template #suffix><ElButton text circle aria-label="关闭搜索" @click="searchOpen = false"><ElIcon><Close /></ElIcon></ElButton></template>
      </ElInput>
      <div class="search-results">
        <button v-for="item in searchResults" :key="item.path" class="search-result" @click="navigate(item.path)">
          <ElIcon :size="18"><component :is="item.icon" /></ElIcon>
          <span><strong>{{ item.label }}</strong><small>{{ item.section }}</small></span>
          <span class="search-result__enter">进入</span>
        </button>
        <ElEmpty v-if="searchResults.length === 0" description="没有匹配的用户菜单" :image-size="72" />
      </div>
      <div class="search-hint">输入关键词筛选 · 点击结果进入页面</div>
    </ElDialog>
  </div>
</template>

<style scoped>
.workspace-org { cursor: default; }
</style>
