<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ArrowDown, Bell, Close, Fold, Expand, Menu as MenuIcon, Search, User, Setting, SwitchButton,
} from '@element-plus/icons-vue'
import SidebarNav from './SidebarNav.vue'
import StatusTag from './StatusTag.vue'
import { menuItems } from '../config/menu'
import { useMediaQuery } from '../composables/useMediaQuery'
import { mockInfo } from '../utils/prototype'
import { isRealMode } from '../config/runtime'
import { liveState, logoutLiveSession } from '../stores/live'
import { apiFetch } from '../services/api'

type NotificationItem = { id: string; title: string; time: string; status: string; route: string }
const notifications = ref<NotificationItem[]>([])
const notificationError = ref('')
const notificationCount = computed(() => isRealMode ? notifications.value.length : 3)
const displayName = computed(() => isRealMode ? (liveState.user?.name || '真实用户') : '平台管理员')

async function loadNotifications() {
  if (!isRealMode) return
  notificationError.value = ''
  try {
    const result = await apiFetch<{ events: NotificationItem[] }>('/api/admin/v1/overview')
    notifications.value = result.events.slice(0, 3)
  } catch (error) {
    notifications.value = []
    notificationError.value = error instanceof Error ? error.message : '通知加载失败，请重试'
  }
}
async function logout() {
  if (isRealMode) {
    try { await logoutLiveSession() } finally { await router.push('/login') }
    return
  }
  mockInfo('原型不执行真实退出登录')
}
onMounted(() => { if (isRealMode) void loadNotifications() })

const route = useRoute()
const router = useRouter()
const collapsed = ref(false)
const mobileOpen = ref(false)
const searchOpen = ref(false)
const searchQuery = ref('')
const isMobile = useMediaQuery('(max-width: 767px)')

const currentTitle = computed(() => menuItems.find((item) => item.path === route.path)?.label ?? '平台管理端')
const searchResults = computed(() => {
  const query = searchQuery.value.trim().toLowerCase()
  if (!query) return menuItems
  return menuItems.filter((item) => `${item.label} ${item.section}`.toLowerCase().includes(query))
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
onMounted(() => window.addEventListener('keydown', onKeydown))
onBeforeUnmount(() => window.removeEventListener('keydown', onKeydown))
</script>

<template>
  <div class="app-shell" :class="{ 'app-shell--collapsed': collapsed }">
    <a class="skip-link" href="#main-content">跳转到主内容</a>
    <aside v-if="!isMobile" class="app-sidebar">
      <SidebarNav :collapsed="collapsed" />
    </aside>

    <ElDrawer v-model="mobileOpen" direction="ltr" size="280px" :with-header="false" class="mobile-nav-drawer">
      <SidebarNav mobile @navigate="mobileOpen = false" />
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
            <button class="org-button" @click="mockInfo('原型仅提供默认组织，组织切换未接入')">默认组织 <ElIcon><ArrowDown /></ElIcon></button>
          </div>
        </div>

        <div class="topbar__actions">
          <button class="global-search" aria-label="搜索管理菜单" title="搜索管理菜单（Ctrl K）" @click="openSearch">
            <ElIcon><Search /></ElIcon>
            <span>搜索管理菜单</span>
            <kbd>Ctrl K</kbd>
          </button>
          <ElPopover placement="bottom-end" width="min(360px, calc(100vw - 24px))" trigger="click" popper-class="notification-popover">
            <template #reference>
              <ElButton text class="topbar__icon" aria-label="查看通知">
                <ElBadge :value="notificationCount" :max="99"><ElIcon :size="19"><Bell /></ElIcon></ElBadge>
              </ElButton>
            </template>
            <div class="notification-head"><strong>待处理通知</strong><span>{{ notificationCount }} 条</span></div>
            <template v-if="isRealMode">
              <button v-for="event in notifications" :key="event.id" class="notification-item" @click="navigate(event.route)">
                <StatusTag :status="event.status" />
                <div><strong>{{ event.title }}</strong><span>{{ event.time }} · 查看真实审计事件</span></div>
              </button>
              <ElAlert v-if="notificationError" type="warning" :closable="false" :title="`通知加载失败：${notificationError}`" />
              <ElEmpty v-else-if="!notifications.length" description="没有新的真实事件" :image-size="48" />
            </template>
            <template v-else>
              <button class="notification-item" @click="navigate('/admin/nodes')"><StatusTag status="离线" /><div><strong>杭州-数据库02 状态未知</strong><span>最后中心收报：14:28 · 点击查看节点</span></div></button>
              <button class="notification-item" @click="navigate('/admin/storage-accounts')"><StatusTag status="即将到期" /><div><strong>恢复演练账号授权临期</strong><span>剩余 6 小时 · 点击查看授权</span></div></button>
              <button class="notification-item" @click="navigate('/admin/system')"><StatusTag status="警告" /><div><strong>中心恢复演练已超过周期</strong><span>请安排恢复证据复核</span></div></button>
            </template>
          </ElPopover>
          <ElDropdown trigger="click">
            <button class="user-button"><span class="user-avatar"><ElIcon><User /></ElIcon></span><span class="user-button__name">{{ displayName }}</span><ElIcon><ArrowDown /></ElIcon></button>
            <template #dropdown>
              <ElDropdownMenu>
                <ElDropdownItem :icon="Setting" @click="isRealMode ? navigate('/app/settings') : mockInfo('个人设置为原型入口，未接入真实账户')">个人设置</ElDropdownItem>
                <ElDropdownItem :icon="SwitchButton" divided @click="logout">退出登录</ElDropdownItem>
              </ElDropdownMenu>
            </template>
          </ElDropdown>
        </div>
      </header>

      <main id="main-content" class="app-main" tabindex="-1">
        <RouterView />
      </main>
    </div>

    <ElDialog v-model="searchOpen" :show-close="false" class="search-dialog" width="560px" append-to-body>
      <ElInput v-model="searchQuery" size="large" autofocus placeholder="输入菜单名称，例如“节点”" aria-label="搜索管理菜单">
        <template #prefix><ElIcon><Search /></ElIcon></template>
        <template #suffix><ElButton text circle aria-label="关闭搜索" @click="searchOpen = false"><ElIcon><Close /></ElIcon></ElButton></template>
      </ElInput>
      <div class="search-results">
        <button v-for="item in searchResults" :key="item.path" class="search-result" @click="navigate(item.path)">
          <ElIcon :size="18"><component :is="item.icon" /></ElIcon>
          <span><strong>{{ item.label }}</strong><small>{{ item.section }}</small></span>
          <span class="search-result__enter">进入</span>
        </button>
        <ElEmpty v-if="searchResults.length === 0" description="没有匹配的管理菜单" :image-size="72" />
      </div>
      <div class="search-hint">输入关键词筛选 · 点击结果进入页面</div>
    </ElDialog>
  </div>
</template>
