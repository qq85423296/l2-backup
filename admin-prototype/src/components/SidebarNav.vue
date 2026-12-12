<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { useRoute } from 'vue-router'
import SystemUpdateDialog from './SystemUpdateDialog.vue'
import { isRealMode } from '../config/runtime'
import { apiFetch } from '../services/api'
import { Collection, Refresh, TopRight } from '@element-plus/icons-vue'
import { menuItems, menuSections } from '../config/menu'
import type { MenuItem } from '../config/menu'
import { workspaceState } from '../stores/workspace'
import { liveState } from '../stores/live'
import { getVersionInfo, checkUpdates } from '../services/updates'
import { formatVersion } from '../types/updates'
import type { UpdateSnapshot } from '../types/updates'

/** 开源仓库地址：Gitee 主入口，同时提供 GitHub 链接。 */
const GITEE_URL = 'https://gitee.com/zhpjuyun/l2-backup'
const GITHUB_URL = 'https://github.com/qq85423296/l2-backup'

const props = withDefaults(defineProps<{
  collapsed?: boolean
  mobile?: boolean
  items?: MenuItem[]
  sections?: string[]
  area?: 'admin' | 'workspace'
}>(), { collapsed: false, mobile: false, area: 'admin' })
const emit = defineEmits<{ navigate: [] }>()
const route = useRoute()
const updateDialogVisible = ref(false)
const activeItems = computed(() => props.items ?? menuItems)
const activeSections = computed(() => props.sections ?? menuSections)
const isWorkspace = computed(() => props.area === 'workspace')
const workspaceRunCount = computed(() => workspaceState.runs.filter((run) => ['运行中', '排队中'].includes(run.status)).length)
const workspaceAlertCount = computed(() => workspaceState.alerts.filter((alert) => ['未处理', '跟进中'].includes(alert.status)).length)
const workspaceFooterTime = computed(() => isRealMode ? (liveState.lastSyncedAt ? `快照同步 ${new Date(liveState.lastSyncedAt).toLocaleTimeString('zh-CN', { hour12: false })}` : '尚未同步') : 'DEMO 快照 09:30')
const adminMode = computed(() => isRealMode && !isWorkspace.value)
const runtimeVersion = ref('')
const runtimeGiteeUrl = ref<string | undefined>()
const runtimeGithubUrl = ref<string | undefined>()
const runtimeVersionFailed = ref(false)
const updateChecking = ref(false)
const updateAvailable = ref(false)
const updateVersion = ref('')
const updateError = ref('')
const sidebarVersion = computed(() => {
  if (!isRealMode) return isWorkspace.value ? `用户端原型 · v${__APP_VERSION__}` : `管理端原型 · v${__APP_VERSION__}`
  const area = isWorkspace.value ? '用户端' : '管理端'
  if (runtimeVersion.value) return `${area} · ${formatVersion(runtimeVersion.value)}`
  return `${area} · ${runtimeVersionFailed.value ? '版本不可用' : '版本读取中…'}`
})

async function loadSidebarVersion() {
  try {
    const info = await getVersionInfo(props.area)
    runtimeVersion.value = info.version
    runtimeGiteeUrl.value = info.giteeUrl
    runtimeGithubUrl.value = info.githubUrl
  } catch {
    runtimeVersionFailed.value = true
  }
}

async function checkForUpdates({ silent = false } = {}) {
  if (updateChecking.value) return
  updateChecking.value = true
  updateError.value = ''
  try {
    const snapshot = await checkUpdates()
    updateAvailable.value = snapshot.updateAvailable
    updateVersion.value = snapshot.latestVersion || ''
    if (!snapshot.updateAvailable) {
      // 自动检测不打扰用户；手动点击才提示“已是最新”。
      if (!silent) ElMessage.success('当前已是最新版本')
    }
  } catch (error) {
    updateError.value = error instanceof Error ? error.message : '检查更新失败'
    if (!silent) ElMessage.error(updateError.value)
  } finally {
    updateChecking.value = false
  }
}

function openUpdateDialog() {
  updateDialogVisible.value = true
}
function onUpdateSnapshot(snapshot: UpdateSnapshot) {
  updateAvailable.value = snapshot.updateAvailable
  updateVersion.value = snapshot.latestVersion || ''
}

onMounted(async () => {
  if (!isRealMode) return
  void loadSidebarVersion()
  if (!adminMode.value) return
  // 打开管理端即自动检测一次更新（静默）：有新版本时左下角直接出现
  // “一键更新”按钮，用户无需任何操作。
  void checkForUpdates({ silent: true })
  try {
    await apiFetch<{ nodeHealth: unknown[] }>('/api/admin/v1/overview')
  } catch { /* 状态由各页面自行展示 */ }
})
</script>

<template>
  <div class="sidebar-nav" :class="{ 'sidebar-nav--collapsed': collapsed }">
    <div class="sidebar-brand">
      <div class="sidebar-brand__mark"><ElIcon :size="21"><Collection /></ElIcon></div>
      <div v-if="!collapsed" class="sidebar-brand__copy">
        <strong>L2云备份</strong>
        <span>{{ isWorkspace ? '用户工作台' : '平台管理端' }}</span>
      </div>
    </div>

    <nav class="sidebar-menu" :aria-label="isWorkspace ? '用户工作台菜单' : '平台管理菜单'">
      <div v-for="section in activeSections" :key="section" class="sidebar-section">
        <div v-if="!collapsed" class="sidebar-section__label">{{ section }}</div>
        <div v-else class="sidebar-section__divider" />
        <RouterLink
          v-for="item in activeItems.filter((entry) => entry.section === section)"
          :key="item.path"
          :to="item.path"
          class="sidebar-link"
          :class="{ 'is-active': route.path === item.path }"
          :aria-current="route.path === item.path ? 'page' : undefined"
          :aria-label="item.label"
          :title="collapsed ? item.label : undefined"
          @click="emit('navigate')"
        >
          <ElIcon :size="19"><component :is="item.icon" /></ElIcon>
          <span v-if="!collapsed">{{ item.label }}</span>
          <span v-if="!collapsed && item.path === '/app/runs'" class="sidebar-link__count">{{ workspaceRunCount }}</span>
          <span v-if="!collapsed && item.path === '/app/alerts'" class="sidebar-link__count">{{ workspaceAlertCount }}</span>
        </RouterLink>
      </div>
    </nav>

    <div class="sidebar-footer">
      <div class="sidebar-repo">
        <a v-if="!collapsed" :href="runtimeGiteeUrl || GITEE_URL" target="_blank" rel="noopener noreferrer" class="sidebar-repo__link">Gitee<ElIcon :size="12"><TopRight /></ElIcon></a>
        <a v-if="!collapsed" :href="runtimeGithubUrl || GITHUB_URL" target="_blank" rel="noopener noreferrer" class="sidebar-repo__link">GitHub<ElIcon :size="12"><TopRight /></ElIcon></a>
        <a v-else :href="runtimeGiteeUrl || GITEE_URL" target="_blank" rel="noopener noreferrer" class="sidebar-repo__link" aria-label="开源仓库（Gitee）"><ElIcon :size="14"><TopRight /></ElIcon></a>
      </div>
      <div v-if="!collapsed" class="sidebar-version">
        <span>{{ sidebarVersion }}</span>
      </div>
      <ElButton v-if="!isWorkspace && !collapsed" class="sidebar-update" text :loading="updateChecking" @click="openUpdateDialog">
        <ElIcon :size="13"><Refresh /></ElIcon>
        {{ updateChecking ? '检查中…' : '检查更新' }}
      </ElButton>
      <ElButton v-if="!isWorkspace && !collapsed && updateAvailable" class="sidebar-update sidebar-update--available" type="primary" size="small" @click="openUpdateDialog">
        一键更新{{ updateVersion ? ` · v${updateVersion}` : '' }}
      </ElButton>
      <div v-if="!collapsed && !isRealMode && isWorkspace" class="sidebar-health">
        <span class="sidebar-health__dot" />
        <div>
          <strong>{{ workspaceRunCount }} 次运行中</strong>
          <span>{{ workspaceFooterTime }}</span>
        </div>
      </div>
    </div>
    <SystemUpdateDialog v-model="updateDialogVisible" :current-version="runtimeVersion" @snapshot="onUpdateSnapshot" />
  </div>
</template>

<style scoped>
.sidebar-repo { display: flex; align-items: center; gap: 14px; margin-bottom: 8px; }
.sidebar-repo__link { display: inline-flex; align-items: center; gap: 3px; color: var(--nav-muted); font-size: 12px; }
.sidebar-repo__link:hover { color: var(--nav-ink); }
.sidebar-version > span { min-width: 0; overflow-wrap: anywhere; }
.sidebar-update { margin: 6px 0 0; padding: 0; height: 28px; color: var(--nav-muted); font-size: 12px; justify-content: flex-start; }
.sidebar-update:hover { color: var(--nav-ink); }
.sidebar-update--available { width: 100%; }
</style>
