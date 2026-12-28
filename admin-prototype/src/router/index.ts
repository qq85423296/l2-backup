import { createRouter, createWebHistory } from 'vue-router'
import { isRealMode, safeWorkspaceRedirect } from '../config/runtime'
import { ensureLiveSession, liveState, refreshWorkspace } from '../stores/live'
import { getSetupStatus } from '../services/setup'
import { resolveSetupRedirect } from './setup'

const router = createRouter({
  // 构建注入的基路径：独立根部署为 "/"，子路径部署时路由自动位于基路径之下。
  history: createWebHistory(import.meta.env.BASE_URL),
  scrollBehavior: () => ({ top: 0 }),
  routes: [
    { path: '/', redirect: '/login' },
    { path: '/setup', component: () => import('../views/SetupPage.vue'), meta: { title: '首次初始化', standalone: true } },
    { path: '/login', component: () => import('../views/LoginPage.vue'), meta: { title: '登录', standalone: true } },
    { path: '/app', redirect: '/app/overview' },
    { path: '/app/overview', component: () => import('../views/workspace/OverviewPage.vue'), meta: { title: '我的备份总览', area: 'workspace' } },
    { path: '/app/nodes', component: () => import('../views/workspace/NodesPage.vue'), meta: { title: '我的节点', area: 'workspace' } },
    { path: '/app/storage', component: () => import('../views/workspace/StoragePage.vue'), meta: { title: '存储空间', area: 'workspace' } },
    { path: '/app/storage/:accountId', name: 'cloud-workspace', component: () => import('../views/workspace/CloudWorkspacePage.vue'), meta: { title: '云盘工作区', area: 'workspace' } },
    { path: '/app/tasks', component: () => import('../views/workspace/TasksPage.vue'), meta: { title: '任务管理', area: 'workspace' } },
    { path: '/app/runs', component: () => import('../views/workspace/RunsPage.vue'), meta: { title: '调度监控', area: 'workspace' } },
    { path: '/app/recovery', component: () => import('../views/workspace/RecoveryPage.vue'), meta: { title: '恢复中心', area: 'workspace' } },
    { path: '/app/alerts', component: () => import('../views/workspace/AlertsPage.vue'), meta: { title: '告警通知', area: 'workspace' } },
    { path: '/app/settings', component: () => import('../views/workspace/SettingsPage.vue'), meta: { title: '个人设置', area: 'workspace' } },
    { path: '/app/backups', redirect: '/app/tasks' },
    { path: '/app/versions', redirect: '/app/recovery' },
    { path: '/app/retention', redirect: '/app/tasks' },
    { path: '/app/recovery-old', redirect: '/app/recovery' },
    { path: '/admin', redirect: '/admin/overview' },
    { path: '/admin/overview', component: () => import('../views/OverviewPage.vue'), meta: { title: '平台总览' } },
    { path: '/admin/users', component: () => import('../views/UsersPage.vue'), meta: { title: '用户管理' } },
    { path: '/admin/nodes', component: () => import('../views/NodesPage.vue'), meta: { title: '节点管理' } },
    { path: '/admin/providers', component: () => import('../views/ProvidersPage.vue'), meta: { title: '存储类型' } },
    { path: '/admin/storage-accounts', component: () => import('../views/StorageAccountsPage.vue'), meta: { title: '存储账号' } },
    { path: '/admin/audit', component: () => import('../views/AuditPage.vue'), meta: { title: '安全审计' } },
    { path: '/admin/system', component: () => import('../views/SystemPage.vue'), meta: { title: '系统运行' } },
    { path: '/admin/upgrades', redirect: '/admin/overview' },
    { path: '/admin/tasks', redirect: '/admin/system' },
    { path: '/admin/policies', redirect: '/admin/system' },
    { path: '/admin/cleanup', redirect: '/admin/audit' },
    { path: '/:pathMatch(.*)*', redirect: '/login' },
  ],
})

router.beforeEach(async (to, from) => {
  if (!isRealMode) return to.path === '/setup' ? { path: '/login', replace: true } : true
  if (liveState.secretRevealPending && from.path === '/app/settings' && to.path !== '/login') return false

  const setupStatus = await getSetupStatus().catch(() => null)
  const setupRedirect = resolveSetupRedirect(to.path, setupStatus)
  if (setupRedirect) return { path: setupRedirect, replace: true }

  const isWorkspace = to.path === '/app' || to.path.startsWith('/app/')
  const isAdminPreview = to.path === '/admin' || to.path.startsWith('/admin/')
  if (!isWorkspace && !isAdminPreview) return true

  const user = await ensureLiveSession()
  if (!user) {
    return {
      path: '/login',
      query: {
        redirect: safeWorkspaceRedirect(to.fullPath),
        ...(liveState.authError ? { reason: 'auth-unavailable' } : {}),
      },
    }
  }

  // /admin remains an interactive prototype in Real mode. It is never exposed
  // to non-admin roles, and no Real workspace data is sent to it.
  if (isAdminPreview && user.role !== 'admin') return { path: '/app/overview' }

  if (isWorkspace && !liveState.workspaceReady) {
    // Let the shell present the real loading/error state instead of DEMO data.
    await refreshWorkspace().catch(() => undefined)
  }
  return true
})

router.afterEach((to) => {
  document.title = `${to.meta.title ?? 'L2云备份'}｜L2云备份`
})

export default router
