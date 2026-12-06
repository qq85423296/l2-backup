<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElConfigProvider } from 'element-plus'
import zhCn from 'element-plus/es/locale/lang/zh-cn'
import AppShell from './components/AppShell.vue'
import WorkspaceShell from './components/WorkspaceShell.vue'
import { isRealMode, safeWorkspaceRedirect } from './config/runtime'
import { AUTH_UNAUTHORIZED_EVENT } from './services/api'
import { clearLiveSession, liveState } from './stores/live'

const route = useRoute()
const router = useRouter()

function onUnauthorized() {
  if (!isRealMode || !liveState.initialized || !liveState.authenticated) return
  const redirect = safeWorkspaceRedirect(route.fullPath)
  clearLiveSession()
  if (route.path !== '/login') {
    void router.replace({ path: '/login', query: { redirect, reason: 'session-expired' } })
  }
}

onMounted(() => {
  if (isRealMode) window.addEventListener(AUTH_UNAUTHORIZED_EVENT, onUnauthorized)
})
onBeforeUnmount(() => {
  if (isRealMode) window.removeEventListener(AUTH_UNAUTHORIZED_EVENT, onUnauthorized)
})
</script>

<template>
  <ElConfigProvider :locale="zhCn">
    <RouterView v-if="route.meta.standalone" />
    <WorkspaceShell v-else-if="route.meta.area === 'workspace'" />
    <AppShell v-else />
  </ElConfigProvider>
</template>
