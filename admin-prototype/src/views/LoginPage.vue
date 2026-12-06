<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { CircleCheck, Collection, Lock, Monitor, User } from '@element-plus/icons-vue'
import { isRealMode, safeWorkspaceRedirect } from '../config/runtime'
import { liveErrorMessage, liveState, login } from '../stores/live'

const router = useRouter()
const route = useRoute()
const loading = ref(false)
const error = ref(isRealMode ? liveState.authError : '')
const helpVisible = ref(false)
const form = reactive({
  email: isRealMode ? '' : 'demo.zhouqi@example.cn',
  password: isRealMode ? '' : 'demo-only-password',
})

if (isRealMode && route.query.reason === 'session-expired') {
  error.value = '登录状态已失效，请重新登录。'
}

async function submitLogin() {
  if (loading.value) return
  error.value = ''
  if (!form.email.trim() || !form.password) {
    error.value = isRealMode
      ? '请输入账号和密码。'
      : '请输入演示账号和密码；本页面不会校验或提交真实凭据。'
    return
  }

  loading.value = true
  if (!isRealMode) {
    window.setTimeout(() => {
      sessionStorage.setItem('backup-demo-session', 'workspace-demo-user')
      loading.value = false
      const redirect = typeof route.query.redirect === 'string' && route.query.redirect.startsWith('/app/') ? route.query.redirect : '/app/overview'
      void router.push(redirect)
    }, 350)
    return
  }

  try {
    await login(form.email.trim(), form.password)
    void router.push(safeWorkspaceRedirect(route.query.redirect))
  } catch (requestError) {
    form.password = ''
    error.value = liveErrorMessage(requestError, '登录失败，请重试。')
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <main class="login-page">
    <section class="login-context" aria-labelledby="product-title">
      <div class="login-brand"><span class="login-brand__mark"><ElIcon :size="24"><Collection /></ElIcon></span><span><strong id="product-title">L2云备份</strong><small>内部用户工作台</small></span></div>
      <div class="login-context__body">
        <h1>自己的服务器，自己的备份，清晰可见。</h1>
        <p>在授权范围内管理节点、存储空间、自动备份和暂存恢复。中心不承载日常备份字节，节点直接连接存储 Provider。</p>
        <ul>
          <li><ElIcon><Monitor /></ElIcon><span><strong>资源边界明确</strong><small>只显示管理员授予你的节点、任务和版本</small></span></li>
          <li><ElIcon><CircleCheck /></ElIcon><span><strong>结果证据明确</strong><small>区分弱核验、强核验与结果未知</small></span></li>
          <li><ElIcon><Lock /></ElIcon><span><strong>恢复边界明确</strong><small>只恢复到独立暂存区，不覆盖生产目录</small></span></li>
        </ul>
      </div>
      <p class="login-context__foot">单组织 · 多用户 · 多节点<br />{{ isRealMode ? '真实环境 · 内部身份认证与服务端会话' : '当前为可辨识的 DEMO 界面原型' }}</p>
    </section>

    <section class="login-panel" aria-label="账号登录">
      <div class="login-card">
        <div class="login-card__heading">
          <span class="login-card__icon"><ElIcon :size="22"><User /></ElIcon></span>
          <div><h2>登录用户工作台</h2><p>{{ isRealMode ? '使用管理员为你开通的内部账号' : '演示身份：演示·周启 / 普通用户' }}</p></div>
        </div>

        <form class="login-form" @submit.prevent="submitLogin">
          <label for="login-email">账号</label>
          <ElInput id="login-email" v-model="form.email" size="large" autocomplete="username" placeholder="请输入内部账号" :prefix-icon="User" />
          <label for="login-password">密码</label>
          <ElInput id="login-password" v-model="form.password" size="large" type="password" show-password autocomplete="current-password" placeholder="请输入密码" :prefix-icon="Lock" />
          <p class="login-demo-note">{{ isRealMode ? '凭据仅提交至同源认证服务；登录成功后由服务端签发会话。' : '已填入演示凭据，仅用于查看界面，不会发送或验证真实账号密码。' }}</p>
          <ElAlert v-if="error" :title="error" type="error" :closable="false" show-icon />
          <ElButton class="login-submit" type="primary" size="large" native-type="submit" :loading="loading">登录</ElButton>
        </form>

        <div class="login-help"><span>还没有账号或无法登录？</span><button type="button" @click="helpVisible = true">联系组织管理员</button></div>
        <div class="login-no-register">内部团队使用，不对外开放注册</div>
      </div>
      <p class="login-legal">{{ isRealMode ? '真实环境 · 同源认证 · HttpOnly 会话 · 服务端安全校验' : 'DEMO 原型 · 不提交凭据 · 不连接真实服务器或外部存储' }}</p>
    </section>

    <ElDialog v-model="helpVisible" title="账号由管理员开通" width="440px">
      <p class="login-help-copy">本产品首版面向内部团队，不提供自助注册。请联系组织管理员创建账号、分配节点与任务资源，并通过安全渠道完成首次密码设置。</p>
      <p class="login-help-copy">{{ isRealMode ? '当前环境已启用真实身份认证；密码重置与账号审批仍由组织管理员处理。' : '当前原型没有真实邮件、密码重置或账号审批服务。' }}</p>
      <template #footer><ElButton type="primary" @click="helpVisible = false">我知道了</ElButton></template>
    </ElDialog>
  </main>
</template>

<style scoped>
.login-page { min-height: 100dvh; display: grid; grid-template-columns: minmax(360px, .9fr) minmax(520px, 1.1fr); background: var(--surface); }
.login-context { display: flex; flex-direction: column; min-height: 100dvh; padding: 40px 48px 32px; color: var(--nav-ink); background: var(--nav-bg); }
.login-brand { display: flex; align-items: center; gap: 12px; }
.login-brand__mark { display: grid; place-items: center; width: 42px; height: 42px; color: white; background: var(--accent); border-radius: 10px; }
.login-brand > span:last-child { display: flex; flex-direction: column; }
.login-brand strong { font-size: 17px; }
.login-brand small { margin-top: 3px; color: var(--nav-muted); }
.login-context__body { width: 100%; max-width: 520px; margin: auto 0; padding: 64px 0; }
.login-context h1 { max-width: 450px; font-size: 36px; line-height: 1.3; letter-spacing: -.03em; }
.login-context__body > p { max-width: 480px; margin-top: 20px; color: #bdc7d2; font-size: 15px; line-height: 1.8; }
.login-context ul { display: flex; flex-direction: column; gap: 20px; margin: 36px 0 0; padding: 0; list-style: none; }
.login-context li { display: flex; align-items: flex-start; gap: 12px; }
.login-context li > .el-icon { margin-top: 3px; color: #9ba7ff; }
.login-context li span { display: flex; flex-direction: column; gap: 4px; }
.login-context li strong { font-size: 14px; }
.login-context li small { color: var(--nav-muted); font-size: 13px; line-height: 1.6; }
.login-context__foot { color: var(--nav-muted); font-size: 12px; line-height: 1.8; }
.login-panel { display: grid; place-content: center; justify-items: center; min-height: 100dvh; padding: 40px 24px; background: var(--bg); }
.login-card { width: min(420px, calc(100vw - 48px)); padding: 32px; background: white; border: 1px solid var(--line); border-radius: 12px; box-shadow: 0 16px 44px #11182712; }
.login-card__heading { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 28px; }
.login-card__icon { display: grid; place-items: center; width: 42px; height: 42px; flex: 0 0 42px; color: var(--accent); background: var(--accent-soft); border-radius: 9px; }
.login-card h2 { font-size: 21px; line-height: 1.4; }
.login-card__heading p { margin-top: 4px; color: var(--muted); font-size: 13px; }
.login-form { display: flex; flex-direction: column; }
.login-form > label { margin: 0 0 7px; color: var(--ink-secondary); font-size: 13px; font-weight: 500; }
.login-form > label:not(:first-child) { margin-top: 18px; }
.login-demo-note { margin: 12px 0 18px; color: var(--muted); font-size: 12px; line-height: 1.65; }
.login-demo-note code { color: var(--ink); font-family: var(--font-mono); font-size: 14px; }
.login-form .el-alert { margin-bottom: 16px; }
.login-submit { width: 100%; min-height: 44px; margin: 0; }
.login-back { align-self: center; margin-top: 12px; }
.login-help { display: flex; justify-content: center; gap: 5px; margin-top: 24px; padding-top: 20px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
.login-help button { padding: 0; color: var(--accent); background: none; border: 0; cursor: pointer; }
.login-no-register { margin-top: 12px; color: var(--muted); font-size: 12px; text-align: center; }
.login-legal { margin: 20px 0 0; color: var(--muted); font-size: 12px; text-align: center; }
.login-help-copy { color: var(--ink-secondary); line-height: 1.75; }
.login-help-copy + .login-help-copy { margin-top: 12px; }
@media (max-width: 900px) {
  .login-page { grid-template-columns: 1fr; }
  .login-context { min-height: auto; padding: 24px; }
  .login-context__body { max-width: none; padding: 48px 0 32px; }
  .login-context h1 { max-width: 600px; font-size: 30px; }
  .login-context__body > p { max-width: 680px; }
  .login-context__foot { display: none; }
  .login-panel { min-height: auto; padding: 40px 24px; }
}
@media (max-width: 559px) {
  .login-context { padding: 20px 16px; }
  .login-context__body { padding: 32px 0 4px; }
  .login-context h1 { font-size: 26px; }
  .login-context__body > p { margin-top: 14px; font-size: 14px; }
  .login-context ul { gap: 14px; margin-top: 24px; }
  .login-panel { padding: 24px 16px; }
  .login-card { width: 100%; padding: 24px 20px; box-shadow: none; }
  .login-help { align-items: center; flex-direction: column; gap: 8px; }
}
</style>
