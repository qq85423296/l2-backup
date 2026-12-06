<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, type Component } from 'vue'
import { useRouter } from 'vue-router'
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CircleCheck,
  CircleClose,
  Coin,
  Collection,
  Connection,
  FolderOpened,
  Grid,
  Loading,
  Lock,
  Message,
  Refresh,
  User,
  Warning,
} from '@element-plus/icons-vue'
import { ApiError } from '../services/api'
import {
  completeSetup,
  getSetupStatus,
  setupErrorMessage,
  setupState,
} from '../services/setup'
import {
  coreSetupChecksPass,
  type AdminSetupErrors,
  type AdminSetupInput,
  type SetupCheckKey,
  type SetupCompletion,
  validateAdminSetup,
} from '../types/setup'

const router = useRouter()
const step = ref<1 | 2 | 3>(1)
const heading = ref<HTMLElement | null>(null)
const submitting = ref(false)
const submitError = ref('')
const completion = ref<SetupCompletion | null>(null)
const form = reactive<AdminSetupInput>({ email: '', name: '', password: '', passwordConfirm: '' })
const errors = reactive<AdminSetupErrors>({})

const steps = [
  { value: 1, label: '环境检查' },
  { value: 2, label: '管理员账号' },
  { value: 3, label: '完成初始化' },
] as const

const checkDefinitions: Array<{
  key: SetupCheckKey
  label: string
  description: string
  icon: Component
}> = [
  { key: 'database', label: '数据库', description: '保存账号、任务与运行记录', icon: Coin },
  { key: 'storage', label: '存储服务', description: '确认备份数据可以安全写入', icon: FolderOpened },
  { key: 'agent', label: '备份节点', description: '检查是否已有在线节点', icon: Connection },
  { key: 'providers', label: '存储扩展', description: '确认可用的云盘与存储能力', icon: Grid },
]

const status = computed(() => setupState.status)
const canContinue = computed(() => coreSetupChecksPass(status.value?.checks) && !setupState.loading)
const failedCoreCheckCount = computed(() => status.value
  ? ['database', 'storage', 'providers'].filter((key) => !status.value?.checks[key as SetupCheckKey]).length
  : 0)
const noOnlineNode = computed(() => status.value?.checks.agent === false)

function checkPresentation(key: SetupCheckKey) {
  if (setupState.loading) return { label: '正在检查', kind: 'loading', icon: Loading }
  if (!status.value) return { label: '等待重试', kind: 'pending', icon: Refresh }
  if (status.value.checks[key]) return { label: '已通过', kind: 'success', icon: CircleCheck }
  if (key === 'agent') return { label: '稍后配置', kind: 'warning', icon: Warning }
  return { label: '未通过', kind: 'danger', icon: CircleClose }
}

async function focusHeading() {
  await nextTick()
  heading.value?.focus()
}

async function retryChecks() {
  if (setupState.loading) return
  submitError.value = ''
  try {
    const latest = await getSetupStatus(true)
    if (!latest.needsSetup) {
      await router.replace('/login')
      return
    }
    step.value = 1
    await focusHeading()
  } catch {
    // The service exposes a safe, actionable message through setupState.error.
  }
}

async function continueToAdmin() {
  if (!canContinue.value) return
  step.value = 2
  submitError.value = ''
  await focusHeading()
}

async function goBackToChecks() {
  if (submitting.value) return
  step.value = 1
  submitError.value = ''
  await focusHeading()
}

function validateField(field: keyof AdminSetupInput) {
  const nextErrors = validateAdminSetup(form)
  if (nextErrors[field]) errors[field] = nextErrors[field]
  else delete errors[field]
}

function clearErrors() {
  for (const key of Object.keys(errors) as Array<keyof AdminSetupInput>) delete errors[key]
}

async function focusFirstError() {
  await nextTick()
  const firstInvalid = (['email', 'name', 'password', 'passwordConfirm'] as const).find((key) => errors[key])
  if (firstInvalid) document.getElementById(`setup-${firstInvalid}`)?.focus()
}

async function submitSetup() {
  if (submitting.value) return
  submitError.value = ''
  clearErrors()
  Object.assign(errors, validateAdminSetup(form))
  if (Object.keys(errors).length) {
    await focusFirstError()
    return
  }

  submitting.value = true
  try {
    const result = await completeSetup(form)
    form.password = ''
    form.passwordConfirm = ''
    completion.value = result
    step.value = 3
    await focusHeading()
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      try {
        const latest = await getSetupStatus(true)
        if (!latest.needsSetup) {
          await router.replace('/login')
          return
        }
      } catch {
        // Keep the completion error visible if the follow-up status is unavailable.
      }
    }
    submitError.value = setupErrorMessage(error, '初始化未完成，请检查输入后重试。')
  } finally {
    submitting.value = false
  }
}

async function enterLogin() {
  const target = completion.value?.loginUrl ?? '/login'
  form.password = ''
  form.passwordConfirm = ''
  completion.value = null
  await router.replace(target)
}

onMounted(() => {
  if (status.value && !status.value.needsSetup) {
    void router.replace('/login')
  } else if (!status.value && !setupState.loading && !setupState.error) {
    void retryChecks()
  }
})

onBeforeUnmount(() => {
  form.password = ''
  form.passwordConfirm = ''
  completion.value = null
})
</script>

<template>
  <main class="setup-page">
    <header class="setup-brand">
      <span class="setup-brand__mark" aria-hidden="true"><ElIcon :size="23"><Collection /></ElIcon></span>
      <span><strong>L2云备份</strong><small>首次初始化</small></span>
    </header>

    <div class="setup-main">
      <section class="setup-card" aria-labelledby="setup-title" :aria-busy="setupState.loading || submitting">
        <nav class="setup-progress" aria-label="初始化进度">
          <ol>
            <template v-for="item in steps" :key="item.value">
              <li
                class="setup-step"
                :class="{ 'is-current': step === item.value, 'is-done': step > item.value }"
                :aria-current="step === item.value ? 'step' : undefined"
              >
                <button
                  v-if="item.value < step && step < 3"
                  type="button"
                  :aria-label="`返回${item.label}`"
                  @click="item.value === 1 ? goBackToChecks() : undefined"
                >
                  <span class="setup-step__marker"><ElIcon :size="14"><Check /></ElIcon></span>
                  <span class="setup-step__label">{{ item.label }}</span>
                </button>
                <template v-else>
                  <span class="setup-step__marker">
                    <ElIcon v-if="step > item.value" :size="14"><Check /></ElIcon>
                    <span v-else>{{ item.value }}</span>
                  </span>
                  <span class="setup-step__label">{{ item.label }}</span>
                </template>
              </li>
              <li v-if="item.value < 3" class="setup-connector" :class="{ 'is-done': step > item.value }" aria-hidden="true"><span /></li>
            </template>
          </ol>
        </nav>

        <div v-if="step === 1" class="setup-content">
          <div class="setup-heading">
            <h1 id="setup-title" ref="heading" tabindex="-1">确认运行环境</h1>
            <p>检查核心服务是否就绪。暂无在线节点也可以先完成初始化。</p>
          </div>

          <ul class="setup-checks" aria-label="环境检查结果">
            <li v-for="item in checkDefinitions" :key="item.key" :data-check="item.key">
              <span class="setup-check__icon" aria-hidden="true"><ElIcon :size="20"><component :is="item.icon" /></ElIcon></span>
              <span class="setup-check__copy"><strong>{{ item.label }}</strong><small>{{ item.description }}</small></span>
              <span class="setup-check__state" :class="`is-${checkPresentation(item.key).kind}`">
                <ElIcon :class="{ 'is-loading': setupState.loading }" aria-hidden="true"><component :is="checkPresentation(item.key).icon" /></ElIcon>
                {{ checkPresentation(item.key).label }}
              </span>
            </li>
          </ul>

          <ElAlert
            v-if="setupState.error && !status"
            class="setup-alert"
            type="error"
            :title="setupState.error"
            :closable="false"
            show-icon
          />
          <ElAlert
            v-else-if="status && failedCoreCheckCount"
            class="setup-alert"
            type="error"
            :title="`还有 ${failedCoreCheckCount} 项核心检查未通过`"
            description="请先恢复标为“未通过”的服务，再点击“重新检查”。"
            :closable="false"
            show-icon
          />
          <ElAlert
            v-else-if="noOnlineNode"
            class="setup-alert"
            type="warning"
            title="当前暂无在线节点"
            description="这不影响初始化。登录后可以添加节点并完成连接。"
            :closable="false"
            show-icon
          />
          <ElAlert
            v-else-if="status"
            class="setup-alert"
            type="success"
            title="核心服务已就绪"
            description="环境检查已完成，可以继续创建管理员账号。"
            :closable="false"
            show-icon
          />

          <div class="setup-actions">
            <ElButton v-if="status" :icon="Refresh" :loading="setupState.loading" @click="retryChecks">重新检查</ElButton>
            <ElButton
              v-if="status"
              type="primary"
              :disabled="!canContinue"
              :title="!canContinue && !setupState.loading ? '请先通过数据库、存储服务和存储扩展检查' : undefined"
              @click="continueToAdmin"
            >下一步<ElIcon class="el-icon--right"><ArrowRight /></ElIcon></ElButton>
            <ElButton v-else type="primary" :icon="Refresh" :loading="setupState.loading" @click="retryChecks">重新检查</ElButton>
          </div>
        </div>

        <div v-else-if="step === 2" class="setup-content">
          <div class="setup-heading">
            <h1 id="setup-title" ref="heading" tabindex="-1">创建管理员账号</h1>
            <p>此账号用于登录并管理整个备份中心，请使用可长期维护的内部邮箱。</p>
          </div>

          <form class="setup-form" novalidate @submit.prevent="submitSetup">
            <div class="setup-field">
              <label for="setup-email">管理员邮箱 <span aria-hidden="true">*</span></label>
              <ElInput
                id="setup-email"
                v-model="form.email"
                type="email"
                size="large"
                autocomplete="username"
                placeholder="例如 admin@example.com"
                :prefix-icon="Message"
                :disabled="submitting"
                :aria-invalid="Boolean(errors.email)"
                :aria-describedby="errors.email ? 'setup-email-error' : undefined"
                @blur="validateField('email')"
              />
              <p v-if="errors.email" id="setup-email-error" class="setup-field__error" role="alert">{{ errors.email }}</p>
            </div>

            <div class="setup-field">
              <label for="setup-name">管理员姓名 <span aria-hidden="true">*</span></label>
              <ElInput
                id="setup-name"
                v-model="form.name"
                size="large"
                autocomplete="name"
                placeholder="请输入姓名"
                :prefix-icon="User"
                :disabled="submitting"
                :aria-invalid="Boolean(errors.name)"
                :aria-describedby="errors.name ? 'setup-name-error' : undefined"
                @blur="validateField('name')"
              />
              <p v-if="errors.name" id="setup-name-error" class="setup-field__error" role="alert">{{ errors.name }}</p>
            </div>

            <div class="setup-field">
              <label for="setup-password">登录密码 <span aria-hidden="true">*</span></label>
              <ElInput
                id="setup-password"
                v-model="form.password"
                type="password"
                size="large"
                show-password
                autocomplete="new-password"
                placeholder="至少 6 个字符"
                :prefix-icon="Lock"
                :disabled="submitting"
                :aria-invalid="Boolean(errors.password)"
                :aria-describedby="errors.password ? 'setup-password-error' : 'setup-password-hint'"
                @blur="validateField('password')"
              />
              <p v-if="errors.password" id="setup-password-error" class="setup-field__error" role="alert">{{ errors.password }}</p>
              <p v-else id="setup-password-hint" class="setup-field__hint">使用 6 个或更多字符。提交后不会再次显示。</p>
            </div>

            <div class="setup-field">
              <label for="setup-passwordConfirm">确认密码 <span aria-hidden="true">*</span></label>
              <ElInput
                id="setup-passwordConfirm"
                v-model="form.passwordConfirm"
                type="password"
                size="large"
                show-password
                autocomplete="new-password"
                placeholder="再次输入登录密码"
                :prefix-icon="Lock"
                :disabled="submitting"
                :aria-invalid="Boolean(errors.passwordConfirm)"
                :aria-describedby="errors.passwordConfirm ? 'setup-confirm-error' : undefined"
                @blur="validateField('passwordConfirm')"
              />
              <p v-if="errors.passwordConfirm" id="setup-confirm-error" class="setup-field__error" role="alert">{{ errors.passwordConfirm }}</p>
            </div>

            <ElAlert v-if="submitError" class="setup-form__alert" type="error" :title="submitError" :closable="false" show-icon />
            <div class="setup-actions setup-form__actions">
              <ElButton :icon="ArrowLeft" :disabled="submitting" @click="goBackToChecks">返回检查</ElButton>
              <ElButton type="primary" native-type="submit" :loading="submitting">完成初始化</ElButton>
            </div>
          </form>
        </div>

        <div v-else-if="completion" class="setup-content setup-complete">
          <div class="setup-heading setup-heading--success">
            <span class="setup-success-icon" aria-hidden="true"><ElIcon :size="28"><CircleCheck /></ElIcon></span>
            <div><h1 id="setup-title" ref="heading" tabindex="-1">初始化已完成</h1><p>使用管理员邮箱和密码登录</p></div>
          </div>

          <div class="setup-actions setup-actions--complete">
            <span><ElIcon aria-hidden="true"><CircleCheck /></ElIcon>管理员账号已创建</span>
            <ElButton type="primary" @click="enterLogin">进入登录<ElIcon class="el-icon--right"><ArrowRight /></ElIcon></ElButton>
          </div>
        </div>
      </section>
    </div>

    <footer class="setup-footer">登录后可继续添加备份节点、存储账号与备份任务。</footer>
  </main>
</template>

<style scoped>
.setup-page { display: flex; flex-direction: column; min-height: 100dvh; padding: 32px 24px 24px; background: var(--bg); }
.setup-brand { display: flex; align-items: center; gap: 12px; width: min(680px, 100%); margin: 0 auto 32px; }
.setup-brand__mark { display: grid; place-items: center; width: 42px; height: 42px; flex: 0 0 42px; color: var(--surface); background: var(--accent); border-radius: 10px; }
.setup-brand > span:last-child { display: flex; flex-direction: column; }
.setup-brand strong { font-size: 16px; font-weight: 600; }
.setup-brand small { margin-top: 2px; color: var(--muted); font-size: 12px; }
.setup-main { display: flex; flex: 1; align-items: center; justify-content: center; width: 100%; padding-bottom: 24px; }
.setup-card { width: min(680px, 100%); min-width: 0; background: var(--surface); border: 1px solid var(--line); border-radius: 12px; box-shadow: 0 16px 44px color-mix(in srgb, var(--nav-bg) 8%, transparent); overflow: hidden; }
.setup-progress { padding: 24px 32px; background: var(--surface-subtle); border-bottom: 1px solid var(--line); }
.setup-progress ol { display: flex; align-items: flex-start; margin: 0; padding: 0; list-style: none; }
.setup-step { display: flex; align-items: center; flex: 0 0 auto; min-width: 0; color: var(--muted); font-size: 13px; }
.setup-step button { display: flex; align-items: center; gap: 8px; min-height: 32px; margin: -4px 0; padding: 0; color: inherit; background: none; border: 0; border-radius: 6px; cursor: pointer; }
.setup-step > template, .setup-step > span { flex-shrink: 0; }
.setup-step__marker { display: inline-grid; place-items: center; width: 28px; height: 28px; flex: 0 0 28px; margin-right: 8px; color: var(--muted); background: var(--surface); border: 1px solid var(--line-strong); border-radius: 50%; font-size: 12px; font-weight: 600; }
.setup-step button .setup-step__marker { margin-right: 0; }
.setup-step.is-current { color: var(--accent); font-weight: 600; }
.setup-step.is-current .setup-step__marker { color: var(--surface); background: var(--accent); border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
.setup-step.is-done { color: var(--ink-secondary); }
.setup-step.is-done .setup-step__marker { color: var(--accent); background: var(--accent-soft); border-color: var(--accent-soft); }
.setup-connector { flex: 1; min-width: 16px; height: 28px; padding: 0 12px; }
.setup-connector span { display: block; height: 1px; margin-top: 13px; background: var(--line-strong); }
.setup-connector.is-done span { background: var(--accent); }
.setup-content { padding: 32px; }
.setup-heading { margin-bottom: 24px; }
.setup-heading h1 { min-width: 0; font-size: 24px; line-height: 1.3; font-weight: 600; letter-spacing: -.025em; overflow-wrap: anywhere; }
.setup-heading h1:focus { outline: none; }
.setup-heading p { margin-top: 8px; color: var(--muted); font-size: 14px; line-height: 1.65; }
.setup-checks { margin: 0; padding: 0; list-style: none; border-top: 1px solid var(--line); }
.setup-checks li { display: flex; align-items: center; gap: 12px; min-height: 68px; padding: 12px 0; border-bottom: 1px solid var(--line); }
.setup-check__icon { display: grid; place-items: center; width: 36px; height: 36px; flex: 0 0 36px; color: var(--ink-secondary); background: var(--surface-subtle); border-radius: 8px; }
.setup-check__copy { display: flex; flex: 1; flex-direction: column; min-width: 0; }
.setup-check__copy strong { font-size: 14px; font-weight: 500; }
.setup-check__copy small { margin-top: 3px; color: var(--muted); font-size: 12px; }
.setup-check__state { display: inline-flex; align-items: center; gap: 5px; flex-shrink: 0; font-size: 12px; font-weight: 500; white-space: nowrap; }
.setup-check__state.is-success { color: var(--success); }
.setup-check__state.is-danger { color: var(--danger); }
.setup-check__state.is-warning { color: var(--warning); }
.setup-check__state.is-loading, .setup-check__state.is-pending { color: var(--muted); }
.setup-alert { margin-top: 20px; }
.setup-alert :deep(.el-alert__description) { margin-top: 4px; line-height: 1.55; }
.setup-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 24px; }
.setup-actions .el-button { min-height: 40px; margin: 0; white-space: nowrap; }
.setup-actions .el-button:active { transform: scale(.98); }
.setup-form { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px 16px; }
.setup-field { min-width: 0; }
.setup-field label { display: block; margin-bottom: 7px; color: var(--ink-secondary); font-size: 13px; font-weight: 500; }
.setup-field label span { color: var(--danger); }
.setup-field :deep(.el-input__wrapper) { min-height: 42px; }
.setup-field__hint, .setup-field__error { margin-top: 7px; font-size: 12px; line-height: 1.55; }
.setup-field__hint { color: var(--muted); }
.setup-field__error { color: var(--danger); }
.setup-form__alert, .setup-form__actions { grid-column: 1 / -1; }
.setup-form__actions { margin-top: 4px; }
.setup-heading--success { display: flex; align-items: flex-start; gap: 12px; }
.setup-success-icon { display: grid; place-items: center; width: 48px; height: 48px; flex: 0 0 48px; color: var(--success); background: var(--success-soft); border-radius: 50%; }
.setup-actions--complete { justify-content: space-between; padding-top: 20px; border-top: 1px solid var(--line); }
.setup-actions--complete > span { display: inline-flex; align-items: center; gap: 6px; color: var(--success); font-size: 12px; }
.setup-footer { width: min(680px, 100%); margin: 24px auto 0; color: var(--muted); font-size: 12px; text-align: center; }

@media (max-width: 640px) {
  .setup-page { padding: 20px 16px; }
  .setup-brand { margin-bottom: 24px; }
  .setup-main { align-items: flex-start; padding-bottom: 8px; }
  .setup-progress { padding: 20px; }
  .setup-content { padding: 24px 20px; }
  .setup-step:not(.is-current) .setup-step__label { display: none; }
  .setup-step button .setup-step__label { display: none; }
  .setup-step__marker, .setup-step button .setup-step__marker { margin-right: 0; }
  .setup-connector { padding: 0 8px; }
  .setup-form { grid-template-columns: minmax(0, 1fr); }
  .setup-form__alert, .setup-form__actions { grid-column: auto; }
  .setup-actions .el-button { min-height: 44px; }
  .setup-field :deep(.el-input__wrapper) { min-height: 44px; }
  .setup-actions--complete { align-items: stretch; flex-direction: column; }
  .setup-actions--complete .el-button { width: 100%; min-height: 44px; }
}

@media (max-width: 380px) {
  .setup-progress { padding-inline: 16px; }
  .setup-content { padding-inline: 16px; }
  .setup-checks li { gap: 8px; }
  .setup-check__icon { width: 32px; height: 32px; flex-basis: 32px; }
  .setup-check__copy small { max-width: 130px; }
  .setup-actions:not(.setup-actions--complete) .el-button { flex: 1; }
}
</style>
