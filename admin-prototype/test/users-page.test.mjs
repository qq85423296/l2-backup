import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const page = readFileSync(new URL('../src/views/UsersPage.vue', import.meta.url), 'utf8')
const createImplementation = page.slice(
  page.indexOf('async function createUser()'),
  page.indexOf('function openEdit'),
)
const createDialog = page.slice(
  page.indexOf('<ElDialog v-model="createOpen"'),
  page.indexOf('<ElDialog v-model="editOpen"'),
)
const realForm = createDialog.slice(
  createDialog.indexOf('<template v-if="isRealMode">'),
  createDialog.indexOf('<template v-else>'),
)
const demoForm = createDialog.slice(createDialog.indexOf('<template v-else>'))

test('REAL user creation sends only identity, password, and admin/user account type', () => {
  assert.match(createImplementation, /name: newUser\.name\.trim\(\)/)
  assert.match(createImplementation, /password: newUser\.password/)
  assert.match(createImplementation, /role: newUser\.isAdmin \? 'admin' : 'user'/)
  assert.doesNotMatch(createImplementation, /roleIds|groupIds|nodeIds|accountIds|totpSecret|role-platform-admin|role-auditor|role-viewer/)
  assert.match(realForm, /v-model="newUser\.password"/)
  assert.match(realForm, /v-model="newUser\.isAdmin"/)
  assert.match(createDialog, /设为管理员/)
})

test('REAL create form has no role, group, resource grant, or initial TOTP controls', () => {
  for (const label of ['姓名', '邮箱']) {
    assert.match(createDialog, new RegExp(`<ElFormItem label="${label}" required>`))
  }
  assert.match(realForm, /<ElFormItem label="初始密码" required>/)
  assert.doesNotMatch(realForm, /角色（至少一项）|加入用户组|节点授权|存储账号授权|TOTP|totpSecret|newUser\.(roles|group|nodeIds|accountIds)/)
  assert.doesNotMatch(page, /generateInitialTotp|newUser\.totpSecret/)
})

test('user list shows only admin/user two types with plan columns', () => {
  // 方案 §4.1：邮箱、名称、是否管理员、账号状态、创建时间、最近登录
  for (const col of ['用户邮箱', '名称', '是否管理员', '账号状态', '创建时间', '最近登录']) {
    assert.match(page, new RegExp(`<ElTableColumn label="${col}"`))
  }
  assert.match(page, /'管理员' : '普通用户'/)
  assert.doesNotMatch(page, /用户组|角色管理|授权矩阵|access-roles|access-groups/)
})

test('user management has no MFA/TOTP surface and destructive actions skip second-factor prompts', () => {
  assert.doesNotMatch(page, /mfaMethods|mfa-reset|totpCode|mfaRequired|completeMfaLogin|openMfaAction|mfaActionOpen/i)
  assert.doesNotMatch(page, /二次认证|TOTP|恢复码/)
  // 删除用户直接确认，不再要求验证码；不再提供单独撤销会话（启停/重置密码覆盖会话撤销）
  assert.match(page, /apiFetch\(`\/api\/admin\/v1\/users\/\$\{encodeURIComponent\(user\.id\)\}`, \{ method: 'DELETE' \}\)/)
  assert.doesNotMatch(page, /revoke-sessions/)
  // CSV 导出不包含 MFA 列
  assert.doesNotMatch(page, /'MFA'/)
  // 最后一位管理员保护
  assert.match(page, /需要至少保留一位可登录的管理员|至少保留一位可登录的管理员/)
})
