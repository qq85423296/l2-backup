import test from 'node:test'
import assert from 'node:assert/strict'
import {
  coreSetupChecksPass,
  parseSetupCompletion,
  parseSetupStatus,
  validateAdminSetup,
} from '../src/types/setup.ts'
import { resolveSetupRedirect } from '../src/router/setup.ts'

const checks = { database: true, storage: true, agent: false, providers: true }
const validAdmin = {
  email: ' owner@example.com ',
  name: ' 平台管理员 ',
  password: 'abc123',
  passwordConfirm: 'abc123',
}
const completion = {
  completed: true,
  loginUrl: '/login',
}

test('admin setup validation accepts six characters and trimmed identity fields', () => {
  assert.deepEqual(validateAdminSetup(validAdmin), {})
  assert.equal(validateAdminSetup({ ...validAdmin, password: 'abc12', passwordConfirm: 'abc12' }).password, '密码至少需要 6 个字符。')
  assert.match(validateAdminSetup({ ...validAdmin, passwordConfirm: 'different-password' }).passwordConfirm, /不一致/)
})

test('admin setup validation reports email, name and confirmation problems', () => {
  const errors = validateAdminSetup({ email: 'invalid', name: ' ', password: '', passwordConfirm: '' })
  assert.match(errors.email, /有效的邮箱/)
  assert.match(errors.name, /姓名/)
  assert.match(errors.password, /设置登录密码/)
  assert.match(errors.passwordConfirm, /再次输入/)
})

test('core checks allow a node-free first run but never ignore a failed core service', () => {
  assert.equal(coreSetupChecksPass(checks), true)
  for (const key of ['database', 'storage', 'providers']) {
    assert.equal(coreSetupChecksPass({ ...checks, [key]: false }), false)
  }
})

test('setup status parser preserves all checks and only requires a token during setup', () => {
  assert.deepEqual(parseSetupStatus({ needsSetup: true, setupToken: 'one-time-token', checks }), {
    needsSetup: true,
    setupToken: 'one-time-token',
    checks,
  })
  assert.equal(parseSetupStatus({ needsSetup: false, checks }).setupToken, undefined)
  assert.throws(() => parseSetupStatus({ needsSetup: true, checks }), /暂不可用/)
  assert.throws(() => parseSetupStatus({ needsSetup: true, setupToken: 'secret', checks: { ...checks, storage: 'yes' } }), /不完整/)
})

test('completion parser accepts the password-only result and rejects unsafe or incomplete results', () => {
  assert.deepEqual(parseSetupCompletion(completion), completion)
  assert.deepEqual(parseSetupCompletion({ ...completion, totpSecret: 'legacy-field' }), completion)
  assert.throws(() => parseSetupCompletion({ ...completion, loginUrl: 'https://example.com/login' }), /登录地址无效/)
  assert.throws(() => parseSetupCompletion({ completed: true }), /登录地址无效/)
  assert.throws(() => parseSetupCompletion({ loginUrl: '/login' }), /结果不完整/)
})

test('router policy redirects the root and protected pages to setup only when needed', () => {
  const pending = { needsSetup: true, setupToken: 'one-time-token', checks }
  for (const path of ['/', '/login', '/app/overview', '/admin/overview']) {
    assert.equal(resolveSetupRedirect(path, pending), '/setup')
  }
  assert.equal(resolveSetupRedirect('/setup', pending), null)
  assert.equal(resolveSetupRedirect('/login', null), null)
})

test('completed setup cannot be reopened and normal login remains available', () => {
  const completed = { needsSetup: false, checks }
  assert.equal(resolveSetupRedirect('/setup', completed), '/login')
  assert.equal(resolveSetupRedirect('/login', completed), null)
  assert.equal(resolveSetupRedirect('/app/overview', completed), null)
})

test('gateway auth mode skips password pages and preserves workspace routes', () => {
  const gateway = { needsSetup: false, checks, authMode: 'gateway' }
  assert.equal(parseSetupStatus(gateway).authMode, 'gateway')
  assert.equal(resolveSetupRedirect('/login', gateway), '/app/overview')
  assert.equal(resolveSetupRedirect('/setup', gateway), '/app/overview')
  assert.equal(resolveSetupRedirect('/app/overview', gateway), null)
  assert.equal(resolveSetupRedirect('/app/tasks', gateway), null)
})
