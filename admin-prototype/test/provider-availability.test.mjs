import test from 'node:test'
import assert from 'node:assert/strict'
import { providerUnavailableReason } from '../src/types/provider.ts'

const provider = (overrides = {}) => ({
  name: 'Local filesystem',
  enabled: true,
  status: 'READY',
  authMode: 'none',
  capabilities: {},
  ...overrides,
})

test('enabled public Provider is available without an authorization-specific branch', () => {
  assert.equal(providerUnavailableReason(provider()), '')
})

test('disabled Provider explains its current status', () => {
  const reason = providerUnavailableReason(provider({ enabled: false, status: 'DISABLED' }))
  assert.match(reason, /尚未启用/)
  assert.match(reason, /已停用/)
})

test('generic plugin capabilities do not change availability by naming an auth mode', () => {
  for (const authMode of ['none', 'local-app', 'official-direct', 'custom']) {
    assert.equal(providerUnavailableReason(provider({ authMode, capabilities: {} })), '')
  }
})

test('declared accountCreation=false stays selectable when enabled (旧实现反例)', () => {
  // 用户确认"只要启动都是开放的，用户都可以使用"：声明不支持创建的
  // 能力只是运行时描述，不得作为选择门。旧实现在此拦截，本断言对旧实现失败。
  const enabledNoCreation = providerUnavailableReason(provider({ capabilities: { accountCreation: false } }))
  assert.equal(enabledNoCreation, '')
  const withRuntimeFlags = providerUnavailableReason(provider({ capabilities: { accountCreation: false, runtimeAuthorized: false, directAuthorization: false } }))
  assert.equal(withRuntimeFlags, '')
})

test('enabled providers stay available regardless of authorization runtime state (旧实现反例)', () => {
  // 旧实现在 enabled 后仍拦截 runtimeAuthorized/directAuthorization=false，
  // 并因 AUTH_REQUIRED/UNVERIFIED 状态禁选；本组断言对旧实现全部失败。
  const cases = [
    { capabilities: { runtimeAuthorized: false }, status: 'READY' },
    { capabilities: { runtimeAuthorized: false }, status: 'AUTH_REQUIRED' },
    { capabilities: { directAuthorization: false }, status: 'UNVERIFIED' },
    { capabilities: { runtimeAuthorized: false, directAuthorization: false }, status: 'AUTH_REQUIRED' },
    { capabilities: {}, status: 'AUTH_REQUIRED' },
    { capabilities: {}, status: 'UNVERIFIED' },
    { capabilities: {}, status: '' },
  ]
  for (const overrides of cases) {
    assert.equal(providerUnavailableReason(provider(overrides)), '', JSON.stringify(overrides))
  }
})

test('the admin enable switch is the only selection gate', () => {
  // 唯一禁选门是管理员未启用；禁用优先于一切能力声明。
  const disabled = providerUnavailableReason(provider({ enabled: false, capabilities: { runtimeAuthorized: false } }))
  assert.match(disabled, /尚未启用/)
  const disabledNoCreation = providerUnavailableReason(provider({ enabled: false, capabilities: { accountCreation: false } }))
  assert.match(disabledNoCreation, /尚未启用/)
  assert.doesNotMatch(disabledNoCreation, /不支持创建/)
})

test('declared-ready capabilities stay available regardless of auth mode', () => {
  for (const authMode of ['none', 'local-app', 'official-direct', 'custom']) {
    const reason = providerUnavailableReason(provider({ authMode, capabilities: { accountCreation: true, directAuthorization: true, runtimeAuthorized: true } }))
    assert.equal(reason, '')
  }
})
