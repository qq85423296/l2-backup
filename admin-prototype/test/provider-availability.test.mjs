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

test('explicitly missing capabilities block selection with the server status', () => {
  const noCreation = providerUnavailableReason(provider({ capabilities: { accountCreation: false } }))
  assert.match(noCreation, /不支持创建存储空间/)
  assert.match(noCreation, /已就绪/)

  const noRuntimeAuth = providerUnavailableReason(provider({ status: 'AUTH_REQUIRED', capabilities: { runtimeAuthorized: false } }))
  assert.match(noRuntimeAuth, /运行时未完成授权/)
  assert.match(noRuntimeAuth, /待授权/)

  const noDirectAuth = providerUnavailableReason(provider({ capabilities: { directAuthorization: false } }))
  assert.match(noDirectAuth, /尚未提供授权模块/)
})

test('declared-ready capabilities stay available regardless of auth mode', () => {
  for (const authMode of ['none', 'local-app', 'official-direct', 'custom']) {
    const reason = providerUnavailableReason(provider({ authMode, capabilities: { accountCreation: true, directAuthorization: true, runtimeAuthorized: true } }))
    assert.equal(reason, '')
  }
})
