import test from 'node:test'
import assert from 'node:assert/strict'
import {
  buildDefaultAccountConfig,
  isAccountAuthorizedStatus,
  resolveAccountProviderUi,
  resolveProviderCapabilities,
} from '../src/types/provider-ui.ts'

function providerFixture(overrides = {}) {
  return {
    id: 'external-plugin-x',
    driver: 'external-plugin-x',
    name: '外部插件示例',
    description: '',
    authSchema: { type: 'object', properties: {}, additionalProperties: false },
    authMode: 'official-direct',
    capabilities: { authMode: 'official-direct', accountCreation: true, directAuthorization: true },
    enabled: true,
    status: 'READY',
    cloud: true,
    ...overrides,
  }
}

test('external official-direct plugin metadata drives interactive auth and managed target', () => {
  const ui = resolveProviderCapabilities(providerFixture())
  assert.equal(ui.authUi, 'interactive')
  assert.equal(ui.requiresInteractiveAuth, true)
  assert.equal(ui.serverManagedTarget, true)
  assert.equal(ui.encryptionPolicy, 'optional')
  assert.equal(ui.displayName, '外部插件示例')
})

test('local-path provider needs no interactive auth and uses fixed encryption', () => {
  const ui = resolveProviderCapabilities(providerFixture({
    id: 'local-fs', driver: 'local-fs', authMode: 'local-path',
    capabilities: { productionWrite: true, cloudProvider: false },
  }))
  assert.equal(ui.authUi, 'none')
  assert.equal(ui.requiresInteractiveAuth, false)
  assert.equal(ui.serverManagedTarget, false)
  assert.equal(ui.taskWatch, true)
  assert.equal(ui.encryptionPolicy, 'fixed')
})

test('capability flags override authMode-derived defaults', () => {
  const ui = resolveProviderCapabilities(providerFixture({
    capabilities: {
      accountCreation: true,
      serverManagedTarget: false,
      taskWatch: true,
      manualTestTasks: false,
      encryptionPolicy: 'fixed',
      backupBrowse: false,
      nodeStagingDownload: false,
    },
  }))
  assert.equal(ui.serverManagedTarget, false)
  assert.equal(ui.manualTestTasks, false)
  assert.equal(ui.encryptionPolicy, 'fixed')
  assert.equal(ui.backupBrowse, false)
  assert.equal(ui.nodeStagingDownload, false)
})

test('capabilities.authUi takes precedence over authMode inference', () => {
  const ui = resolveProviderCapabilities(providerFixture({
    authMode: 'unknown-new-mode',
    capabilities: { authUi: 'local-runtime', accountCreation: true },
  }))
  assert.equal(ui.authUi, 'local-runtime')
})

test('account without metadata falls back to generic external-plugin defaults', () => {
  const ui = resolveAccountProviderUi({ provider: 'some-external-id' }, null)
  assert.equal(ui.authUi, 'interactive')
  assert.equal(ui.requiresInteractiveAuth, true)
  assert.equal(ui.serverManagedTarget, true)
  assert.equal(ui.displayName, 'some-external-id')
})

test('account with embedded authMode metadata skips catalog lookup', () => {
  const ui = resolveAccountProviderUi({
    provider: 'some-external-id',
    providerName: '插件显示名',
    providerAuthMode: 'local-path',
  }, null)
  assert.equal(ui.authUi, 'none')
  assert.equal(ui.requiresInteractiveAuth, false)
  assert.equal(ui.displayName, '插件显示名')
})

test('account resolves through provider catalog by id only, never by vendor brand', () => {
  const catalog = new Map([
    ['external-plugin-x', providerFixture()],
    ['another-plugin', providerFixture({ id: 'another-plugin', name: '另一个插件', authMode: 'local-app', capabilities: { runtimeAuthorized: false } })],
  ])
  const direct = resolveAccountProviderUi({ provider: 'external-plugin-x' }, catalog)
  assert.equal(direct.displayName, '外部插件示例')
  assert.equal(direct.requiresInteractiveAuth, true)
  const localApp = resolveAccountProviderUi({ provider: 'another-plugin', providerName: '另一个插件' }, catalog)
  assert.equal(localApp.authUi, 'local-runtime')
})

test('authorized account statuses are server-defined values only', () => {
  assert.equal(isAccountAuthorizedStatus('manual-test-ready'), true)
  assert.equal(isAccountAuthorizedStatus('授权有效'), true)
  assert.equal(isAccountAuthorizedStatus('pending-authorization'), false)
  assert.equal(isAccountAuthorizedStatus(''), false)
  assert.equal(isAccountAuthorizedStatus(null), false)
})

test('default account config is derived from authSchema defaults only', () => {
  const schema = {
    type: 'object',
    properties: {
      root: { type: 'string', description: '路径' },
      region: { type: 'string', default: 'north' },
      limit: { type: 'number', default: 5 },
    },
    required: ['root'],
  }
  assert.deepEqual(buildDefaultAccountConfig(schema), { region: 'north', limit: 5 })
  assert.deepEqual(buildDefaultAccountConfig(null), {})
  assert.deepEqual(buildDefaultAccountConfig({ type: 'object' }), {})
})
