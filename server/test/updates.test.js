import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { DatabaseSync } from 'node:sqlite'
import { canonicalize } from '../src/lib/json.js'
import { loadConfig } from '../src/config.js'
import {
  UPDATE_APP,
  compareVersions,
  createUpdateService,
  currentNodeArch,
  inspectCorePackage,
  manifestPayload,
  releasePayload,
} from '../src/services/updates.js'
import { applyCoreUpdate } from '../../scripts/apply-core-update.mjs'
import { login, request, startTestServer } from './helpers.js'

const keys = generateKeyPairSync('ed25519')
const publicKeyPem = keys.publicKey.export({ type: 'spki', format: 'pem' })
const arch = currentNodeArch()
const sha256 = value => createHash('sha256').update(value).digest('hex')
const signPayload = payload => sign(null, Buffer.from(canonicalize(payload)), keys.privateKey).toString('base64')

function octal(value, length) {
  return `${value.toString(8).padStart(length - 1, '0')}\0`
}

function tarEntry(name, data, type = '0') {
  const header = Buffer.alloc(512)
  header.write(name, 0, 100, 'utf8')
  header.write(octal(0o644, 8), 100)
  header.write(octal(0, 8), 108)
  header.write(octal(0, 8), 116)
  header.write(octal(data.length, 12), 124)
  header.write(octal(0, 12), 136)
  header.write('        ', 148)
  header.write(type, 156)
  header.write('ustar\0', 257)
  header.write('00', 263)
  let checksum = 0
  for (const byte of header) checksum += byte
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148)
  const padding = Buffer.alloc(Math.ceil(data.length / 512) * 512 - data.length)
  return Buffer.concat([header, data, padding])
}

function packageFixture({ version = '0.2.0', releaseArch = arch, files = {}, packageSigned = false } = {}) {
  const coreFiles = {
    'package.json': Buffer.from(`${JSON.stringify({ name: 'l2-cloud-backup-center', version, private: true, type: 'module' }, null, 2)}\n`),
    'server/src/index.js': Buffer.from(`// signed fixture ${version}\n`),
    ...files,
  }
  const manifest = {
    app: UPDATE_APP,
    version,
    arch: releaseArch,
    files: Object.fromEntries(Object.entries(coreFiles).map(([name, data]) => [name, sha256(data)])),
  }
  if (packageSigned) manifest.signature = signPayload(manifestPayload(manifest))
  const entries = [tarEntry('update-manifest.json', Buffer.from(JSON.stringify(manifest))),
    ...Object.entries(coreFiles).map(([name, data]) => tarEntry(name, data))]
  return gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)]))
}

function releaseFixture(origin, packageBytes, { version = '0.2.0', releaseArch = arch, feedSigned = true, url = `${origin}/package.tar.gz` } = {}) {
  const release = {
    app: UPDATE_APP,
    version,
    arch: releaseArch,
    url,
    sha256: sha256(packageBytes),
  }
  if (feedSigned) release.signature = signPayload(releasePayload(release))
  return release
}

async function releaseServer(t, packageBytes, release) {
  const state = { packageBytes, release, packageRequests: 0 }
  const fixture = http.createServer((req, res) => {
    if (req.url === '/feed.json') {
      const body = Buffer.from(JSON.stringify(state.release))
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': body.length })
      res.end(body)
      return
    }
    if (req.url === '/package.tar.gz') {
      state.packageRequests += 1
      res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': state.packageBytes.length })
      res.end(state.packageBytes)
      return
    }
    res.writeHead(404).end()
  })
  fixture.listen(0, '127.0.0.1')
  await once(fixture, 'listening')
  t.after(async () => {
    await new Promise(resolve => fixture.close(resolve))
  })
  return { fixture, state, origin: `http://127.0.0.1:${fixture.address().port}` }
}

function updateConfig(directory, origin, overrides = {}) {
  return loadConfig({
    CONTROL_DB_PATH: path.join(directory, 'control.db'),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    UPDATE_CORE_ROOT: path.join(directory, 'core'),
    UPDATE_STATE_DIR: path.join(directory, 'update-state'),
    UPDATE_FEED_URL: `${origin}/feed.json`,
    UPDATE_TRUSTED_FEEDS: `${origin}/feed.json`,
    UPDATE_TRUSTED_ORIGINS: origin,
    UPDATE_PUBLIC_KEY: publicKeyPem,
    UPDATE_HEALTH_URL: 'http://127.0.0.1:9/health/ready',
    ...overrides,
  })
}

function makeCore(directory) {
  const coreRoot = path.join(directory, 'core')
  fs.mkdirSync(path.join(coreRoot, 'server', 'src'), { recursive: true })
  fs.mkdirSync(path.join(coreRoot, 'data'), { recursive: true })
  fs.mkdirSync(path.join(coreRoot, 'plugins', 'installed'), { recursive: true })
  fs.mkdirSync(path.join(coreRoot, 'agent', 'src', 'plugins', 'legacy'), { recursive: true })
  fs.writeFileSync(path.join(coreRoot, 'package.json'), `${JSON.stringify({ name: 'fixture-core', version: '0.1.0' })}\n`)
  fs.writeFileSync(path.join(coreRoot, 'server', 'src', 'index.js'), '// old core\n')
  fs.writeFileSync(path.join(coreRoot, 'data', 'control.db'), 'persistent-data\n')
  fs.writeFileSync(path.join(coreRoot, 'plugins', 'installed', 'plugin.json'), '{"id":"installed"}\n')
  fs.writeFileSync(path.join(coreRoot, 'agent', 'src', 'plugins', 'legacy', 'index.js'), '// installed legacy plugin\n')
  return coreRoot
}

function handoffRequest(coreRoot, workDir, archivePath, release) {
  const id = randomUUID()
  return {
    format: 'l2-backup-core-update/1',
    id,
    coreRoot,
    workDir,
    archivePath,
    statusPath: path.join(workDir, 'status.json'),
    release,
    previousVersion: '0.1.0',
    currentArch: arch,
    healthUrl: 'http://127.0.0.1:9/health/ready',
    healthTimeoutMs: 1,
    healthIntervalMs: 1,
    serverPid: 123456,
    limits: { maxPackageBytes: 64 * 1024 * 1024, maxUnpackedBytes: 128 * 1024 * 1024, maxFiles: 100 },
  }
}

function unsignedInstalledPlugin(config, compatibility) {
  const id = 'update-fixture-plugin'
  const version = '1.0.0'
  const root = path.join(config.pluginDir, id, version)
  fs.mkdirSync(path.join(root, 'agent'), { recursive: true })
  fs.mkdirSync(path.join(root, 'server'), { recursive: true })
  const files = {
    'agent/index.js': `export const provider={id:'${id}',version:'${version}',authMode:'official-direct'}; export function createDirectProvider(){return {}}\n`,
    'server/provider.json': JSON.stringify({ id, name: id, version, authMode: 'official-direct' }),
  }
  for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(root, name), content)
  const manifest = {
    app: UPDATE_APP, kind: 'storage-plugin', apiVersion: 1, id, version, name: id,
    entry: 'agent/index.js', signature: 'local-unsigned', compatibility,
    files: Object.fromEntries(Object.entries(files).map(([name, content]) => [name, sha256(content)])),
  }
  fs.writeFileSync(path.join(root, 'manifest.json'), JSON.stringify(manifest))
  const timestamp = new Date().toISOString()
  fs.writeFileSync(path.join(config.pluginDir, id, 'current.json'), JSON.stringify({
    id, version, enabled: true, runtimeEnabled: true, installedAt: timestamp, updatedAt: timestamp,
  }))
}

test('signed check selects a newer compatible release and persists evidence across service restart', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'signed-check-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture()
  const initial = await releaseServer(t, packageBytes, null)
  const release = releaseFixture(initial.origin, packageBytes)
  initial.state.release = release
  const config = updateConfig(directory, initial.origin, { UPDATE_GITHUB_URL: 'https://github.com/example/l2-backup' })
  const service = createUpdateService(config)
  assert.equal(service.getUpdates().reason, 'NOT_CHECKED')
  assert.equal(service.getUpdates().latest, null)
  const checked = await service.check()
  assert.equal(checked.currentVersion, '0.1.0')
  assert.equal(checked.latest.version, '0.2.0')
  assert.equal(checked.latest.signatureVerified, true)
  assert.equal(checked.latest.signatureSource, 'feed')
  assert.equal(checked.updateAvailable, true)
  assert.equal(checked.canApply, true)
  assert.equal(checked.githubUrl, 'https://github.com/example/l2-backup')
  const restarted = createUpdateService(config)
  assert.equal(restarted.getUpdates().latest.signatureVerified, true)
  assert.equal(restarted.getUpdates().reason, 'UPDATE_AVAILABLE')
  assert.equal(restarted.status().state, 'IDLE')
})

test('unsigned feed requires a signed package; apply stages bytes and only hands off a verified request', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'signed-stage-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture({ packageSigned: true })
  const fixture = await releaseServer(t, packageBytes, null)
  fixture.state.release = releaseFixture(fixture.origin, packageBytes, { feedSigned: false })
  const config = updateConfig(directory, fixture.origin)
  let handoff = null
  const service = createUpdateService(config, {
    spawnUpdater: async input => { handoff = input; return { pid: 654321 } },
  })
  const checked = await service.check()
  assert.equal(checked.reason, 'PACKAGE_SIGNATURE_REQUIRED')
  assert.equal(checked.latest.signatureVerified, false)
  const applied = await service.apply({ version: '0.2.0' })
  assert.equal(applied.accepted, true)
  assert.equal(applied.state, 'APPLYING')
  assert.equal(applied.updaterPid, 654321)
  assert.equal(applied.preserved.data, true)
  assert.equal(applied.preserved.plugins, true)
  assert.equal(fixture.state.packageRequests, 1)
  assert.ok(handoff.requestPath)
  assert.equal(handoff.request.release.signatureVerified, true)
  assert.equal(handoff.request.release.signatureSource, 'package')
  assert.equal(handoff.request.pluginArchiveDir, config.pluginArchiveDir)
  assert.equal(fs.existsSync(handoff.request.archivePath), true)
  assert.equal(fs.readFileSync(path.join(config.updateCoreRoot, 'server', 'src', 'index.js'), 'utf8'), '// old core\n')
  const cached = service.getUpdates()
  assert.equal(cached.latest.signatureVerified, true)
  assert.equal(cached.latest.signatureSource, 'package')
  assert.equal(cached.updateAvailable, true)
  assert.equal(cached.canApply, false)
  const restarted = createUpdateService(config)
  assert.equal(restarted.status().state, 'APPLYING')
  assert.equal(restarted.status().targetVersion, '0.2.0')
  await assert.rejects(service.apply({ version: '0.2.0' }), error => error.code === 'UPDATE_IN_PROGRESS')
})

test('unsigned remote core packages remain rejected even when their hashes match', () => {
  const packageBytes = packageFixture()
  const release = releaseFixture('https://github.com/example/l2-backup/core.tar.gz', packageBytes, { feedSigned: false })
  assert.throws(() => inspectCorePackage(packageBytes, { release, publicKey: keys.publicKey }),
    error => error.code === 'UPDATE_SIGNATURE_REQUIRED')
})

test('invalid signatures, untrusted package URLs, and hash mismatches never reach updater handoff', async t => {
  for (const scenario of ['signature', 'host', 'hash']) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), `signed-reject-${scenario}-`))
    makeCore(directory)
    const packageBytes = packageFixture()
    const fixture = await releaseServer(t, packageBytes, null)
    let release = releaseFixture(fixture.origin, packageBytes)
    if (scenario === 'signature') release = { ...release, version: '0.2.1' }
    if (scenario === 'host') release = releaseFixture('http://untrusted.invalid', packageBytes, { url: 'http://127.0.0.1:9/package.tar.gz' })
    if (scenario === 'hash') release = { ...release, sha256: '0'.repeat(64), signature: null }
    fixture.state.release = release
    const config = updateConfig(directory, fixture.origin)
    let spawned = false
    const service = createUpdateService(config, { spawnUpdater: async () => { spawned = true; return {} } })
    if (scenario === 'hash') {
      await service.check()
      await assert.rejects(service.apply({ version: '0.2.0' }), error => error.code === 'UPDATE_HASH_MISMATCH')
      assert.equal(service.status().state, 'FAILED')
    } else {
      await assert.rejects(service.check(), error => error.code === (scenario === 'host' ? 'UPDATE_HOST_BLOCKED' : 'UPDATE_SIGNATURE_INVALID'))
    }
    assert.equal(spawned, false)
    assert.equal(fixture.state.packageRequests, scenario === 'hash' ? 1 : 0)
    fs.rmSync(directory, { recursive: true, force: true })
  }
})

test('zero-config gitee feed accepts the raw CDN redirect host without extra trust config', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'gitee-cdn-feed-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  // Gitee raw 永远 302 到 raw.giteeusercontent.com；默认零配置 feed 不设置任何
  // UPDATE_TRUSTED_* 环境变量，发布包 URL 位于该官方 CDN 主机也必须通过校验。
  const packageBytes = packageFixture()
  const release = releaseFixture('https://raw.giteeusercontent.com', packageBytes, {
    url: 'https://raw.giteeusercontent.com/zhpjuyun/l2-backup/raw/main/releases/l2-backup-0.2.25.tar.gz.b64',
  })
  const fetchImpl = async () => new Response(JSON.stringify(release), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  })
  const config = updateConfig(directory, 'https://unused.invalid', {
    UPDATE_FEED_URL: 'https://gitee.com/zhpjuyun/l2-backup/raw/main/releases/latest.json',
    UPDATE_TRUSTED_FEEDS: '',
    UPDATE_TRUSTED_ORIGINS: '',
  })
  const service = createUpdateService(config, { fetch: fetchImpl })
  const result = await service.check()
  assert.equal(result.latest?.version, '0.2.0')
  assert.equal(result.updateAvailable, true)
  assert.equal(result.reason, 'UPDATE_AVAILABLE')
})

test('detached fixture apply verifies new directories and preserves data and installed plugins', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'core-apply-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const coreRoot = makeCore(directory)
  const workDir = path.join(directory, 'update-state')
  const packageBytes = packageFixture({ files: {
    'server/src/new/nested/feature.js': Buffer.from('export const feature = true\n'),
    'public/new/index.html': Buffer.from('<title>new fixture</title>\n'),
  } })
  const release = releaseFixture('https://github.com/example/l2-backup/releases/download/v0.2.0/core.tar.gz', packageBytes)
  const stage = path.join(workDir, 'staging', 'fixture-success')
  fs.mkdirSync(stage, { recursive: true })
  const archivePath = path.join(stage, 'package.tar.gz')
  fs.writeFileSync(archivePath, packageBytes)
  const updateRequest = handoffRequest(coreRoot, workDir, archivePath, release)
  const restarts = []
  const result = await applyCoreUpdate(updateRequest, {
    publicKey: publicKeyPem,
    restart: async request => { restarts.push(request.expectedVersion) },
    waitForHealth: async (_request, version) => version === '0.2.0',
  })
  assert.equal(result.state, 'SUCCEEDED')
  assert.deepEqual(restarts, ['0.2.0'])
  assert.equal(JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8')).version, '0.2.0')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'server', 'src', 'new', 'nested', 'feature.js'), 'utf8'), 'export const feature = true\n')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'public', 'new', 'index.html'), 'utf8'), '<title>new fixture</title>\n')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'data', 'control.db'), 'utf8'), 'persistent-data\n')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'plugins', 'installed', 'plugin.json'), 'utf8'), '{"id":"installed"}\n')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'agent', 'src', 'plugins', 'legacy', 'index.js'), 'utf8'), '// installed legacy plugin\n')
  assert.equal(fs.readFileSync(path.join(workDir, 'backups', updateRequest.id, 'files', 'server', 'src', 'index.js'), 'utf8'), '// old core\n')
  const status = JSON.parse(fs.readFileSync(updateRequest.statusPath, 'utf8'))
  assert.equal(status.state, 'SUCCEEDED')
  assert.deepEqual(status.preserved, { data: true, plugins: true })
})

test('failed target health restores previous core and removes new files without touching data/plugins', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'core-rollback-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const coreRoot = makeCore(directory)
  const workDir = path.join(directory, 'update-state')
  const packageBytes = packageFixture({ files: {
    'server/src/new/nested/feature.js': Buffer.from('export const feature = true\n'),
  } })
  const release = releaseFixture('https://gitee.com/example/l2-backup/releases/download/v0.2.0/core.tar.gz', packageBytes)
  const stage = path.join(workDir, 'staging', 'fixture-rollback')
  fs.mkdirSync(stage, { recursive: true })
  const archivePath = path.join(stage, 'package.tar.gz')
  fs.writeFileSync(archivePath, packageBytes)
  const updateRequest = handoffRequest(coreRoot, workDir, archivePath, release)
  const restarts = []
  const health = []
  const result = await applyCoreUpdate(updateRequest, {
    publicKey: publicKeyPem,
    restart: async request => { restarts.push(request.expectedVersion) },
    waitForHealth: async (_request, version) => { health.push(version); return version === '0.1.0' },
  })
  assert.equal(result.state, 'ROLLED_BACK')
  assert.deepEqual(restarts, ['0.2.0', '0.1.0'])
  assert.deepEqual(health, ['0.2.0', '0.1.0'])
  assert.equal(JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8')).version, '0.1.0')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'server', 'src', 'index.js'), 'utf8'), '// old core\n')
  assert.equal(fs.existsSync(path.join(coreRoot, 'server', 'src', 'new', 'nested', 'feature.js')), false)
  assert.equal(fs.readFileSync(path.join(coreRoot, 'data', 'control.db'), 'utf8'), 'persistent-data\n')
  assert.equal(fs.readFileSync(path.join(coreRoot, 'plugins', 'installed', 'plugin.json'), 'utf8'), '{"id":"installed"}\n')
  const status = JSON.parse(fs.readFileSync(updateRequest.statusPath, 'utf8'))
  assert.equal(status.state, 'ROLLED_BACK')
  assert.equal(status.error.code, 'HEALTH_CHECK_FAILED')
  assert.deepEqual(status.rollback, { attempted: true, succeeded: true })
})

test('manifest rejects persistent data/plugin replacement but permits generic plugin framework source', () => {
  for (const forbidden of [
    'data/control.db', 'plugins/installed/plugin.json', 'plugin-archives/generic/1.0.0.zip',
    'server/data/control.db', 'server/plugins/installed/plugin.json', 'server/plugin-archives/generic/1.0.0.zip',
    'agent/data/state.json', 'agent/plugins/installed/plugin.json', 'agent/plugin-archives/generic/1.0.0.zip',
  ]) {
    const bytes = packageFixture({ files: { [forbidden]: Buffer.from('malicious replacement\n') } })
    const release = releaseFixture('https://github.com/example/l2-backup/core.tar.gz', bytes)
    assert.throws(() => inspectCorePackage(bytes, {
      release: { ...release, signatureVerified: true },
      publicKey: keys.publicKey,
    }), error => error.code === 'CORE_PATH_BLOCKED')
  }
  const bytes = packageFixture({ files: { 'agent/src/plugins/framework/index.js': Buffer.from('// generic framework update\n') } })
  const release = releaseFixture('https://github.com/example/l2-backup/core.tar.gz', bytes)
  const inspected = inspectCorePackage(bytes, { release: { ...release, signatureVerified: true }, publicKey: keys.publicKey })
  assert.equal(inspected.files.has('agent/src/plugins/framework/index.js'), true)
})

test('installed plugin incompatibility blocks update before updater handoff', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-update-incompatible-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture()
  const fixture = await releaseServer(t, packageBytes, null)
  fixture.state.release = releaseFixture(fixture.origin, packageBytes)
  const config = updateConfig(directory, fixture.origin)
  unsignedInstalledPlugin(config, { core: '>=99.0.0', providerApi: 1 })
  let spawned = false
  const service = createUpdateService(config, { spawnUpdater: async () => { spawned = true; return {} } })
  const checked = await service.check()
  assert.equal(checked.reason, 'PLUGIN_INCOMPATIBLE')
  assert.equal(checked.canApply, false)
  assert.equal(checked.pluginCompatibility.items[0].id, 'update-fixture-plugin')
  await assert.rejects(service.apply({ version: '0.2.0' }), error => error.code === 'PLUGIN_INCOMPATIBLE')
  assert.equal(spawned, false)
  assert.equal(service.status().state, 'FAILED')
  assert.equal(fs.readFileSync(path.join(config.updateCoreRoot, 'server', 'src', 'index.js'), 'utf8'), '// old core\n')
})

test('container deployment fails closed before downloading a self-update', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'container-update-blocked-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture()
  const fixture = await releaseServer(t, packageBytes, null)
  fixture.state.release = releaseFixture(fixture.origin, packageBytes)
  const config = updateConfig(directory, fixture.origin, { UPDATE_INSTALL_MODE: 'container' })
  let spawned = false
  const service = createUpdateService(config, { spawnUpdater: async () => { spawned = true; return {} } })
  const checked = await service.check()
  assert.equal(checked.reason, 'UPDATE_HOST_REQUIRED')
  assert.equal(checked.canApply, false)
  await assert.rejects(service.apply({ version: '0.2.0' }), error => error.code === 'UPDATE_HOST_REQUIRED')
  assert.equal(spawned, false)
  assert.equal(fixture.state.packageRequests, 0)
})

test('container with shared host orchestration stages a signed request without writing core', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'container-host-request-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const coreRoot = makeCore(directory)
  const before = sha256(fs.readFileSync(path.join(coreRoot, 'server', 'src', 'index.js')))
  const packageBytes = packageFixture()
  const fixture = await releaseServer(t, packageBytes, null)
  fixture.state.release = releaseFixture(fixture.origin, packageBytes)
  const config = updateConfig(directory, fixture.origin, {
    UPDATE_INSTALL_MODE: 'container', UPDATE_HOST_REQUEST_DIR: path.join(directory, 'update-state'),
  })
  const service = createUpdateService(config)
  const checked = await service.check()
  assert.equal(checked.canApply, true)
  const applied = await service.apply({ version: '0.2.0' })
  assert.equal(applied.accepted, true)
  assert.equal(applied.updaterPid, null)
  assert.equal(applied.state, 'APPLYING')
  const requestPath = applied.updaterPid === null && path.join(config.updateStateDir, 'staging', applied.id, 'request.json')
  const request = JSON.parse(fs.readFileSync(requestPath, 'utf8'))
  assert.equal(request.format, 'l2-backup-container-update/1')
  assert.equal(request.pluginArchiveDir, config.pluginArchiveDir)
  assert.equal(request.databasePath, '')
  assert.equal(sha256(fs.readFileSync(path.join(coreRoot, 'server', 'src', 'index.js'))), before)
})

test('admin API exposes version/check/status and mocked apply handoff with authentication and CSRF', async t => {
  const coreDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'update-api-core-'))
  const stateDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'update-api-state-'))
  t.after(() => {
    fs.rmSync(coreDirectory, { recursive: true, force: true })
    fs.rmSync(stateDirectory, { recursive: true, force: true })
  })
  fs.writeFileSync(path.join(coreDirectory, 'package.json'), JSON.stringify({ version: '0.1.0' }))
  const packageBytes = packageFixture({ version: '0.3.0' })
  const fixture = await releaseServer(t, packageBytes, null)
  fixture.state.release = releaseFixture(fixture.origin, packageBytes, { version: '0.3.0' })
  let handoff = null
  const server = await startTestServer({
    env: {
      UPDATE_CORE_ROOT: coreDirectory,
      UPDATE_STATE_DIR: stateDirectory,
      UPDATE_FEED_URL: `${fixture.origin}/feed.json`,
      UPDATE_TRUSTED_FEEDS: `${fixture.origin}/feed.json`,
      UPDATE_TRUSTED_ORIGINS: fixture.origin,
      UPDATE_PUBLIC_KEY: publicKeyPem,
      UPDATE_HEALTH_URL: 'http://127.0.0.1:9/health/ready',
      UPDATE_GITHUB_URL: 'https://github.com/example/l2-backup',
    },
    updateAdapters: { spawnUpdater: async input => { handoff = input; return { pid: 456789 } } },
  })
  t.after(() => server.cleanup())
  const publicVersion = await request(server, 'GET', '/api/v1/version')
  assert.deepEqual(publicVersion.body.data, {
    version: '0.1.0', githubUrl: 'https://github.com/example/l2-backup', giteeUrl: 'https://gitee.com/zhpjuyun/l2-backup',
  })
  const ready = await request(server, 'GET', '/health/ready')
  assert.equal(ready.body.data.version, '0.1.0')
  assert.equal(ready.body.data.database, 'ok')
  assert.equal((await request(server, 'GET', '/api/admin/v1/updates')).status, 401)
  const admin = await login(server)
  const before = await request(server, 'GET', '/api/admin/v1/updates', { cookie: admin.cookie })
  assert.equal(before.status, 200)
  assert.equal(before.body.data.reason, 'NOT_CHECKED')
  const checked = await request(server, 'POST', '/api/admin/v1/updates/check', { cookie: admin.cookie, csrf: admin.csrf, body: {} })
  assert.equal(checked.status, 200, checked.text)
  assert.equal(checked.body.data.latest.version, '0.3.0')
  const noCsrf = await request(server, 'POST', '/api/admin/v1/updates/apply', { cookie: admin.cookie, body: { version: '0.3.0' } })
  assert.equal(noCsrf.status, 403)
  const applied = await request(server, 'POST', '/api/admin/v1/updates/apply', { cookie: admin.cookie, csrf: admin.csrf, body: { version: '0.3.0' } })
  assert.equal(applied.status, 202, applied.text)
  assert.equal(applied.body.data.state, 'APPLYING')
  assert.equal(applied.body.data.updaterPid, 456789)
  assert.ok(handoff)
  assert.equal(handoff.request.release.signatureSource, 'feed')
  const status = await request(server, 'GET', '/api/admin/v1/updates/status', { cookie: admin.cookie })
  assert.equal(status.body.data.state, 'APPLYING')
  assert.deepEqual(status.body.data.preserved, { data: true, plugins: true })
})

test('failed health restores a real SQLite snapshot and removes target schema migration', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'core-db-rollback-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const coreRoot = makeCore(directory)
  const databasePath = path.join(coreRoot, 'data', 'control.db')
  fs.rmSync(databasePath)
  const database = new DatabaseSync(databasePath)
  database.exec("CREATE TABLE state(id TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO state VALUES('account-1','credential-preserved')")
  database.close()
  const pluginBefore = sha256(fs.readFileSync(path.join(coreRoot, 'plugins', 'installed', 'plugin.json')))
  const workDir = path.join(directory, 'update-state')
  const packageBytes = packageFixture()
  const release = releaseFixture('https://gitee.com/example/l2-backup/core.tar.gz', packageBytes)
  const stage = path.join(workDir, 'staging', 'fixture-database')
  fs.mkdirSync(stage, { recursive: true })
  const archivePath = path.join(stage, 'package.tar.gz')
  fs.writeFileSync(archivePath, packageBytes)
  const request = {
    ...handoffRequest(coreRoot, workDir, archivePath, release),
    databasePath,
    healthTimeoutMs: 5,
  }
  const stops = []
  const result = await applyCoreUpdate(request, {
    publicKey: publicKeyPem,
    restart: async ({ expectedVersion }) => {
      if (expectedVersion === '0.2.0') {
        const target = new DatabaseSync(databasePath)
        target.exec('ALTER TABLE state ADD COLUMN irreversible_target_change TEXT')
        target.close()
      }
    },
    stop: async () => { stops.push('已停止') },
    waitForHealth: async (_request, version) => version === '0.1.0',
  })
  assert.equal(result.state, 'ROLLED_BACK')
  assert.ok(result.error.code === 'HEALTH_CHECK_FAILED')
  assert.deepEqual(stops, ['已停止'])
  const restored = new DatabaseSync(databasePath, { readOnly: true })
  const columns = restored.prepare('PRAGMA table_info(state)').all().map(column => column.name)
  assert.deepEqual(columns, ['id', 'value'])
  assert.deepEqual({ ...restored.prepare("SELECT * FROM state WHERE id='account-1'").get() }, { id: 'account-1', value: 'credential-preserved' })
  restored.close()
  assert.equal(sha256(fs.readFileSync(path.join(coreRoot, 'plugins', 'installed', 'plugin.json'))), pluginBefore)
  const backupPath = path.join(workDir, 'backups', request.id, 'control.db')
  assert.equal(fs.existsSync(backupPath), true)
  const backup = new DatabaseSync(backupPath, { readOnly: true })
  assert.equal(backup.prepare('PRAGMA integrity_check').get().integrity_check, 'ok')
  backup.close()
})

test('semantic version ordering handles prereleases without treating them as newer stable releases', () => {
  assert.equal(compareVersions('0.2.0', '0.1.9') > 0, true)
  assert.equal(compareVersions('0.2.0', '0.2.0-rc.1') > 0, true)
  assert.equal(compareVersions('0.2.0-rc.2', '0.2.0-rc.10') < 0, true)
})

// ---------------------------------------------------------------------------
// task-53：公开仓库以 base64 文本传输签名更新包（releases/*.b64）。更新器必须
// 先严格解码再哈希/写盘，拒绝非法 base64，并对编码文本与解码后字节都执行
// maxPackageBytes 限制；feed 签名仍覆盖 url/sha256。
// ---------------------------------------------------------------------------
async function base64ReleaseServer(t, packageBytes, { urlPath = '/package.tar.gz.b64', contentType = 'text/plain; charset=utf-8' } = {}) {
  const state = {
    release: null,
    packageRequests: 0,
    encoded: Buffer.from(`${packageBytes.toString('base64')}\n`, 'utf8'),
  }
  const fixture = http.createServer((req, res) => {
    if (req.url === '/feed.json') {
      const body = Buffer.from(JSON.stringify(state.release))
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': body.length })
      res.end(body)
      return
    }
    if (req.url === urlPath) {
      state.packageRequests += 1
      res.writeHead(200, { 'content-type': contentType, 'content-length': state.encoded.length })
      res.end(state.encoded)
      return
    }
    res.writeHead(404).end()
  })
  fixture.listen(0, '127.0.0.1')
  await once(fixture, 'listening')
  t.after(async () => { await new Promise(resolve => fixture.close(resolve)) })
  return { state, origin: `http://127.0.0.1:${fixture.address().port}` }
}

test('base64 release packages decode before hashing and hand the decoded bytes to the updater', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'base64-package-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture()
  const { state, origin } = await base64ReleaseServer(t, packageBytes)
  state.release = releaseFixture(origin, packageBytes, { url: `${origin}/package.tar.gz.b64` })
  const service = createUpdateService(updateConfig(directory, origin), {
    spawnUpdater: async payload => { state.handoff = payload.request; return {} },
  })
  await service.check()
  await service.apply({ version: '0.2.0' })
  assert.ok(state.handoff, '解码成功后必须完成更新器交接')
  const written = fs.readFileSync(state.handoff.archivePath)
  assert.deepEqual(written, packageBytes, '写盘内容必须是解码后的包字节')
  assert.equal(sha256(written), state.release.sha256)
  assert.equal(state.packageRequests, 1)
})

test('base64 transfer also applies to text/plain responses without a .b64 URL', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'base64-content-type-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture()
  const { state, origin } = await base64ReleaseServer(t, packageBytes, { urlPath: '/package.tar.gz' })
  state.release = releaseFixture(origin, packageBytes)
  const service = createUpdateService(updateConfig(directory, origin), {
    spawnUpdater: async payload => { state.handoff = payload.request; return {} },
  })
  await service.check()
  await service.apply({ version: '0.2.0' })
  assert.deepEqual(fs.readFileSync(state.handoff.archivePath), packageBytes)
})

test('invalid base64 packages fail closed and never reach the updater', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'base64-invalid-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture()
  const { state, origin } = await base64ReleaseServer(t, packageBytes)
  state.release = releaseFixture(origin, packageBytes, { url: `${origin}/package.tar.gz.b64` })
  state.encoded = Buffer.from('this is not base64!!!\n', 'utf8')
  let spawned = false
  const service = createUpdateService(updateConfig(directory, origin), {
    spawnUpdater: async () => { spawned = true; return {} },
  })
  await service.check()
  await assert.rejects(service.apply({ version: '0.2.0' }), error => error.code === 'UPDATE_PACKAGE_INVALID')
  assert.equal(spawned, false)
})

test('base64 encoded text and decoded bytes are both bounded by maxPackageBytes', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'base64-limit-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  makeCore(directory)
  const packageBytes = packageFixture({ files: { 'server/src/big.js': Buffer.from(Array.from({ length: 8192 }, (_, index) => (index * 37) % 251)) } })
  const { state, origin } = await base64ReleaseServer(t, packageBytes)
  state.release = releaseFixture(origin, packageBytes, { url: `${origin}/package.tar.gz.b64` })
  const service = createUpdateService(updateConfig(directory, origin, { UPDATE_MAX_PACKAGE_BYTES: '1024' }), {
    spawnUpdater: async () => { throw new Error('must not spawn') },
  })
  await service.check()
  await assert.rejects(service.apply({ version: '0.2.0' }), error => error.code === 'UPDATE_PACKAGE_TOO_LARGE')
})
