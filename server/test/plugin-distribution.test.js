import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { deflateRawSync } from 'node:zlib'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { canonicalize } from '../src/lib/json.js'
import { loadConfig } from '../src/config.js'
import {
  MAX_PLUGIN_ZIP_BYTES, installPluginPackage, installedPluginSummaries, verifyPluginPackageBytes,
} from '../src/services/plugin-packages.js'
import { archiveOriginalPluginZip, pluginSyncDeclaration, serveAgentPluginPackage } from '../src/services/plugin-distribution.js'
import { AGENT_TOKEN, createUser, enrollAgent, login, request, startTestServer } from './helpers.js'

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const PUBLIC_KEY = publicKey.export({ type: 'spki', format: 'pem' })
const TRUSTED_KEYS = JSON.stringify([{ keyId: 'test-release', publicKey: PUBLIC_KEY }])
const CRC_TABLE = Array.from({ length: 256 }, (_, value) => {
  let crc = value
  for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1
  return crc >>> 0
})

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

function crc32(bytes) {
  let crc = 0xffffffff
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8)
  return (crc ^ 0xffffffff) >>> 0
}

function zip(entries) {
  const localParts = []
  const centralParts = []
  let offset = 0
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8')
    const source = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data || '', 'utf8')
    const method = entry.compress ? 8 : 0
    const compressed = method === 8 ? deflateRawSync(source) : source
    const declaredSize = entry.declaredSize ?? source.length
    const directory = entry.name.endsWith('/')
    const mode = entry.symlink ? 0o120777 : directory ? 0o040755 : 0o100644
    const externalAttributes = ((((mode << 16) >>> 0) | (directory ? 0x10 : 0)) >>> 0)
    const digest = crc32(source)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0x800, 6)
    local.writeUInt16LE(method, 8)
    local.writeUInt32LE(digest, 14)
    local.writeUInt32LE(compressed.length, 18)
    local.writeUInt32LE(declaredSize, 22)
    local.writeUInt16LE(name.length, 26)
    localParts.push(local, name, compressed)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE((3 << 8) | 20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(0x800, 8)
    central.writeUInt16LE(method, 10)
    central.writeUInt32LE(digest, 16)
    central.writeUInt32LE(compressed.length, 20)
    central.writeUInt32LE(declaredSize, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(externalAttributes, 38)
    central.writeUInt32LE(offset, 42)
    centralParts.push(central, name)
    offset += local.length + name.length + compressed.length
  }
  const centralDirectory = Buffer.concat(centralParts)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralDirectory.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...localParts, centralDirectory, eocd])
}

function makePackageZip({
  id = 'sync-plugin', version = '1.0.0', marker = version, compress = false,
  badSignature = false, badHash = false, omitSignature = false, payload = null,
  localUnsigned = false, symlink = false, extraFile = false, bomb = false, compatibility,
  brokenEntry = false,
} = {}) {
  const files = payload || {
    'agent/index.js': brokenEntry ? 'export const broken = {{{'
      : `export const marker = ${JSON.stringify(marker)}
export const provider = { id: ${JSON.stringify(id)}, version: ${JSON.stringify(version)}, authMode: 'official-direct' }
export function createDirectAuth() { return { async begin() { throw new Error('not called') }, async poll() { throw new Error('not called') } } }
export function createDirectProvider() { return { marker } }
`,
    'agent/package.json': '{"type":"module"}\n',
    'server/provider.json': `${JSON.stringify({ id, version, name: `Sync ${id}`, authMode: 'official-direct', authSchema: { type: 'object', properties: {}, additionalProperties: false }, capabilities: {}, replaces: { id, version: '0.9.0' } })}\n`,
  }
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', id, version, apiVersion: 1,
    name: `Sync ${id}`, entry: 'agent/index.js',
    ...(compatibility ? { compatibility } : {}),
    ...(localUnsigned ? { signature: 'local-unsigned' } : {}),
    files: Object.fromEntries(Object.entries(files).map(([filename, value], index) => [
      filename, index === 0 && badHash ? '0'.repeat(64) : sha256Hex(value),
    ])),
  }
  const signature = sign(null, Buffer.from(canonicalize(manifest), 'utf8'), privateKey)
  if (badSignature) signature[10] ^= 1
  const entries = [
    { name: 'manifest.json', data: JSON.stringify(manifest), compress },
    ...(!omitSignature ? [{ name: 'manifest.sig', data: JSON.stringify({ algorithm: 'ed25519', keyId: 'test-release', signature: signature.toString('base64') }) }] : []),
    ...Object.entries(files).map(([name, value], index) => ({
      name, data: value, compress, symlink: symlink && index === 0,
      ...(bomb && index === 0 ? { declaredSize: 256 * 1024 * 1024 } : {}),
    })),
  ]
  if (extraFile) entries.push({ name: 'agent/unsigned.js', data: 'export default "not-listed"\n' })
  return zip(entries)
}

async function installZip(server, admin, zipBuffer, filename = 'plugin.zip', allowUnsigned) {
  return request(server, 'POST', '/api/admin/v1/plugins/install', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { filename, dataBase64: zipBuffer.toString('base64'), ...(allowUnsigned === undefined ? {} : { allowUnsigned }) },
  })
}

async function heartbeatNode(server, token, nodeId = 'mvp-agent') {
  return request(server, 'POST', '/api/agent/v1/heartbeat', {
    token,
    body: {
      nodeId, protocolVersion: '1.0', agentVersion: 'test-agent',
      provider: { type: 'local-fs', status: '可用' },
    },
  })
}

// Raw-binary GET without the JSON envelope; segments are used verbatim so
// malformed percent-encoded inputs can be exercised deliberately.
async function downloadPackage(server, { nodeId = 'mvp-agent', pluginId, version, token, cookie }) {
  const headers = {}
  if (token) headers.authorization = `Bearer ${token}`
  if (cookie) headers.cookie = cookie
  const response = await fetch(`${server.baseUrl}/api/agent/v1/plugins/${nodeId}/${pluginId}/${version}/package`,
    { headers, redirect: 'manual' })
  const buffer = Buffer.from(await response.arrayBuffer())
  let body = null
  try { body = JSON.parse(buffer.toString('utf8')) } catch { body = null }
  return { status: response.status, headers: response.headers, buffer, body }
}

let server
let admin
let agentToken
let root
let archives

before(async () => {
  server = await startTestServer({ env: { PLUGIN_TRUSTED_PUBLIC_KEYS: TRUSTED_KEYS } })
  root = server.config.pluginDir
  archives = server.config.pluginArchiveDir
  assert.equal(archives, path.join(server.directory, 'plugin-archives'))
  admin = await login(server)
  agentToken = await enrollAgent(server)
})

after(async () => { await server.cleanup() })

test('configuration derives a private sibling plugin archive directory', () => {
  const derived = loadConfig({ CONTROL_DB_PATH: '/tmp/l2-plugin-dist-test/control/control.db' })
  assert.equal(derived.pluginDir, '/tmp/l2-plugin-dist-test/plugins')
  assert.equal(derived.pluginArchiveDir, '/tmp/l2-plugin-dist-test/plugin-archives')
  const overridden = loadConfig({
    CONTROL_DB_PATH: '/tmp/l2-plugin-dist-test/control/control.db',
    L2_PLUGIN_ARCHIVE_DIR: '/srv/private-archives',
  })
  assert.equal(overridden.pluginArchiveDir, '/srv/private-archives')
})

test('verifyPluginPackageBytes returns file entries and verifies a canonical signed package', () => {
  const zipBuffer = makePackageZip({ id: 'verify-plugin', version: '1.0.0' })
  const verified = verifyPluginPackageBytes(zipBuffer, { trustedPublicKeys: TRUSTED_KEYS })
  assert.equal(verified.manifest.id, 'verify-plugin')
  assert.equal(verified.manifest.version, '1.0.0')
  assert.equal(verified.signatureStatus, 'SIGNED')
  assert.equal(verified.signatureKeyId, 'test-release')
  // File entries only, sorted by name, always including manifest.json and manifest.sig.
  assert.deepEqual(verified.entries.map(entry => entry.name),
    ['agent/index.js', 'agent/package.json', 'manifest.json', 'manifest.sig', 'server/provider.json'])
  assert.ok(verified.entries.every(entry => Buffer.isBuffer(entry.content)))
  const manifestEntry = verified.entries.find(entry => entry.name === 'manifest.json')
  assert.equal(verified.manifestSha256, sha256Hex(manifestEntry.content))
  assert.equal(JSON.parse(manifestEntry.content.toString('utf8')).id, 'verify-plugin')
  // Expected identity, version and raw manifest digest bindings all pass.
  verifyPluginPackageBytes(zipBuffer, {
    trustedPublicKeys: TRUSTED_KEYS, expectedId: 'verify-plugin', expectedVersion: '1.0.0',
    expectedManifestSha256: verified.manifestSha256, coreVersion: '1.0.0',
  })
})

test('verifyPluginPackageBytes fails closed on mismatched declarations and invalid packages', () => {
  const zipBuffer = makePackageZip({ id: 'verify-plugin', version: '1.0.0' })
  const verified = verifyPluginPackageBytes(zipBuffer, { trustedPublicKeys: TRUSTED_KEYS })
  const rejects = (options, status, code) => assert.throws(
    () => verifyPluginPackageBytes(zipBuffer, { trustedPublicKeys: TRUSTED_KEYS, ...options }),
    error => error.status === status && error.code === code)
  rejects({ expectedId: 'other-plugin' }, 409, 'PLUGIN_IDENTITY_MISMATCH')
  rejects({ expectedVersion: '2.0.0' }, 409, 'PLUGIN_VERSION_MISMATCH')
  rejects({ expectedManifestSha256: '0'.repeat(64) }, 409, 'PLUGIN_MANIFEST_DIGEST_MISMATCH')
  assert.throws(() => verifyPluginPackageBytes(zipBuffer, {}),
    error => error.status === 503 && error.code === 'PLUGIN_TRUST_NOT_CONFIGURED')
  assert.throws(() => verifyPluginPackageBytes(Buffer.alloc(MAX_PLUGIN_ZIP_BYTES + 1), { trustedPublicKeys: TRUSTED_KEYS }),
    error => error.status === 413 && error.code === 'PLUGIN_ZIP_TOO_LARGE')
  assert.throws(() => verifyPluginPackageBytes(Buffer.from('not-a-zip-at-all'), { trustedPublicKeys: TRUSTED_KEYS }),
    error => error.status === 400 && error.code === 'PLUGIN_ZIP_INVALID')
  assert.throws(() => verifyPluginPackageBytes(makePackageZip({ id: 'verify-badhash', badHash: true }), { trustedPublicKeys: TRUSTED_KEYS }),
    error => error.status === 400 && error.code === 'PLUGIN_FILE_HASH_MISMATCH')
  assert.throws(() => verifyPluginPackageBytes(makePackageZip({ id: 'verify-badsig', badSignature: true }), { trustedPublicKeys: TRUSTED_KEYS }),
    error => error.status === 403 && error.code === 'PLUGIN_SIGNATURE_INVALID')
  // Compatibility: declared core range must be checked against a provided core
  // version and fails closed when the core version is unknown.
  const compatZip = makePackageZip({ id: 'verify-compat', compatibility: { core: '>=99.0.0', providerApi: 1 } })
  assert.throws(() => verifyPluginPackageBytes(compatZip, { trustedPublicKeys: TRUSTED_KEYS, coreVersion: '1.2.3' }),
    error => error.status === 409 && error.code === 'PLUGIN_INCOMPATIBLE')
  assert.throws(() => verifyPluginPackageBytes(compatZip, { trustedPublicKeys: TRUSTED_KEYS }),
    error => error.status === 500 && error.code === 'PLUGIN_CORE_VERSION_UNKNOWN')
  verifyPluginPackageBytes(compatZip, { trustedPublicKeys: TRUSTED_KEYS, coreVersion: '99.1.0' })
})

test('verifyPluginPackageBytes applies the local-unsigned policy only with explicit opt-in', () => {
  const localZip = makePackageZip({ id: 'verify-local', omitSignature: true, localUnsigned: true })
  assert.throws(() => verifyPluginPackageBytes(localZip, { trustedPublicKeys: TRUSTED_KEYS }),
    error => error.status === 403 && error.code === 'PLUGIN_SIGNATURE_INVALID')
  const verified = verifyPluginPackageBytes(localZip, { trustedPublicKeys: TRUSTED_KEYS, allowUnsigned: true })
  assert.equal(verified.signatureStatus, 'LOCAL_UNSIGNED')
  assert.equal(verified.signatureKeyId, null)
  assert.equal(verified.entries.some(entry => entry.name === 'manifest.sig'), false)
  // allowUnsigned never bypasses Ed25519 verification for signed packages.
  assert.throws(() => verifyPluginPackageBytes(makePackageZip({ id: 'verify-signed', badSignature: true }),
    { trustedPublicKeys: TRUSTED_KEYS, allowUnsigned: true }),
  error => error.status === 403 && error.code === 'PLUGIN_SIGNATURE_INVALID')
})

test('admin import preserves the exact original ZIP bytes in the private archive', async () => {
  assert.equal(fs.existsSync(archives), false)
  const original = makePackageZip({ id: 'sync-plugin', version: '1.0.0' })
  const response = await installZip(server, admin, original, 'sync-1.0.0.zip')
  assert.equal(response.status, 201, response.text)
  const zipPath = path.join(archives, 'sync-plugin', '1.0.0.zip')
  const metadataPath = path.join(archives, 'sync-plugin', '1.0.0.json')
  assert.deepEqual(fs.readFileSync(zipPath), original)
  const sidecar = JSON.parse(fs.readFileSync(metadataPath, 'utf8'))
  assert.deepEqual(Object.keys(sidecar).sort(),
    ['archivedAt', 'id', 'originalFilename', 'sizeBytes', 'version', 'zipSha256'])
  assert.equal(sidecar.id, 'sync-plugin')
  assert.equal(sidecar.version, '1.0.0')
  assert.equal(sidecar.zipSha256, sha256Hex(original))
  assert.equal(sidecar.sizeBytes, original.length)
  assert.equal(sidecar.originalFilename, 'sync-1.0.0.zip')
  assert.ok(Number.isFinite(Date.parse(sidecar.archivedAt)))
  const audit = server.db.prepare("SELECT details_json FROM audit_logs WHERE action='安装存储插件' AND result='成功' AND json_extract(details_json,'$.version')='1.0.0'").get()
  assert.equal(JSON.parse(audit.details_json).archivedZipSha256, sha256Hex(original))
  assert.equal(JSON.parse(audit.details_json).archiveSizeBytes, original.length)
})

test('heartbeat returns the node-bound pluginSync declaration with a stable generation', async () => {
  const first = await heartbeatNode(server, agentToken)
  assert.equal(first.status, 200, first.text)
  const sync = first.body.data.pluginSync
  assert.match(sync.generation, /^[a-f0-9]{64}$/)
  const entry = sync.items.find(item => item.id === 'sync-plugin')
  assert.ok(entry)
  assert.equal(entry.version, '1.0.0')
  assert.equal(entry.enabled, true)
  assert.equal(entry.runtimeEnabled, true)
  assert.equal(entry.signatureStatus, 'SIGNED')
  assert.equal(entry.signatureKeyId, 'test-release')
  assert.equal(entry.distributable, true, JSON.stringify(entry))
  assert.equal(entry.downloadPath, '/api/agent/v1/plugins/mvp-agent/sync-plugin/1.0.0/package')
  assert.equal(entry.packageSha256, sha256Hex(fs.readFileSync(path.join(archives, 'sync-plugin', '1.0.0.zip'))))
  assert.equal(entry.packageSizeBytes, fs.statSync(path.join(archives, 'sync-plugin', '1.0.0.zip')).size)
  assert.equal(entry.manifestSha256,
    sha256Hex(fs.readFileSync(path.join(root, 'sync-plugin', '1.0.0', 'manifest.json'))))
  const second = await heartbeatNode(server, agentToken)
  assert.equal(second.body.data.pluginSync.generation, sync.generation)
  const summaries = installedPluginSummaries(server.config)
  assert.equal(summaries.find(item => item.id === 'sync-plugin').manifestSha256, entry.manifestSha256)
  const empty = pluginSyncDeclaration(server.config, [], 'mvp-agent')
  assert.deepEqual(empty.items, [])
  assert.match(empty.generation, /^[a-f0-9]{64}$/)
  assert.throws(() => pluginSyncDeclaration(server.config, [], 'bad node id'),
    error => error.status === 400 && error.code === 'NODE_ID_INVALID')
})

test('agent bearer downloads the archived original package bytes with strict headers', async () => {
  const original = fs.readFileSync(path.join(archives, 'sync-plugin', '1.0.0.zip'))
  const response = await downloadPackage(server, { pluginId: 'sync-plugin', version: '1.0.0', token: agentToken })
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('content-type'), 'application/zip')
  assert.equal(response.headers.get('cache-control'), 'no-store')
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(response.headers.get('x-plugin-package-sha256'), sha256Hex(original))
  assert.equal(response.headers.get('x-plugin-manifest-sha256'),
    sha256Hex(fs.readFileSync(path.join(root, 'sync-plugin', '1.0.0', 'manifest.json'))))
  assert.equal(response.headers.get('content-disposition'), 'attachment; filename="sync-plugin-1.0.0.zip"')
  assert.equal(Number(response.headers.get('content-length')), original.length)
  assert.deepEqual(response.buffer, original)
})

test('package download rejects anonymous, browser sessions and mismatched node identity', async () => {
  const anonymous = await downloadPackage(server, { pluginId: 'sync-plugin', version: '1.0.0' })
  assert.equal(anonymous.status, 401)
  assert.equal(anonymous.body.code, 'AGENT_AUTH_REQUIRED')
  const browserSession = await downloadPackage(server, { pluginId: 'sync-plugin', version: '1.0.0', cookie: admin.cookie })
  assert.equal(browserSession.status, 401)
  assert.equal(browserSession.body.code, 'AGENT_AUTH_REQUIRED')
  const operator = await createUser(server, admin, { email: 'plugin-dist-user@example.test', role: 'user' })
  const userSession = await login(server, { email: operator.email, password: operator.password })
  const nonAdmin = await downloadPackage(server, { pluginId: 'sync-plugin', version: '1.0.0', cookie: userSession.cookie })
  assert.equal(nonAdmin.status, 401)
  assert.equal(nonAdmin.body.code, 'AGENT_AUTH_REQUIRED')
  // A valid Bearer bound to another node id never passes.
  const wrongNode = await downloadPackage(server, { nodeId: 'other-node', pluginId: 'sync-plugin', version: '1.0.0', token: agentToken })
  assert.equal(wrongNode.status, 403)
  assert.equal(wrongNode.body.code, 'NODE_IDENTITY_MISMATCH')
  // Malformed path segments stay inside the validated id/version/nodeId space.
  // Pure %2e%2e segments are already collapsed by URL parsing on both sides;
  // %2e%2e%2f survives parsing and decodes to ../ inside the handler.
  const badNode = await downloadPackage(server, { nodeId: '%2e%2e%2f', pluginId: 'sync-plugin', version: '1.0.0', token: agentToken })
  assert.equal(badNode.status, 400)
  assert.equal(badNode.body.code, 'NODE_ID_INVALID')
  const badPlugin = await downloadPackage(server, { pluginId: '%2e%2e%2f', version: '1.0.0', token: agentToken })
  assert.equal(badPlugin.status, 400)
  assert.equal(badPlugin.body.code, 'PLUGIN_ID_INVALID')
  const badPluginCase = await downloadPackage(server, { pluginId: 'Bad_ID', version: '1.0.0', token: agentToken })
  assert.equal(badPluginCase.status, 400)
  assert.equal(badPluginCase.body.code, 'PLUGIN_ID_INVALID')
  const badVersion = await downloadPackage(server, { pluginId: 'sync-plugin', version: '%2e%2e%2f', token: agentToken })
  assert.equal(badVersion.status, 400)
  assert.equal(badVersion.body.code, 'PLUGIN_VERSION_INVALID')
  const postMethod = await fetch(`${server.baseUrl}/api/agent/v1/plugins/mvp-agent/sync-plugin/1.0.0/package`,
    { method: 'POST', headers: { authorization: `Bearer ${agentToken}` } })
  assert.equal(postMethod.status, 405)
  assert.equal((await postMethod.json()).code, 'METHOD_NOT_ALLOWED')
})

test('package download only allows the current pointer version and updates the generation', async () => {
  const before = await heartbeatNode(server, agentToken)
  const generationBefore = before.body.data.pluginSync.generation
  const updated = makePackageZip({ id: 'sync-plugin', version: '2.0.0', marker: 'updated' })
  const install = await installZip(server, admin, updated, 'sync-2.0.0.zip')
  assert.equal(install.status, 201, install.text)
  const after = await heartbeatNode(server, agentToken)
  assert.notEqual(after.body.data.pluginSync.generation, generationBefore)
  const entry = after.body.data.pluginSync.items.find(item => item.id === 'sync-plugin')
  assert.equal(entry.version, '2.0.0')
  assert.equal(entry.downloadPath, '/api/agent/v1/plugins/mvp-agent/sync-plugin/2.0.0/package')
  const current = await downloadPackage(server, { pluginId: 'sync-plugin', version: '2.0.0', token: agentToken })
  assert.equal(current.status, 200)
  assert.deepEqual(current.buffer, updated)
  // The still-installed older version and any unknown version are both stale.
  const stale = await downloadPackage(server, { pluginId: 'sync-plugin', version: '1.0.0', token: agentToken })
  assert.equal(stale.status, 409)
  assert.equal(stale.body.code, 'PLUGIN_VERSION_NOT_CURRENT')
  const unknown = await downloadPackage(server, { pluginId: 'sync-plugin', version: '9.9.9', token: agentToken })
  assert.equal(unknown.status, 409)
  assert.equal(unknown.body.code, 'PLUGIN_VERSION_NOT_CURRENT')
  const crossPlugin = await downloadPackage(server, { pluginId: 'sync-plugin', version: '0.9.0', token: agentToken })
  assert.equal(crossPlugin.status, 409)
  assert.equal(crossPlugin.body.code, 'PLUGIN_VERSION_NOT_CURRENT')
  const missingPlugin = await downloadPackage(server, { pluginId: 'missing-plugin', version: '1.0.0', token: agentToken })
  assert.equal(missingPlugin.status, 404)
  assert.equal(missingPlugin.body.code, 'PLUGIN_NOT_FOUND')
})

test('management disable without invalidation stays distributable while invalidation stops distribution', async () => {
  const hideNew = await request(server, 'PATCH', '/api/admin/v1/providers/sync-plugin', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: false, invalidateExisting: false },
  })
  assert.equal(hideNew.status, 200, hideNew.text)
  let beat = await heartbeatNode(server, agentToken)
  let entry = beat.body.data.pluginSync.items.find(item => item.id === 'sync-plugin')
  assert.deepEqual([entry.enabled, entry.runtimeEnabled], [false, true])
  assert.equal(entry.distributable, true)
  assert.ok(entry.downloadPath)
  const stillDownloadable = await downloadPackage(server, { pluginId: 'sync-plugin', version: '2.0.0', token: agentToken })
  assert.equal(stillDownloadable.status, 200)

  const invalidated = await request(server, 'PATCH', '/api/admin/v1/providers/sync-plugin', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: false, invalidateExisting: true },
  })
  assert.equal(invalidated.status, 200, invalidated.text)
  beat = await heartbeatNode(server, agentToken)
  entry = beat.body.data.pluginSync.items.find(item => item.id === 'sync-plugin')
  assert.equal(entry.runtimeEnabled, false)
  assert.equal(entry.distributable, false)
  assert.equal(entry.reason, 'RUNTIME_DISABLED')
  assert.equal(entry.downloadPath, undefined)
  assert.equal(entry.packageSha256, undefined)
  const denied = await downloadPackage(server, { pluginId: 'sync-plugin', version: '2.0.0', token: agentToken })
  assert.equal(denied.status, 409)
  assert.equal(denied.body.code, 'PLUGIN_NOT_DISTRIBUTABLE')

  const enabled = await request(server, 'PATCH', '/api/admin/v1/providers/sync-plugin', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: true },
  })
  assert.equal(enabled.status, 200, enabled.text)
  beat = await heartbeatNode(server, agentToken)
  entry = beat.body.data.pluginSync.items.find(item => item.id === 'sync-plugin')
  assert.equal(entry.distributable, true)
})

test('a plugin installed without its original archive is explicitly non-distributable', async () => {
  // A local-unsigned import exercised end to end, then degraded to a legacy
  // install state by removing only the private archive.
  const original = makePackageZip({ id: 'legacy-plugin', version: '1.0.0', omitSignature: true, localUnsigned: true })
  const install = await installZip(server, admin, original, 'legacy-1.0.0.zip', true)
  assert.equal(install.status, 201, install.text)
  assert.equal(install.body.data.signatureStatus, 'LOCAL_UNSIGNED')
  let beat = await heartbeatNode(server, agentToken)
  let entry = beat.body.data.pluginSync.items.find(item => item.id === 'legacy-plugin')
  assert.equal(entry.signatureStatus, 'LOCAL_UNSIGNED')
  assert.equal(entry.signatureKeyId, null)
  assert.equal(entry.distributable, true)
  const localDownload = await downloadPackage(server, { pluginId: 'legacy-plugin', version: '1.0.0', token: agentToken })
  assert.equal(localDownload.status, 200)
  assert.deepEqual(localDownload.buffer, original)

  fs.rmSync(path.join(archives, 'legacy-plugin', '1.0.0.zip'))
  fs.rmSync(path.join(archives, 'legacy-plugin', '1.0.0.json'))
  beat = await heartbeatNode(server, agentToken)
  entry = beat.body.data.pluginSync.items.find(item => item.id === 'legacy-plugin')
  assert.equal(entry.distributable, false)
  assert.equal(entry.reason, 'ARCHIVE_MISSING')
  assert.equal(entry.downloadPath, undefined)
  // The installed directory still exists, but the response is an explicit
  // denial: the server never reconstructs a ZIP from the installed directory.
  assert.equal(fs.existsSync(path.join(root, 'legacy-plugin', '1.0.0', 'manifest.json')), true)
  const denied = await downloadPackage(server, { pluginId: 'legacy-plugin', version: '1.0.0', token: agentToken })
  assert.equal(denied.status, 409)
  assert.equal(denied.body.code, 'PLUGIN_ARCHIVE_MISSING')
  assert.equal(Buffer.isBuffer(denied.buffer) && denied.buffer.slice(0, 2).toString('hex'), '7b22')
})

test('archive metadata and integrity failures are reported distinctly', async () => {
  const original = makePackageZip({ id: 'integrity-plugin', version: '1.0.0' })
  const install = await installZip(server, admin, original, 'integrity-1.0.0.zip')
  assert.equal(install.status, 201, install.text)
  const zipPath = path.join(archives, 'integrity-plugin', '1.0.0.zip')
  const metadataPath = path.join(archives, 'integrity-plugin', '1.0.0.json')
  const originalZipBytes = fs.readFileSync(zipPath)
  const originalMetadata = fs.readFileSync(metadataPath)
  const reasonFor = async () => {
    const beat = await heartbeatNode(server, agentToken)
    return beat.body.data.pluginSync.items.find(item => item.id === 'integrity-plugin')
  }
  try {
    fs.rmSync(metadataPath)
    let entry = await reasonFor()
    assert.equal(entry.distributable, false)
    assert.equal(entry.reason, 'ARCHIVE_STATE_INVALID')
    let denied = await downloadPackage(server, { pluginId: 'integrity-plugin', version: '1.0.0', token: agentToken })
    assert.equal(denied.status, 409)
    assert.equal(denied.body.code, 'PLUGIN_ARCHIVE_STATE_INVALID')

    fs.writeFileSync(metadataPath, originalMetadata)
    fs.appendFileSync(zipPath, Buffer.from('x'))
    entry = await reasonFor()
    assert.equal(entry.distributable, false)
    assert.equal(entry.reason, 'ARCHIVE_CORRUPT')
    denied = await downloadPackage(server, { pluginId: 'integrity-plugin', version: '1.0.0', token: agentToken })
    assert.equal(denied.status, 409)
    assert.equal(denied.body.code, 'PLUGIN_ARCHIVE_CORRUPT')

    // A same-size tamper passes the cheap heartbeat probe but the download
    // endpoint is the strict gate and re-verifies the full SHA-256.
    fs.writeFileSync(zipPath, originalZipBytes)
    const tampered = Buffer.from(originalZipBytes)
    tampered[5] ^= 1
    fs.writeFileSync(zipPath, tampered)
    entry = await reasonFor()
    assert.equal(entry.distributable, true)
    denied = await downloadPackage(server, { pluginId: 'integrity-plugin', version: '1.0.0', token: agentToken })
    assert.equal(denied.status, 409)
    assert.equal(denied.body.code, 'PLUGIN_ARCHIVE_CORRUPT')
  } finally {
    fs.writeFileSync(zipPath, originalZipBytes)
    fs.writeFileSync(metadataPath, originalMetadata)
  }
  const restored = await downloadPackage(server, { pluginId: 'integrity-plugin', version: '1.0.0', token: agentToken })
  assert.equal(restored.status, 200)
  assert.deepEqual(restored.buffer, original)
})

test('failed imports roll back the version directory, pointer and archive atomically', async () => {
  const pointerPath = path.join(root, 'sync-plugin', 'current.json')
  const pointerBefore = fs.readFileSync(pointerPath, 'utf8')
  const archive200 = fs.readFileSync(path.join(archives, 'sync-plugin', '2.0.0.zip'))

  // A new plugin whose signed entry cannot be imported leaves nothing behind.
  const brokenNew = makePackageZip({ id: 'rollback-new', version: '1.0.0', brokenEntry: true })
  const failedNew = await installZip(server, admin, brokenNew, 'rollback-new.zip')
  assert.equal(failedNew.status, 409, failedNew.text)
  assert.equal(failedNew.body.code, 'PLUGIN_LOAD_FAILED')
  const failedRoot = path.join(root, 'rollback-new')
  assert.equal(fs.existsSync(path.join(failedRoot, '1.0.0')), false)
  assert.equal(fs.existsSync(path.join(failedRoot, 'current.json')), false)
  assert.equal(fs.existsSync(path.join(failedRoot, 'agent', 'index.js')), false)
  assert.deepEqual(fs.readdirSync(failedRoot).filter(name => name !== '.write-lock.sqlite'), [],
    '失败新插件至多保留固定锁元数据，不得留下版本、指针或可执行 payload')
  assert.equal(fs.existsSync(path.join(archives, 'rollback-new')), false)

  // A broken upgrade preserves the previous version, pointer and archive.
  const brokenUpgrade = makePackageZip({ id: 'sync-plugin', version: '3.0.0-broken', brokenEntry: true })
  const failedUpgrade = await installZip(server, admin, brokenUpgrade, 'sync-3.0.0-broken.zip')
  assert.equal(failedUpgrade.status, 409, failedUpgrade.text)
  assert.equal(failedUpgrade.body.code, 'PLUGIN_LOAD_FAILED')
  assert.equal(fs.readFileSync(pointerPath, 'utf8'), pointerBefore)
  assert.equal(fs.existsSync(path.join(root, 'sync-plugin', '3.0.0-broken')), false)
  assert.equal(fs.existsSync(path.join(archives, 'sync-plugin', '3.0.0-broken.zip')), false)
  assert.equal(fs.existsSync(path.join(archives, 'sync-plugin', '3.0.0-broken.json')), false)
  assert.deepEqual(fs.readFileSync(path.join(archives, 'sync-plugin', '2.0.0.zip')), archive200)
  assert.deepEqual(fs.readdirSync(path.join(root, 'sync-plugin')).filter(name => name.startsWith('.')).sort(), ['.write-lock.sqlite'])
  const stillDownloadable = await downloadPackage(server, { pluginId: 'sync-plugin', version: '2.0.0', token: agentToken })
  assert.equal(stillDownloadable.status, 200)
  assert.deepEqual(stillDownloadable.buffer, archive200)
})

test('archive write failure aborts the import before any pointer change', async () => {
  const pointerPath = path.join(root, 'sync-plugin', 'current.json')
  const pointerBefore = fs.readFileSync(pointerPath, 'utf8')
  const archiveDirectory = path.join(archives, 'sync-plugin')
  fs.chmodSync(archiveDirectory, 0o500)
  try {
    const response = await installZip(server, admin, makePackageZip({ id: 'sync-plugin', version: '4.0.0' }), 'sync-4.0.0.zip')
    assert.equal(response.status, 500, response.text)
    assert.equal(response.body.code, 'PLUGIN_ARCHIVE_WRITE_FAILED')
    assert.equal(fs.existsSync(path.join(root, 'sync-plugin', '4.0.0')), false)
    assert.equal(fs.readFileSync(pointerPath, 'utf8'), pointerBefore)
    assert.equal(fs.existsSync(path.join(archives, 'sync-plugin', '4.0.0.zip')), false)
  } finally {
    fs.chmodSync(archiveDirectory, 0o700)
  }
  const beat = await heartbeatNode(server, agentToken)
  const entry = beat.body.data.pluginSync.items.find(item => item.id === 'sync-plugin')
  assert.equal(entry.version, JSON.parse(pointerBefore).version)
  assert.equal(entry.distributable, true)
})

test('any authenticated node can download declared packages within the per-node rate limit', async () => {
  const created = await request(server, 'POST', '/api/v1/nodes', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { id: 'rate-node', name: '分发限流节点', sourceRoots: [server.source] },
  })
  assert.equal(created.status, 201, created.text)
  const enrollmentToken = created.body.data.enrollmentToken
  const secondNodeToken = await enrollAgent(server, 'rate-node', enrollmentToken)
  const beat = await heartbeatNode(server, secondNodeToken, 'rate-node')
  const entry = beat.body.data.pluginSync.items.find(item => item.id === 'sync-plugin')
  assert.equal(entry.downloadPath, '/api/agent/v1/plugins/rate-node/sync-plugin/2.0.0/package')
  for (let index = 0; index < 30; index += 1) {
    const response = await downloadPackage(server, { nodeId: 'rate-node', pluginId: 'sync-plugin', version: '2.0.0', token: secondNodeToken })
    assert.equal(response.status, 200)
  }
  const limited = await downloadPackage(server, { nodeId: 'rate-node', pluginId: 'sync-plugin', version: '2.0.0', token: secondNodeToken })
  assert.equal(limited.status, 429)
  assert.equal(limited.body.code, 'RATE_LIMITED')
  // The rate limit is per node and does not affect the first node.
  const unaffected = await downloadPackage(server, { pluginId: 'sync-plugin', version: '2.0.0', token: agentToken })
  assert.equal(unaffected.status, 200)
})

test('a legal colon node id round-trips through the percent-encoded download route', async () => {
  // SAFE_NODE_ID allows ':' (bootstrap node ids like edge:us-1), but
  // encodeURIComponent(':') is %3A. The declared downloadPath must therefore
  // be percent-encoded per segment so the Agent's encoded construction matches
  // exactly, and the real GET with the encoded segment must still authenticate.
  const colonServer = await startTestServer({
    env: { BOOTSTRAP_NODE_ID: 'edge:us-1', PLUGIN_TRUSTED_PUBLIC_KEYS: TRUSTED_KEYS },
  })
  try {
    const colonAdmin = await login(colonServer)
    const original = makePackageZip({ id: 'dist-plugin', version: '1.0.0' })
    const install = await installZip(colonServer, colonAdmin, original, 'dist-1.0.0.zip')
    assert.equal(install.status, 201, install.text)
    const colonToken = await enrollAgent(colonServer, 'edge:us-1')
    const beat = await request(colonServer, 'POST', '/api/agent/v1/heartbeat', {
      token: colonToken,
      body: {
        nodeId: 'edge:us-1', protocolVersion: '1.0', agentVersion: 'test-agent',
        provider: { type: 'local-fs', status: '可用' },
      },
    })
    assert.equal(beat.status, 200, beat.text)
    const entry = beat.body.data.pluginSync.items.find(item => item.id === 'dist-plugin')
    assert.equal(entry.distributable, true)
    assert.equal(entry.downloadPath, '/api/agent/v1/plugins/edge%3Aus-1/dist-plugin/1.0.0/package')
    // The encoded segment decodes back to the node identity on the server.
    const response = await fetch(`${colonServer.baseUrl}${entry.downloadPath}`, {
      headers: { authorization: `Bearer ${colonToken}` }, redirect: 'manual',
    })
    assert.equal(response.status, 200)
    assert.equal(response.headers.get('content-type'), 'application/zip')
    assert.equal(response.headers.get('cache-control'), 'no-store')
    assert.equal(response.headers.get('x-plugin-package-sha256'), sha256Hex(original))
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), original)
    // A mismatched node id in the path is still rejected after decoding.
    const mismatch = await downloadPackage(colonServer, { nodeId: 'other:node', pluginId: 'dist-plugin', version: '1.0.0', token: colonToken })
    assert.equal(mismatch.status, 403)
    assert.equal(mismatch.body.code, 'NODE_IDENTITY_MISMATCH')
  } finally {
    await colonServer.cleanup()
  }
})

test('defective plugin directories are skipped without breaking the heartbeat', async () => {
  fs.mkdirSync(path.join(root, 'defective-plugin'), { recursive: true })
  fs.writeFileSync(path.join(root, 'defective-plugin', 'current.json'), '{invalid')
  fs.mkdirSync(path.join(root, 'no-pointer-plugin'), { recursive: true })
  try {
    const beat = await heartbeatNode(server, agentToken)
    assert.equal(beat.status, 200, beat.text)
    const ids = beat.body.data.pluginSync.items.map(item => item.id)
    assert.equal(ids.includes('defective-plugin'), false)
    assert.equal(ids.includes('no-pointer-plugin'), false)
    assert.equal(ids.includes('sync-plugin'), true)
  } finally {
    fs.rmSync(path.join(root, 'defective-plugin'), { recursive: true, force: true })
    fs.rmSync(path.join(root, 'no-pointer-plugin'), { recursive: true, force: true })
  }
})

test('pluginSync fails closed when the archive root is misconfigured', async () => {
  const insidePluginRoot = { pluginDir: root, pluginArchiveDir: path.join(root, 'plugin-archives'), publicDir: '' }
  assert.throws(() => pluginSyncDeclaration(insidePluginRoot, [], 'mvp-agent'),
    error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
  const insidePublicRoot = {
    pluginDir: path.join(server.directory, 'plugins'),
    pluginArchiveDir: path.join(server.directory, 'public', 'plugin-archives'),
    publicDir: path.join(server.directory, 'public'),
  }
  assert.throws(() => pluginSyncDeclaration(insidePublicRoot, [], 'mvp-agent'),
    error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
  const summary = {
    id: 'sync-plugin', currentVersion: '2.0.0', enabled: true, runtimeEnabled: true,
    manifestSha256: 'a'.repeat(64), signatureStatus: 'SIGNED', signatureKeyId: 'test-release',
  }
  await assert.rejects(serveAgentPluginPackage({}, 'req-x', insidePluginRoot, [summary], { pluginId: 'sync-plugin', version: '2.0.0' }),
    error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
})

test('oversized install bodies are still bounded before any service work', async () => {
  const oversized = 'A'.repeat(4 * Math.ceil(MAX_PLUGIN_ZIP_BYTES / 3) + 4)
  await assert.rejects(installPluginPackage(server.db, server.config, {
    user: { id: 'admin-test', organizationId: null, role: 'admin', name: 'admin-test' },
  }, { filename: 'oversized.zip', dataBase64: oversized }, 'req-plugin-dist-oversized'),
  error => error.status === 413 && error.code === 'PLUGIN_ZIP_TOO_LARGE')
})

test('archive root cannot be an ancestor of the plugin root or public root', () => {
  const pluginRoot = server.config.pluginDir
  const ancestorOfPlugin = {
    pluginDir: pluginRoot, pluginArchiveDir: path.dirname(pluginRoot), publicDir: '',
  }
  assert.throws(() => pluginSyncDeclaration(ancestorOfPlugin, [], 'mvp-agent'),
    error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
  // Rejected before a single archive byte reaches the plugin root, even when
  // the plugin id would have aliased the plugin-root basename.
  assert.throws(() => archiveOriginalPluginZip(ancestorOfPlugin, {
    id: 'plugins', version: '1.0.0',
    zip: makePackageZip({ id: 'plugins', version: '1.0.0' }), originalFilename: 'plugins-1.0.0.zip',
  }), error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
  assert.equal(fs.existsSync(path.join(pluginRoot, '1.0.0.zip')), false)

  const publicRoot = path.join(server.directory, 'audit-public')
  fs.mkdirSync(publicRoot, { recursive: true })
  const ancestorOfPublic = {
    pluginDir: path.join(server.directory, 'audit-plugins'),
    pluginArchiveDir: server.directory,
    publicDir: publicRoot,
  }
  assert.throws(() => pluginSyncDeclaration(ancestorOfPublic, [], 'mvp-agent'),
    error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
  // The default sibling archive layout remains valid.
  assert.doesNotThrow(() => pluginSyncDeclaration(server.config, [], 'mvp-agent'))
  fs.rmSync(publicRoot, { recursive: true, force: true })
})

test('symlinked archive id directory cannot redirect the ZIP or sidecar into forbidden roots', () => {
  const archiveRootDirectory = path.join(server.directory, 'audit-archive-symlink')
  const publicRoot = path.join(server.directory, 'audit-public-symlink')
  fs.mkdirSync(archiveRootDirectory, { recursive: true })
  fs.mkdirSync(publicRoot, { recursive: true })
  const config = {
    pluginDir: server.config.pluginDir,
    pluginArchiveDir: archiveRootDirectory,
    publicDir: publicRoot,
  }
  try {
    fs.symlinkSync(config.pluginDir, path.join(archiveRootDirectory, 'plugins'))
    fs.symlinkSync(config.publicDir, path.join(archiveRootDirectory, 'public'))
    for (const id of ['plugins', 'public']) {
      assert.throws(() => archiveOriginalPluginZip(config, {
        id, version: '1.0.0',
        zip: makePackageZip({ id, version: '1.0.0' }), originalFilename: `${id}-1.0.0.zip`,
      }), error => error.status === 500 && error.code === 'PLUGIN_ARCHIVE_DIR_INVALID')
    }
    assert.equal(fs.existsSync(path.join(config.pluginDir, '1.0.0.zip')), false)
    assert.equal(fs.existsSync(path.join(publicRoot, '1.0.0.zip')), false)
  } finally {
    fs.rmSync(archiveRootDirectory, { recursive: true, force: true })
    fs.rmSync(publicRoot, { recursive: true, force: true })
  }
})

test('symlinked archive id directory is rejected on read, download and write', async () => {
  const archiveRootDirectory = path.join(server.directory, 'audit-archive-readlink')
  const elsewhere = path.join(server.directory, 'audit-archive-elsewhere')
  const insideAlias = path.join(archiveRootDirectory, 'real-id')
  fs.mkdirSync(archiveRootDirectory, { recursive: true })
  fs.mkdirSync(elsewhere, { recursive: true })
  fs.mkdirSync(insideAlias, { recursive: true })
  const bytes = makePackageZip({ id: 'sync-plugin', version: '1.0.0' })
  const sidecar = JSON.stringify({
    id: 'sync-plugin', version: '1.0.0', zipSha256: sha256Hex(bytes), sizeBytes: bytes.length,
    archivedAt: new Date().toISOString(), originalFilename: 'sync-1.0.0.zip',
  })
  for (const directory of [elsewhere, insideAlias]) {
    fs.writeFileSync(path.join(directory, '1.0.0.zip'), bytes)
    fs.writeFileSync(path.join(directory, '1.0.0.json'), `${sidecar}\n`)
  }
  // outside: <archiveRoot>/sync-plugin -> a private directory outside the root.
  fs.symlinkSync(elsewhere, path.join(archiveRootDirectory, 'sync-plugin'))
  const config = {
    pluginDir: server.config.pluginDir,
    pluginArchiveDir: archiveRootDirectory,
    publicDir: server.config.publicDir,
  }
  const summary = {
    id: 'sync-plugin', currentVersion: '1.0.0', enabled: true, runtimeEnabled: true,
    manifestSha256: 'a'.repeat(64), signatureStatus: 'SIGNED', signatureKeyId: 'test-release',
  }
  const stateInvalid = error => error.status === 409 && error.code === 'PLUGIN_ARCHIVE_STATE_INVALID'
  try {
    assert.throws(() => pluginSyncDeclaration(config, [summary], 'mvp-agent'), stateInvalid)
    await assert.rejects(
      serveAgentPluginPackage({}, 'req-readlink', config, [summary], { pluginId: 'sync-plugin', version: '1.0.0' }),
      stateInvalid)
    assert.throws(() => archiveOriginalPluginZip(config, {
      id: 'sync-plugin', version: '1.0.0', zip: bytes, originalFilename: 'sync-1.0.0.zip',
    }), stateInvalid)

    // inside: the alias resolves inside the root but is still a symlink, so the
    // real-directory rule rejects it instead of serving through the alias.
    fs.unlinkSync(path.join(archiveRootDirectory, 'sync-plugin'))
    fs.symlinkSync(insideAlias, path.join(archiveRootDirectory, 'sync-plugin'))
    assert.throws(() => pluginSyncDeclaration(config, [summary], 'mvp-agent'), stateInvalid)
    await assert.rejects(
      serveAgentPluginPackage({}, 'req-readlink', config, [summary], { pluginId: 'sync-plugin', version: '1.0.0' }),
      stateInvalid)
  } finally {
    fs.rmSync(archiveRootDirectory, { recursive: true, force: true })
    fs.rmSync(elsewhere, { recursive: true, force: true })
  }
})

test('ancestor archive root cannot leak the original ZIP through static public serving', async () => {
  const base = path.join(server.directory, 'audit-exposure')
  const publicRoot = path.join(base, 'public')
  const pluginRoot = path.join(base, 'plugins')
  fs.mkdirSync(publicRoot, { recursive: true })
  fs.writeFileSync(path.join(publicRoot, 'index.html'), '<!doctype html><title>audit</title>')
  const exposureServer = await startTestServer({
    env: {
      PUBLIC_DIR: publicRoot,
      L2_PLUGIN_DIR: pluginRoot,
      L2_PLUGIN_ARCHIVE_DIR: base,
    },
  })
  try {
    const exposureAdmin = await login(exposureServer)
    // enrollAgent() asserts a successful first heartbeat, but this instance is
    // deliberately misconfigured: heartbeats must fail closed. Enroll directly
    // to obtain the node Bearer, then assert the heartbeat denial below.
    const enroll = await request(exposureServer, 'POST', '/api/agent/v1/enroll', {
      body: { nodeId: 'mvp-agent', enrollmentToken: AGENT_TOKEN, protocolVersion: '1.0' },
    })
    assert.equal(enroll.status, 200, enroll.text)
    const exposureToken = enroll.body.data.agentToken
    const localZip = makePackageZip({ id: 'public', version: '1.0.0', omitSignature: true, localUnsigned: true })
    const denied = await installZip(exposureServer, exposureAdmin, localZip, 'public-1.0.0.zip', true)
    assert.equal(denied.status, 500, denied.text)
    assert.equal(denied.body.code, 'PLUGIN_ARCHIVE_DIR_INVALID')
    assert.equal(fs.existsSync(path.join(publicRoot, '1.0.0.zip')), false)
    assert.equal(fs.existsSync(path.join(publicRoot, '1.0.0.json')), false)
    const anonymousZip = await fetch(`${exposureServer.baseUrl}/1.0.0.zip`, { redirect: 'manual' })
    assert.equal(anonymousZip.status, 404)
    const anonymousMeta = await fetch(`${exposureServer.baseUrl}/1.0.0.json`, { redirect: 'manual' })
    assert.equal(anonymousMeta.status, 404)
    // Heartbeats also fail closed instead of advertising a poisoned archive.
    const beat = await heartbeatNode(exposureServer, exposureToken)
    assert.equal(beat.status, 500, beat.text)
    assert.equal(beat.body.code, 'PLUGIN_ARCHIVE_DIR_INVALID')
  } finally {
    await exposureServer.cleanup()
    fs.rmSync(base, { recursive: true, force: true })
  }
})

test('malformed percent-encoded path segments fail closed with a Chinese 400', async () => {
  const malformed = await fetch(`${server.baseUrl}/api/agent/v1/plugins/%zz/any-plugin/1.0.0/package`,
    { redirect: 'manual' })
  assert.equal(malformed.status, 400)
  const body = await malformed.json()
  assert.equal(body.code, 'PATH_ENCODING_INVALID')
  assert.match(body.message, /[\u4e00-\u9fa5]/)
  // Valid encodings still route normally (decoded, then rejected by auth).
  const validPath = await fetch(`${server.baseUrl}/api/agent/v1/plugins/mvp-agent/any-plugin/1.0.0/package`,
    { redirect: 'manual' })
  assert.equal(validPath.status, 401)
})
