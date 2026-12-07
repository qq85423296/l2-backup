import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { deflateRawSync } from 'node:zlib'
import { generateKeyPairSync, sign } from 'node:crypto'
import { canonicalize } from '../src/lib/json.js'
import { loadConfig } from '../src/config.js'
import {
  MAX_PLUGIN_ZIP_BYTES, installPluginPackage, setPluginPackageEnabled, verifyInstalledPlugin,
} from '../src/services/plugin-packages.js'
import { createUser, login, request, startTestServer } from './helpers.js'
import { CloudDrivePluginRegistry, hasDirectProvider } from '../../agent/src/plugins/registry.js'
import { acquirePluginWriteLock } from '../src/services/plugin-write-lock.js'
import { ApiError } from '../src/lib/errors.js'
import { syncAgentPlugins } from '../../agent/src/plugins/plugin-sync.js'

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const PUBLIC_KEY = publicKey.export({ type: 'spki', format: 'pem' })
const TRUSTED_KEYS = JSON.stringify([{ keyId: 'test-release', publicKey: PUBLIC_KEY }])
const CRC_TABLE = Array.from({ length: 256 }, (_, value) => {
  let crc = value
  for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1
  return crc >>> 0
})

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

function makePackage({
  id = 'signed-storage', version = '1.0.0', marker = version, compress = false,
  badSignature = false, badHash = false, omitSignature = false, payload = null,
  localUnsigned = false, symlink = false, extraFile = false, bomb = false, compatibility,
} = {}) {
  const files = payload || {
    'agent/index.js': `export const marker = ${JSON.stringify(marker)}
export const provider = { id: ${JSON.stringify(id)}, version: ${JSON.stringify(version)}, authMode: 'official-direct' }
export function createDirectAuth() { return { async begin() { throw new Error('not called') }, async poll() { throw new Error('not called') } } }
export function createDirectProvider() { return { marker } }
`,
    'agent/package.json': '{"type":"module"}\n',
    'server/provider.json': `${JSON.stringify({ id, version, name: `Signed ${id}`, authMode: 'official-direct', authSchema: { type: 'object', properties: {}, additionalProperties: false }, capabilities: {}, replaces: { id, version: '0.9.0' } })}\n`,
  }
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', id, version, apiVersion: 1,
    name: `Signed ${id}`, entry: 'agent/index.js',
    ...(compatibility ? { compatibility } : {}),
    ...(localUnsigned ? { signature: 'local-unsigned' } : {}),
    files: Object.fromEntries(Object.entries(files).map(([filename, value], index) => [
      filename,
      index === 0 && badHash ? '0'.repeat(64) : sha256ForFixture(value),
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
  return zip(entries).toString('base64')
}

function sha256ForFixture(value) {
  // The fixture's ZIP checksum and SHA-256 are independent of the service.
  return globalThis.process.getBuiltinModule('node:crypto').createHash('sha256').update(value).digest('hex')
}

async function install(server, admin, dataBase64, filename = 'plugin.zip', allowUnsigned) {
  return request(server, 'POST', '/api/admin/v1/plugins/install', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { filename, dataBase64, ...(allowUnsigned === undefined ? {} : { allowUnsigned }) },
  })
}

let server
let admin
let root

before(async () => {
  server = await startTestServer({ env: { PLUGIN_TRUSTED_PUBLIC_KEYS: TRUSTED_KEYS } })
  // Keep the default-derived sibling layout inside this test's temporary tree.
  root = path.join(server.directory, 'plugins')
  server.config.pluginDir = root
  admin = await login(server)
})

after(async () => { await server.cleanup() })

test('configuration derives sibling plugin storage and data-directory trust file', () => {
  const config = loadConfig({ CONTROL_DB_PATH: '/tmp/l2-plugin-test/control/control.db' })
  assert.equal(config.pluginDir, '/tmp/l2-plugin-test/plugins')
  assert.equal(config.pluginTrustedKeysPath, '/tmp/l2-plugin-test/control/plugin-trusted-public-keys.json')
  assert.equal(config.pluginTrustedPublicKeys, '')
})

test('admin API installs a canonical signed deflated ZIP and lists its installed DTO', async () => {
  const empty = await request(server, 'GET', '/api/admin/v1/plugins', { cookie: admin.cookie })
  assert.equal(empty.status, 200, empty.text)
  assert.deepEqual(empty.body.data, { items: [] })

  const response = await install(server, admin, makePackage({ compress: true }))
  assert.equal(response.status, 201, response.text)
  const plugin = response.body.data
  assert.equal(plugin.id, 'signed-storage')
  assert.equal(plugin.version, '1.0.0')
  assert.equal(plugin.currentVersion, '1.0.0')
  assert.equal(plugin.enabled, true)
  assert.equal(plugin.status, 'enabled')
  assert.deepEqual(plugin.versions, ['1.0.0'])
  assert.deepEqual(plugin.signature, { algorithm: 'ed25519', keyId: 'test-release' })
  const versionRoot = path.join(root, plugin.id, plugin.version)
  assert.match(fs.readFileSync(path.join(versionRoot, 'agent/index.js'), 'utf8'), /export const marker = "1\.0\.0"/)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(versionRoot, 'server/provider.json'), 'utf8')).replaces, { id: 'signed-storage', version: '0.9.0' })
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(root, plugin.id, 'current.json'), 'utf8')), {
    id: 'signed-storage', version: '1.0.0', enabled: true, runtimeEnabled: true,
    installedAt: plugin.installedAt, updatedAt: plugin.updatedAt, disabledAt: null,
  })
  const audit = server.db.prepare("SELECT * FROM audit_logs WHERE action='安装存储插件' AND result='成功' ORDER BY created_at DESC,id DESC LIMIT 1").get()
  assert.equal(audit.request_id, response.body.requestId)
  assert.equal(JSON.parse(audit.details_json).signatureKeyId, 'test-release')

  const listed = await request(server, 'GET', '/api/admin/v1/plugins', { cookie: admin.cookie })
  assert.equal(listed.status, 200, listed.text)
  assert.equal(listed.body.data.items.length, 1)
  assert.deepEqual(listed.body.data.items[0], plugin)

  const verified = verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: TRUSTED_KEYS, id: plugin.id })
  assert.equal(verified.entryPath, path.join(versionRoot, 'agent/index.js'))
  assert.equal(verified.enabled, true)
})

test('the same install endpoint updates atomically and preserves immutable older versions', async () => {
  const beforePointer = fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8')
  const duplicate = await install(server, admin, makePackage({ marker: 'overwrite-attempt' }))
  assert.equal(duplicate.status, 409)
  assert.equal(duplicate.body.code, 'PLUGIN_VERSION_EXISTS')
  assert.match(fs.readFileSync(path.join(root, 'signed-storage', '1.0.0', 'agent/index.js'), 'utf8'), /export const marker = "1\.0\.0"/)
  assert.equal(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8'), beforePointer)

  const response = await install(server, admin, makePackage({ version: '2.0.0', marker: 'updated' }))
  assert.equal(response.status, 201, response.text)
  assert.equal(response.body.data.currentVersion, '2.0.0')
  assert.deepEqual(response.body.data.versions, ['1.0.0', '2.0.0'])
  assert.match(fs.readFileSync(path.join(root, 'signed-storage', '1.0.0', 'agent/index.js'), 'utf8'), /export const marker = "1\.0\.0"/)
  assert.match(fs.readFileSync(path.join(root, 'signed-storage', '2.0.0', 'agent/index.js'), 'utf8'), /export const marker = "updated"/)
  const audit = server.db.prepare("SELECT details_json FROM audit_logs WHERE action='安装存储插件' AND result='成功' AND json_extract(details_json,'$.version')='2.0.0'").get()
  assert.equal(JSON.parse(audit.details_json).previousVersion, '1.0.0')
  assert.deepEqual(JSON.parse(audit.details_json).preservedVersions, ['1.0.0'])
})

test('two independent plugins preserve each other across disable, upgrade, reload and re-enable', async () => {
  const otherPackage = makePackage({ id: 'other-storage', version: '1.0.0' })
  const otherInstall = await install(server, admin, otherPackage)
  assert.equal(otherInstall.status, 201, otherInstall.text)
  const otherPointerPath = path.join(root, 'other-storage', 'current.json')
  const otherPointer = fs.readFileSync(otherPointerPath, 'utf8')
  assert.equal(hasDirectProvider('signed-storage'), true)
  assert.equal(hasDirectProvider('other-storage'), true)

  const hideNew = await request(server, 'PATCH', '/api/admin/v1/providers/signed-storage', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: false, invalidateExisting: false },
  })
  assert.equal(hideNew.status, 200, hideNew.text)
  assert.equal(hideNew.body.data.provider.runtimeEnabled, true)
  let pointer = JSON.parse(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8'))
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, true])
  assert.equal(hasDirectProvider('signed-storage'), true)
  assert.equal(hasDirectProvider('other-storage'), true)

  const upgraded = await install(server, admin, makePackage({ id: 'signed-storage', version: '3.0.0', marker: 'third' }))
  assert.equal(upgraded.status, 201, upgraded.text)
  assert.equal(upgraded.body.data.enabled, false)
  assert.equal(upgraded.body.data.runtimeEnabled, true)
  assert.equal(fs.readFileSync(otherPointerPath, 'utf8'), otherPointer)
  assert.equal(hasDirectProvider('other-storage'), true)

  const invalidated = await request(server, 'PATCH', '/api/admin/v1/providers/signed-storage', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: false, invalidateExisting: true },
  })
  assert.equal(invalidated.status, 200, invalidated.text)
  pointer = JSON.parse(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8'))
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false])
  assert.equal(hasDirectProvider('signed-storage'), false)
  assert.equal(hasDirectProvider('other-storage'), true)
  assert.equal(fs.readFileSync(otherPointerPath, 'utf8'), otherPointer)

  const reloaded = await request(server, 'POST', '/api/admin/v1/plugins/signed-storage/reload', {
    cookie: admin.cookie, csrf: admin.csrf, body: {},
  })
  assert.equal(reloaded.status, 200, reloaded.text)
  assert.equal(reloaded.body.data.runtimeEnabled, false)
  assert.equal(hasDirectProvider('other-storage'), true)

  const enabled = await request(server, 'POST', '/api/admin/v1/plugins/signed-storage/enable', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: true },
  })
  assert.equal(enabled.status, 200, enabled.text)
  assert.equal(enabled.body.data.enabled, true)
  assert.equal(enabled.body.data.runtimeEnabled, true)
  assert.equal(hasDirectProvider('signed-storage'), true)
  assert.equal(hasDirectProvider('other-storage'), true)
  assert.equal(fs.readFileSync(otherPointerPath, 'utf8'), otherPointer)
})

test('Server 与 Agent 在同一插件根等待外部锁，持锁期间均不改指针', { timeout: 10000 }, async () => {
  const id = 'signed-storage'
  const pointerPath = path.join(root, id, 'current.json')
  const before = fs.readFileSync(pointerPath, 'utf8')
  const pointerBefore = JSON.parse(before)
  const manifestSha256 = sha256ForFixture(fs.readFileSync(path.join(root, id, pointerBefore.version, 'manifest.json')))
  const external = await acquirePluginWriteLock(root, id)
  let notifyServer
  let notifyAgent
  const serverContended = new Promise(resolve => { notifyServer = resolve })
  const agentContended = new Promise(resolve => { notifyAgent = resolve })
  const previousOptions = server.config.pluginWriteLockOptions
  server.config.pluginWriteLockOptions = { timeoutMs: 5000, retryDelayMs: 5, onContention: notifyServer }
  const auth = { user: { ...admin.body.data.user, role: 'admin' } }
  const serverPending = setPluginPackageEnabled(server.db, server.config, auth, id, false, {
    invalidateExisting: true,
  }, 'req-plugin-write-lock-toggle')
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false })
  const agentPending = syncAgentPlugins({
    pluginDir: root, controlUrl: 'http://127.0.0.1:37000', nodeId: 'lock-test-node',
    getToken: () => 'lock-test-token-not-used', registry, trustedPublicKeys: TRUSTED_KEYS,
    declaration: { generation: 'a'.repeat(64), items: [{
      id, version: pointerBefore.version, manifestSha256, enabled: false, runtimeEnabled: false,
      distributable: false, reason: 'RUNTIME_DISABLED', signatureStatus: 'SIGNED', signatureKeyId: 'test-release',
    }] },
    fetchImpl: async () => { throw new Error('锁等待测试不得下载') },
    writeLockOptions: { timeoutMs: 5000, retryDelayMs: 5, onContention: notifyAgent },
  })
  try {
    await Promise.all([serverContended, agentContended])
    assert.equal(fs.readFileSync(pointerPath, 'utf8'), before, '两个真实调用点在外部持锁期间均不得改 current.json')
    await external()
    const [changed, synced] = await Promise.all([serverPending, agentPending])
    assert.equal(changed.enabled, false)
    assert.equal(changed.runtimeEnabled, false)
    assert.equal(synced.ok, true, JSON.stringify(synced))
    assert.ok(['已应用启停', '已是最新'].includes(synced.results[0].action),
      '锁释放后的后到者可以观察到先完成者已经写入的目标状态')
    const pointer = JSON.parse(fs.readFileSync(pointerPath, 'utf8'))
    assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false])
    assert.equal(registry.has(id), false)
    assert.equal(fs.statSync(path.join(root, id, '.write-lock.sqlite')).isFile(), true)
    await setPluginPackageEnabled(server.db, server.config, auth, id, true, {}, 'req-plugin-write-lock-restore')
  } finally {
    await external()
    if (previousOptions === undefined) delete server.config.pluginWriteLockOptions
    else server.config.pluginWriteLockOptions = previousOptions
  }
})

test('incompatible plugin manifests are rejected before changing the installed pointer', async () => {
  const before = fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8')
  for (const [version, compatibility] of [
    ['9.0.0-core', { core: '>=99.0.0', providerApi: 1 }],
    ['9.0.0-api', { core: '>=0.0.0', providerApi: 2 }],
  ]) {
    const response = await install(server, admin, makePackage({ id: 'signed-storage', version, compatibility }))
    assert.equal(response.status, 409, response.text)
    assert.equal(response.body.code, 'PLUGIN_INCOMPATIBLE')
    assert.equal(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8'), before)
    assert.equal(fs.existsSync(path.join(root, 'signed-storage', version)), false)
  }
})

test('bad signatures, altered hashes, unsigned files, and bombs cannot replace the current version', async () => {
  const pointerPath = path.join(root, 'signed-storage', 'current.json')
  const beforePointer = fs.readFileSync(pointerPath, 'utf8')
  const cases = [
    ['bad-signature', makePackage({ version: '3.0.0-bad-signature', badSignature: true }), 403, 'PLUGIN_SIGNATURE_INVALID'],
    ['bad-hash', makePackage({ version: '3.0.0-bad-hash', badHash: true }), 400, 'PLUGIN_FILE_HASH_MISMATCH'],
    ['unsigned-extra', makePackage({ version: '3.0.0-extra', extraFile: true }), 400, 'PLUGIN_FILES_MISMATCH'],
    ['unsigned', makePackage({ version: '3.0.0-unsigned', omitSignature: true }), 400, 'PLUGIN_MANIFEST_INVALID'],
    ['bomb', makePackage({ version: '3.0.0-bomb', bomb: true }), 413, 'PLUGIN_ZIP_BOMB'],
  ]
  for (const [label, dataBase64, status, code] of cases) {
    const response = await install(server, admin, dataBase64, `${label}.zip`)
    assert.equal(response.status, status, `${label}: ${response.text}`)
    assert.equal(response.body.code, code)
    assert.equal(response.text.includes(root), false)
    assert.equal(fs.readFileSync(pointerPath, 'utf8'), beforePointer, label)
    const failureAudit = server.db.prepare("SELECT details_json FROM audit_logs WHERE action='安装存储插件' AND result='失败' AND request_id=?").get(response.body.requestId)
    assert.equal(JSON.parse(failureAudit.details_json).code, code)
  }
  assert.deepEqual(fs.readdirSync(path.join(root, 'signed-storage')).filter(name => !name.startsWith('.')).sort(), ['1.0.0', '2.0.0', '3.0.0', 'current.json'])
})

test('traversal and symlink entries are rejected before any filesystem payload write', async () => {
  const beforePointer = fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8')
  const traversal = await install(server, admin, makePackage({
    id: 'traversal-plugin', version: '1.0.0', payload: {
      'agent/index.js': 'export default true\n',
      'server/provider.json': '{}\n',
      '../plugin-escape.txt': 'must not escape\n',
    },
  }))
  assert.equal(traversal.status, 400, traversal.text)
  assert.equal(traversal.body.code, 'PLUGIN_ZIP_UNSAFE')
  assert.equal(fs.existsSync(path.join(root, 'plugin-escape.txt')), false)
  assert.equal(fs.existsSync(path.join(root, 'traversal-plugin')), false)

  const linked = await install(server, admin, makePackage({ id: 'symlink-plugin', symlink: true }))
  assert.equal(linked.status, 400, linked.text)
  assert.equal(linked.body.code, 'PLUGIN_ZIP_UNSAFE')
  assert.equal(fs.existsSync(path.join(root, 'symlink-plugin')), false)
  assert.equal(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8'), beforePointer)
})

test('the data-directory trusted key file works without environment keys', async () => {
  const environmentKeys = server.config.pluginTrustedPublicKeys
  try {
    server.config.pluginTrustedPublicKeys = ''
    fs.writeFileSync(server.config.pluginTrustedKeysPath, JSON.stringify({ 'test-release': PUBLIC_KEY }), { mode: 0o600 })
    const response = await install(server, admin, makePackage({ id: 'file-trusted', version: '1.0.0' }))
    assert.equal(response.status, 201, response.text)
    assert.equal(response.body.data.signature.keyId, 'test-release')
  } finally {
    server.config.pluginTrustedPublicKeys = environmentKeys
    fs.rmSync(server.config.pluginTrustedKeysPath, { force: true })
  }
})

test('local unsigned import requires explicit marker and opt-in, needs no trusted key, and preserves all other checks', async () => {
  const previousRoot = root
  root = path.join(server.directory, 'local-unsigned-plugins')
  server.config.pluginDir = root
  const environmentKeys = server.config.pluginTrustedPublicKeys
  const trustedKeysPath = server.config.pluginTrustedKeysPath
  server.config.pluginTrustedPublicKeys = ''
  server.config.pluginTrustedKeysPath = path.join(server.directory, 'missing-trusted-keys.json')
  try {
    const localPackage = makePackage({ id: 'local-storage', omitSignature: true, localUnsigned: true })
    for (const allowUnsigned of [undefined, false]) {
      const denied = await install(server, admin, localPackage, 'local-denied.zip', allowUnsigned)
      assert.equal(denied.status, 403, denied.text)
      assert.equal(denied.body.code, 'PLUGIN_SIGNATURE_INVALID')
    }
    const unmarked = await install(server, admin, makePackage({ id: 'unmarked-local', omitSignature: true }), 'unmarked.zip', true)
    assert.equal(unmarked.status, 400)
    assert.equal(unmarked.body.code, 'PLUGIN_MANIFEST_INVALID')
    const signatureConflict = await install(server, admin, makePackage({ id: 'local-with-signature', localUnsigned: true }), 'conflict.zip', true)
    assert.equal(signatureConflict.status, 403)
    assert.equal(signatureConflict.body.code, 'PLUGIN_SIGNATURE_INVALID')

    const noCsrf = await request(server, 'POST', '/api/admin/v1/plugins/install', {
      cookie: admin.cookie, body: { filename: 'local.zip', dataBase64: localPackage, allowUnsigned: true },
    })
    assert.equal(noCsrf.status, 403)
    assert.equal(noCsrf.body.code, 'CSRF_INVALID')
    const signedCannotBypass = await install(server, admin, makePackage({ id: 'signed-still-required' }), 'signed.zip', true)
    assert.equal(signedCannotBypass.status, 503)
    assert.equal(signedCannotBypass.body.code, 'PLUGIN_TRUST_NOT_CONFIGURED')

    const response = await install(server, admin, localPackage, 'local.zip', true)
    assert.equal(response.status, 201, response.text)
    assert.equal(response.body.data.signatureStatus, 'LOCAL_UNSIGNED')
    assert.equal(response.body.data.signature, null)
    const versionRoot = path.join(root, 'local-storage', '1.0.0')
    assert.equal(fs.existsSync(path.join(versionRoot, 'manifest.sig')), false)
    assert.equal(JSON.parse(fs.readFileSync(path.join(versionRoot, 'manifest.json'), 'utf8')).signature, 'local-unsigned')
    const verified = verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: '', id: 'local-storage' })
    assert.equal(verified.signatureStatus, 'LOCAL_UNSIGNED')
    assert.equal(verified.signature, null)
    const listed = await request(server, 'GET', '/api/admin/v1/plugins', { cookie: admin.cookie })
    assert.equal(listed.body.data.items.find(item => item.id === 'local-storage').signatureStatus, 'LOCAL_UNSIGNED')
    const audit = server.db.prepare("SELECT details_json FROM audit_logs WHERE action='安装存储插件' AND result='成功' AND request_id=?").get(response.body.requestId)
    assert.equal(JSON.parse(audit.details_json).signatureStatus, 'LOCAL_UNSIGNED')
    assert.equal(JSON.parse(audit.details_json).signatureKeyId, null)

    const entry = path.join(versionRoot, 'agent/index.js')
    const original = fs.readFileSync(entry)
    fs.writeFileSync(entry, 'tampered')
    assert.throws(() => verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: '', id: 'local-storage' }),
      error => error.code === 'PLUGIN_FILE_HASH_MISMATCH')
    fs.writeFileSync(entry, original)

    // Python 授权二维码运行后自动生成的 __pycache__ 不是发布清单内容；
    // 必须忽略，不能让用户每次授权后都报“插件安装目录与签名文件清单不一致”。
    const cacheDirectory = path.join(versionRoot, 'agent', 'runtime', 'qr', '__pycache__')
    fs.mkdirSync(cacheDirectory, { recursive: true })
    fs.writeFileSync(path.join(cacheDirectory, 'auth_qr_image.cpython-311.pyc'), Buffer.from([0xde, 0xad, 0xbe, 0xef]))
    assert.doesNotThrow(() => verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: '', id: 'local-storage' }),
      'Python 字节码缓存不得触发清单不一致')
    // 其它未登记文件仍必须失败关闭，不能借缓存豁免掩盖真实篡改。
    const unexpected = path.join(versionRoot, 'agent', 'runtime', 'qr', 'unexpected.txt')
    fs.writeFileSync(unexpected, 'not-in-manifest')
    assert.throws(() => verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: '', id: 'local-storage' }),
      error => error.code === 'PLUGIN_FILES_MISMATCH')
    fs.rmSync(unexpected, { force: true })
    fs.rmSync(cacheDirectory, { recursive: true, force: true })
    for (const id of ['local-storage', 'unmarked-local', 'local-with-signature', 'signed-still-required']) {
      if (id !== 'local-storage') assert.equal(fs.existsSync(path.join(root, id)), false)
    }
  } finally {
    server.config.pluginTrustedPublicKeys = environmentKeys
    server.config.pluginTrustedKeysPath = trustedKeysPath
    root = previousRoot
    server.config.pluginDir = root
  }
})

test('installed verifier detects post-install tampering and remove only disables the pointer', async () => {
  const currentFile = path.join(root, 'signed-storage', '3.0.0', 'agent/index.js')
  const original = fs.readFileSync(currentFile)
  fs.writeFileSync(currentFile, 'tampered')
  assert.throws(() => verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: TRUSTED_KEYS, id: 'signed-storage' }),
    error => error.code === 'PLUGIN_FILE_HASH_MISMATCH')
  fs.writeFileSync(currentFile, original)

  const invalid = await request(server, 'POST', '/api/admin/v1/plugins/signed-storage/remove', {
    cookie: admin.cookie, csrf: admin.csrf, body: { deleteData: true },
  })
  assert.equal(invalid.status, 400)
  assert.equal(invalid.body.code, 'PLUGIN_REMOVE_INVALID')
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8')).enabled, true)

  const removed = await request(server, 'POST', '/api/admin/v1/plugins/signed-storage/remove', {
    cookie: admin.cookie, csrf: admin.csrf, body: { disable: true },
  })
  assert.equal(removed.status, 200, removed.text)
  assert.equal(removed.body.data.enabled, false)
  assert.equal(removed.body.data.status, 'disabled')
  assert.deepEqual(removed.body.data.versions, ['1.0.0', '2.0.0', '3.0.0'])
  assert.match(fs.readFileSync(path.join(root, 'signed-storage', '1.0.0', 'agent/index.js'), 'utf8'), /export const marker = "1\.0\.0"/)
  assert.equal(fs.readFileSync(path.join(root, 'signed-storage', '3.0.0', 'agent/index.js'), 'utf8'), original.toString('utf8'))
  assert.equal(verifyInstalledPlugin({ pluginsRoot: root, trustedPublicKeys: TRUSTED_KEYS, id: 'signed-storage' }), null)
  const audit = server.db.prepare("SELECT details_json FROM audit_logs WHERE action='移除存储插件' AND result='成功' ORDER BY created_at DESC,id DESC LIMIT 1").get()
  assert.equal(JSON.parse(audit.details_json).dataDeleted, false)
})

test('non-admin roles cannot list, install, or remove packages and ZIP input is bounded', async () => {
  const operator = await createUser(server, admin, { email: 'plugin-operator@example.test', role: 'operator' })
  const session = await login(server, { email: operator.email, password: operator.password })
  for (const [method, route, body] of [
    ['GET', '/api/admin/v1/plugins', undefined],
    ['POST', '/api/admin/v1/plugins/install', { filename: 'denied.zip', dataBase64: makePackage({ id: 'denied' }) }],
    ['POST', '/api/admin/v1/plugins/install', { filename: 'denied-local.zip', dataBase64: makePackage({ id: 'denied-local', omitSignature: true, localUnsigned: true }), allowUnsigned: true }],
    ['POST', '/api/admin/v1/plugins/signed-storage/remove', {}],
  ]) {
    const denied = await request(server, method, route, { cookie: session.cookie, csrf: session.csrf, body })
    assert.equal(denied.status, 403)
    assert.equal(denied.body.code, 'ADMIN_REQUIRED')
  }
  assert.equal(fs.existsSync(path.join(root, 'denied')), false)
  assert.equal(fs.existsSync(path.join(root, 'denied-local')), false)

  const oversized = 'A'.repeat(4 * Math.ceil(MAX_PLUGIN_ZIP_BYTES / 3) + 4)
  await assert.rejects(installPluginPackage(server.db, server.config, {
    user: { id: admin.body?.data?.user?.id || 'admin-test', organizationId: null, role: 'admin', name: 'admin-test' },
  }, { filename: 'oversized.zip', dataBase64: oversized }, 'req-plugin-oversized'),
  error => error.status === 413 && error.code === 'PLUGIN_ZIP_TOO_LARGE')
})

test('锁释放异常不得覆盖业务错误，也不得伪造成功', { timeout: 10000 }, async () => {
  const auth = { user: { ...admin.body.data.user, role: 'admin' } }
  const releaseError = new ApiError(503, 'PLUGIN_WRITE_LOCK_UNAVAILABLE', '释放插件跨进程写锁失败')
  const failingRelease = async () => async () => { throw releaseError }
  const previousFactory = server.config.pluginWriteLockFactory
  try {
    // Business failure: the original error must survive a failing release.
    server.config.pluginWriteLockFactory = failingRelease
    await assert.rejects(
      setPluginPackageEnabled(server.db, server.config, auth, 'missing-plugin', false, {}, 'req-lock-release-business'),
      error => error.status === 404 && error.code === 'PLUGIN_NOT_FOUND')
    assert.equal(fs.existsSync(path.join(root, 'missing-plugin', 'current.json')), false)

    // Business success with a failing release: must surface the lock error and
    // never fake success, while the real pointer write is observable.
    const id = 'signed-storage'
    const pointerPath = path.join(root, id, 'current.json')
    await assert.rejects(
      setPluginPackageEnabled(server.db, server.config, auth, id, false, {}, 'req-lock-release-success'),
      error => error.status === 503 && error.code === 'PLUGIN_WRITE_LOCK_UNAVAILABLE')
    assert.equal(JSON.parse(fs.readFileSync(pointerPath, 'utf8')).enabled, false,
      '业务写入真实发生，仅释放失败')
  } finally {
    if (previousFactory === undefined) delete server.config.pluginWriteLockFactory
    else server.config.pluginWriteLockFactory = previousFactory
    await setPluginPackageEnabled(server.db, server.config, auth, 'signed-storage', true, {}, 'req-lock-release-restore')
  }
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'signed-storage', 'current.json'), 'utf8')).enabled, true)
})
