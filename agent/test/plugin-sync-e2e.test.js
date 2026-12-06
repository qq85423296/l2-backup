import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import {
  enrollAgent, login, request, startTestServer,
} from '../../server/test/helpers.js';
import { syncAgentPlugins } from '../src/plugins/plugin-sync.js';
import { CloudDrivePluginRegistry } from '../src/plugins/registry.js';
import { initializeExternalPlugins } from '../src/plugins/external-loader.js';
import { canonicalize } from '../../server/src/lib/json.js';

// Real end-to-end runtime plugin sync, agent side. No fake verifier, no fake
// fetch, no fake reload: a real control plane (temporary SQLite, port in
// 37000–37999) accepts an administrator import, the node enrolls and
// heartbeats, the Agent syncs the declared package over the real raw download
// route, the default verifyPluginPackageBytes verifies the original ZIP, files
// are staged and current.json is switched atomically, the real external loader
// reloads the registry, and a generic in-memory Provider executes a minimal
// backup/restore contract. Everything here is generic local fixtures; no
// vendor implementation, credentials, cloud or production service is used.

const AGENT_NODE_ID = 'mvp-agent';
const PLUGIN_CORE_VERSION = JSON.parse(
  fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
).version;

// Temporary test-only Ed25519 key for the signed-package path. This is not a
// user key, is never persisted outside this process, and never reaches any
// real deployment or control plane.
const { publicKey: TEST_PUBLIC_KEY, privateKey: TEST_PRIVATE_KEY } = generateKeyPairSync('ed25519');
const TEST_TRUSTED_KEYS = [{
  keyId: 'e2e-test-release',
  publicKey: TEST_PUBLIC_KEY.export({ type: 'spki', format: 'pem' }),
}];
const TEST_TRUSTED_KEYS_JSON = JSON.stringify(TEST_TRUSTED_KEYS);

const CRC_TABLE = Array.from({ length: 256 }, (_, value) => {
  let crc = value;
  for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  return crc >>> 0;
});

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** Minimal in-memory ZIP writer for generic test fixtures only. */
function zip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const source = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data || '', 'utf8');
    const method = entry.compress ? 8 : 0;
    const compressed = method === 8 ? deflateRawSync(source) : source;
    const digest = crc32(source);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(digest, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(source.length, 22);
    local.writeUInt16LE(name.length, 26);
    localParts.push(local, name, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(digest, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(source.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE((((0o100644 << 16) >>> 0) | 0) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, name);
    offset += local.length + name.length + compressed.length;
  }
  const centralDirectory = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirectory.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, centralDirectory, eocd]);
}

/**
 * Generic local-app Provider fixture: the Agent's own six-method plugin
 * contract with an in-memory backup store, used to prove the loaded plugin is
 * executable end to end (write then read back).
 */
function genericProviderEntry(id, version) {
  return `const files = new Map();
export const providerDefinition = {
  id: ${JSON.stringify(id)},
  version: ${JSON.stringify(version)},
  authMode: 'local-app',
};
export function registerL2Plugin(registry) {
  registry.register(${JSON.stringify(id)}, () => ({
    id: ${JSON.stringify(id)},
    type: 'plugin',
    status: 'UNVERIFIED',
    capabilities: { runtimeAuthorized: false },
    async accountStatus() { return { authorized: true, status: 'READY' }; },
    async listDirectory() {
      return {
        items: [...files.keys()].sort().map(name => ({ name, path: name })),
        nextCursor: null,
        truncated: false,
      };
    },
    async ensureDirectory(target) { return { path: target, verified: true }; },
    async uploadFile(target, content) {
      files.set(target, Buffer.from(content).toString('base64'));
      return { path: target };
    },
    async downloadFile(target) {
      const value = files.get(target);
      if (value === undefined) throw new Error('missing');
      return Buffer.from(value, 'base64');
    },
    async deleteFile(target) { return { deleted: files.delete(target) }; },
  }));
}
`;
}

/** Local-unsigned generic package, the exact ZIP bytes an admin imports. */
function makeUnsignedPackage({ id, version, compatibility } = {}) {
  const payload = new Map([
    ['agent/index.js', genericProviderEntry(id, version)],
    ['agent/package.json', '{"type":"module"}\n'],
    ['server/provider.json', `${JSON.stringify({
      id, version, name: `E2E ${id}`, authMode: 'local-app',
      authSchema: { type: 'object', properties: {}, additionalProperties: false }, capabilities: {},
    })}\n`],
  ]);
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1,
    id, version, name: `E2E ${id}`, entry: 'agent/index.js',
    signature: 'local-unsigned',
    ...(compatibility ? { compatibility } : {}),
    files: Object.fromEntries([...payload].map(([name, content]) => [name, sha256Hex(content)])),
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const zipBuffer = zip([
    { name: 'manifest.json', data: manifestBytes },
    ...[...payload].map(([name, content]) => ({ name, data: content })),
  ]);
  return { id, version, manifest, manifestBytes, manifestSha256: sha256Hex(manifestBytes), zipBuffer };
}

/** Signed generic package: real Ed25519 signature over the canonical manifest. */
function makeSignedPackage({ id, version } = {}) {
  const payload = new Map([
    ['agent/index.js', genericProviderEntry(id, version)],
    ['agent/package.json', '{"type":"module"}\n'],
    ['server/provider.json', `${JSON.stringify({
      id, version, name: `E2E ${id}`, authMode: 'local-app',
      authSchema: { type: 'object', properties: {}, additionalProperties: false }, capabilities: {},
    })}\n`],
  ]);
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1,
    id, version, name: `E2E ${id}`, entry: 'agent/index.js',
    files: Object.fromEntries([...payload].map(([name, content]) => [name, sha256Hex(content)])),
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const signature = sign(null, Buffer.from(canonicalize(manifest), 'utf8'), TEST_PRIVATE_KEY)
    .toString('base64');
  const zipBuffer = zip([
    { name: 'manifest.json', data: manifestBytes },
    { name: 'manifest.sig', data: JSON.stringify({
      algorithm: 'ed25519', keyId: 'e2e-test-release', signature,
    }) },
    ...[...payload].map(([name, content]) => ({ name, data: content })),
  ]);
  return { id, version, manifest, manifestBytes, manifestSha256: sha256Hex(manifestBytes), zipBuffer };
}

async function installZip(server, admin, pkg, { filename = `${pkg.id}-${pkg.version}.zip`, allowUnsigned = true } = {}) {
  return request(server, 'POST', '/api/admin/v1/plugins/install', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: {
      filename,
      dataBase64: pkg.zipBuffer.toString('base64'),
      ...(allowUnsigned ? { allowUnsigned: true } : {}),
    },
  });
}

async function heartbeat(server, token, nodeId = AGENT_NODE_ID) {
  const response = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token,
    body: {
      nodeId, protocolVersion: '1.0', agentVersion: 'e2e-agent',
      provider: { type: 'local-fs', status: '可用' },
    },
  });
  assert.equal(response.status, 200, response.text);
  return response.body.data;
}

function rawDownload(server, token, downloadPath) {
  return fetch(`${server.baseUrl}${downloadPath}`, {
    headers: { authorization: `Bearer ${token}` },
    redirect: 'manual',
  });
}

function readPointer(pluginDir, id) {
  return JSON.parse(fs.readFileSync(path.join(pluginDir, id, 'current.json'), 'utf8'));
}

function newRegistry() {
  return new CloudDrivePluginRegistry({ includeBuiltins: false });
}

/** Real Agent sync: real fetch to the control plane, default shared verifier. */
function syncDeclaration({
  server, token, pluginDir, registry, declaration, trustedPublicKeys,
}) {
  return syncAgentPlugins({
    pluginDir,
    nodeId: AGENT_NODE_ID,
    controlUrl: server.baseUrl,
    getToken: () => token,
    declaration,
    registry,
    coreVersion: PLUGIN_CORE_VERSION,
    timeoutMs: 15_000,
    ...(trustedPublicKeys !== undefined ? { trustedPublicKeys } : {}),
  });
}

let server;
let admin;
let agentToken;
let agentRoot;
let agentPlugins;
let pkg;
let registry;
let installedPlugin;

before(async () => {
  server = await startTestServer({ env: { PLUGIN_TRUSTED_PUBLIC_KEYS: TEST_TRUSTED_KEYS_JSON } });
  admin = await login(server);
  agentToken = await enrollAgent(server);
  agentRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'plugin-sync-e2e-'));
  agentPlugins = path.join(agentRoot, 'plugins');
});

after(async () => {
  if (server) await server.cleanup();
  if (agentRoot) fs.rmSync(agentRoot, { recursive: true, force: true });
});

test('unsigned admin import is distributed, verified and installed through the real chain', async () => {
  pkg = makeUnsignedPackage({
    id: 'e2e-drive', version: '1.0.0', compatibility: { core: '>=0.2.0', providerApi: 1 },
  });
  const imported = await installZip(server, admin, pkg);
  assert.equal(imported.status, 201, imported.text);
  assert.equal(imported.body.data.signatureStatus, 'LOCAL_UNSIGNED');
  assert.deepEqual(imported.body.data.compatibility, { core: '>=0.2.0', providerApi: 1 });

  const beat = await heartbeat(server, agentToken);
  const entry = beat.pluginSync.items.find(item => item.id === 'e2e-drive');
  assert.ok(entry, JSON.stringify(beat.pluginSync));
  assert.equal(entry.version, '1.0.0');
  assert.equal(entry.signatureStatus, 'LOCAL_UNSIGNED');
  assert.equal(entry.distributable, true);
  assert.equal(entry.downloadPath, `/api/agent/v1/plugins/${AGENT_NODE_ID}/e2e-drive/1.0.0/package`);
  assert.equal(entry.packageSha256, sha256Hex(pkg.zipBuffer));
  assert.equal(entry.packageSizeBytes, pkg.zipBuffer.length);
  assert.equal(entry.manifestSha256, pkg.manifestSha256);

  registry = newRegistry();
  const result = await syncDeclaration({ server, token: agentToken, pluginDir: agentPlugins, registry, declaration: beat.pluginSync });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.state, '同步完成');
  assert.equal(result.results[0].action, '已安装');
  assert.equal(result.results[0].version, '1.0.0');

  // Real download + default verifier wrote the exact original package content.
  const installedManifest = fs.readFileSync(path.join(agentPlugins, 'e2e-drive', '1.0.0', 'manifest.json'));
  assert.equal(sha256Hex(installedManifest), entry.manifestSha256);
  assert.deepEqual(JSON.parse(installedManifest.toString('utf8')).compatibility,
    { core: '>=0.2.0', providerApi: 1 });
  const pointer = readPointer(agentPlugins, 'e2e-drive');
  assert.deepEqual([pointer.version, pointer.enabled, pointer.runtimeEnabled], ['1.0.0', true, true]);
  assert.equal(pointer.manifestSha256, entry.manifestSha256);

  // The real external loader reload registered the generic Provider.
  assert.equal(registry.has('e2e-drive'), true);
  assert.equal(registry.externalRegistration('e2e-drive').version, '1.0.0');
  installedPlugin = registry.create('e2e-drive');
  assert.equal(installedPlugin.id, 'e2e-drive');

  // Minimal backup/restore contract executed by the loaded package.
  await installedPlugin.uploadFile('backups/payload.txt', Buffer.from('e2e-backup-payload'));
  const listed = await installedPlugin.listDirectory();
  assert.deepEqual(listed.items.map(item => item.path), ['backups/payload.txt']);
  assert.deepEqual(await installedPlugin.downloadFile('backups/payload.txt'),
    Buffer.from('e2e-backup-payload'));

  // Offline restart: a fresh registry loads the verified install from disk
  // with no network and the provider stays executable.
  const restartedRegistry = newRegistry();
  const loaded = await initializeExternalPlugins(agentPlugins, { registry: restartedRegistry });
  assert.deepEqual(loaded.map(item => [item.id, item.version]), [['e2e-drive', '1.0.0']]);
  assert.equal(restartedRegistry.has('e2e-drive'), true);
  await restartedRegistry.create('e2e-drive').uploadFile('restart/ok.txt', Buffer.from('offline'));
  assert.deepEqual(await restartedRegistry.create('e2e-drive').downloadFile('restart/ok.txt'),
    Buffer.from('offline'));
});

test('enabled=false with runtimeEnabled=true keeps the plugin loaded and files intact', async () => {
  const disabled = await request(server, 'PATCH', '/api/admin/v1/providers/e2e-drive', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { enabled: false, invalidateExisting: false },
  });
  assert.equal(disabled.status, 200, disabled.text);
  const beat = await heartbeat(server, agentToken);
  const entry = beat.pluginSync.items.find(item => item.id === 'e2e-drive');
  assert.deepEqual([entry.enabled, entry.runtimeEnabled], [false, true]);
  assert.equal(entry.distributable, true);

  const result = await syncDeclaration({ server, token: agentToken, pluginDir: agentPlugins, registry, declaration: beat.pluginSync });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.results[0].action, '已应用启停');
  const pointer = readPointer(agentPlugins, 'e2e-drive');
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, true]);
  assert.equal(registry.has('e2e-drive'), true, 'runtimeLoadable=true must stay registered');
  assert.equal(fs.existsSync(path.join(agentPlugins, 'e2e-drive', '1.0.0', 'agent/index.js')), true);

  const restartedRegistry = newRegistry();
  const loaded = await initializeExternalPlugins(agentPlugins, { registry: restartedRegistry });
  assert.deepEqual(loaded.map(item => item.id), ['e2e-drive']);
  assert.equal(restartedRegistry.has('e2e-drive'), true);
});

test('signed package verifies with a temporary trusted key and installs successfully', async () => {
  const signed = makeSignedPackage({ id: 'e2e-signed-drive', version: '1.0.0' });
  // No admin allowUnsigned opt-in: a real Ed25519 signature is mandatory here.
  const imported = await installZip(server, admin, signed, { allowUnsigned: false });
  assert.equal(imported.status, 201, imported.text);
  assert.deepEqual(imported.body.data.signature, { algorithm: 'ed25519', keyId: 'e2e-test-release' });

  const beat = await heartbeat(server, agentToken);
  const entry = beat.pluginSync.items.find(item => item.id === 'e2e-signed-drive');
  assert.ok(entry, JSON.stringify(beat.pluginSync));
  assert.equal(entry.signatureStatus, 'SIGNED');
  assert.equal(entry.signatureKeyId, 'e2e-test-release');
  assert.equal(entry.distributable, true);
  assert.equal(entry.packageSha256, sha256Hex(signed.zipBuffer));

  const signedPlugins = path.join(agentRoot, 'plugins-signed');
  const signedRegistry = newRegistry();
  const result = await syncDeclaration({
    server, token: agentToken, pluginDir: signedPlugins, registry: signedRegistry,
    declaration: { generation: beat.pluginSync.generation, items: [entry] },
    trustedPublicKeys: TEST_TRUSTED_KEYS,
  });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.results[0].action, '已安装');
  assert.equal(result.results[0].version, '1.0.0');
  assert.equal(signedRegistry.has('e2e-signed-drive'), true);
  assert.equal(sha256Hex(fs.readFileSync(path.join(signedPlugins, 'e2e-signed-drive', '1.0.0', 'manifest.json'))),
    entry.manifestSha256);
  assert.equal(fs.existsSync(path.join(signedPlugins, 'e2e-signed-drive', '1.0.0', 'manifest.sig')), true);
  assert.equal(readPointer(signedPlugins, 'e2e-signed-drive').manifestSha256, entry.manifestSha256);

  const plugin = signedRegistry.create('e2e-signed-drive');
  await plugin.uploadFile('signed/backup.txt', Buffer.from('signed-plugin-payload'));
  assert.deepEqual(await plugin.downloadFile('signed/backup.txt'), Buffer.from('signed-plugin-payload'));

  // Offline restart of the signed install still verifies against the trusted key.
  const restartedRegistry = newRegistry();
  const loaded = await initializeExternalPlugins(signedPlugins, {
    registry: restartedRegistry, trustedPublicKeys: TEST_TRUSTED_KEYS,
  });
  assert.deepEqual(loaded.map(item => [item.id, item.version]), [['e2e-signed-drive', '1.0.0']]);
  assert.equal(restartedRegistry.has('e2e-signed-drive'), true);
});

test('invalidateExisting stops future download/registration, keeps files and existing instances', async () => {
  const keptPlugin = registry.create('e2e-drive');
  const invalidated = await request(server, 'PATCH', '/api/admin/v1/providers/e2e-drive', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { enabled: false, invalidateExisting: true },
  });
  assert.equal(invalidated.status, 200, invalidated.text);

  const beat = await heartbeat(server, agentToken);
  const entry = beat.pluginSync.items.find(item => item.id === 'e2e-drive');
  assert.equal(entry.runtimeEnabled, false);
  assert.equal(entry.distributable, false);
  assert.equal(entry.reason, 'RUNTIME_DISABLED');
  assert.equal(entry.downloadPath, undefined);

  // The control plane no longer serves the package to any node.
  const denied = await rawDownload(server, agentToken,
    `/api/agent/v1/plugins/${AGENT_NODE_ID}/e2e-drive/1.0.0/package`);
  assert.equal(denied.status, 409);
  assert.equal((await denied.json()).code, 'PLUGIN_NOT_DISTRIBUTABLE');

  // The Agent converges the flag without deleting imported files.
  const result = await syncDeclaration({
    server, token: agentToken, pluginDir: agentPlugins, registry,
    declaration: {
      generation: beat.pluginSync.generation,
      items: beat.pluginSync.items.filter(item => item.id === 'e2e-drive'),
    },
  });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.results[0].action, '已应用启停');
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_NOT_DISTRIBUTABLE');
  const pointer = readPointer(agentPlugins, 'e2e-drive');
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false]);
  assert.equal(registry.has('e2e-drive'), false, 'runtimeEnabled=false must remove the registration');
  assert.equal(fs.existsSync(path.join(agentPlugins, 'e2e-drive', '1.0.0', 'agent/index.js')), true);

  // A previously created instance keeps working: in-flight work is not broken.
  await keptPlugin.uploadFile('inflight/still-works.txt', Buffer.from('kept-instance'));
  assert.deepEqual(await keptPlugin.downloadFile('inflight/still-works.txt'), Buffer.from('kept-instance'));

  // A node that has not installed the plugin yet cannot obtain or register it.
  const freshPluginDir = path.join(agentRoot, 'plugins-fresh');
  const freshRegistry = newRegistry();
  const freshBeat = await heartbeat(server, agentToken);
  const freshDeclaration = {
    generation: freshBeat.pluginSync.generation,
    items: freshBeat.pluginSync.items.filter(item => item.id === 'e2e-drive'),
  };
  const freshResult = await syncDeclaration({
    server, token: agentToken, pluginDir: freshPluginDir, registry: freshRegistry,
    declaration: freshDeclaration,
  });
  assert.equal(freshResult.ok, true, JSON.stringify(freshResult));
  assert.equal(freshResult.results[0].action, '未分发');
  assert.equal(freshResult.results[0].previousVersion, null, '未安装时不得虚构上一版本');
  assert.equal(freshResult.results[0].code, 'PLUGIN_SYNC_NOT_DISTRIBUTABLE');
  assert.equal(freshRegistry.has('e2e-drive'), false);
  assert.equal(fs.existsSync(path.join(freshPluginDir, 'e2e-drive', '1.0.0')), false)
  assert.equal(fs.existsSync(path.join(freshPluginDir, 'e2e-drive', 'current.json')), false)
  assert.equal(fs.existsSync(path.join(freshPluginDir, 'e2e-drive', 'agent', 'index.js')), false)
  assert.deepEqual(fs.readdirSync(path.join(freshPluginDir, 'e2e-drive')), ['.write-lock.sqlite'],
    '未安装插件至多保留固定锁元数据，不得有版本、指针或可执行 payload');

  // Re-enabling converges both the control-plane declaration and the runtime.
  const reenabled = await request(server, 'PATCH', '/api/admin/v1/providers/e2e-drive', {
    cookie: admin.cookie, csrf: admin.csrf, body: { enabled: true },
  });
  assert.equal(reenabled.status, 200, reenabled.text);
  const restoredBeat = await heartbeat(server, agentToken);
  const restoredEntry = restoredBeat.pluginSync.items.find(item => item.id === 'e2e-drive');
  assert.equal(restoredEntry.distributable, true);
  const restoredRegistry = newRegistry();
  const restored = await syncDeclaration({
    server, token: agentToken, pluginDir: agentPlugins, registry: restoredRegistry,
    declaration: {
      generation: restoredBeat.pluginSync.generation,
      items: restoredBeat.pluginSync.items.filter(item => item.id === 'e2e-drive'),
    },
  });
  assert.equal(restored.ok, true, JSON.stringify(restored));
  assert.equal(restoredRegistry.has('e2e-drive'), true);
  assert.equal(restoredRegistry.externalRegistration('e2e-drive').version, '1.0.0');
});
