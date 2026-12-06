import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { lstat, mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import {
  PLUGIN_SYNC_DEFAULT_DOWNLOAD_PREFIX,
  syncAgentPlugins,
} from '../src/plugins/plugin-sync.js';
import { CloudDrivePluginRegistry } from '../src/plugins/registry.js';
import { acquirePluginWriteLock } from '../../server/src/services/plugin-write-lock.js';

const TOKEN = `agent-token-${'a'.repeat(40)}`;
const NODE_ID = '123e4567-e89b-12d3-a456-426614174000';
const CONTROL_URL = 'http://control.test:37001';

function digest(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function genericEntry(id, version) {
  return `export const providerDefinition = { id: ${JSON.stringify(id)}, version: ${JSON.stringify(version)}, authMode: 'local-app' };
export function registerL2Plugin(registry) {
  registry.register(${JSON.stringify(id)}, () => ({
    id: ${JSON.stringify(id)}, type: 'plugin', status: 'UNVERIFIED',
    capabilities: { runtimeAuthorized: false },
    async accountStatus() { return { authorized: true, status: 'READY' }; },
    async listDirectory() { return { items: [], nextCursor: null, truncated: false }; },
    async ensureDirectory(path) { return { path, verified: true }; },
    async uploadFile() {}, async downloadFile() {}, async deleteFile() {},
  }));
}
`;
}

/** Builds the exact entries a validated ZIP would yield; no ZIP is built here. */
function fixturePackage({
  id = 'fake-drive', version = '1.0.0', entry = genericEntry(id, version), provider = {}, extraFiles = {},
} = {}) {
  const definition = {
    id, version, name: '测试插件', authMode: 'local-app', capabilities: {}, ...provider,
  };
  const payload = new Map([
    ['agent/index.js', Buffer.from(entry)],
    ['agent/package.json', Buffer.from('{"type":"module"}\n')],
    ['server/provider.json', Buffer.from(`${JSON.stringify(definition)}\n`)],
    ...Object.entries(extraFiles).map(([name, content]) => [
      name, Buffer.isBuffer(content) ? content : Buffer.from(content),
    ]),
  ]);
  const manifest = {
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1,
    id, version, name: '测试插件', entry: 'agent/index.js', signature: 'local-unsigned',
    files: Object.fromEntries([...payload].map(([name, content]) => [name, digest(content)])),
  };
  const entries = [
    { name: 'manifest.json', content: Buffer.from(JSON.stringify(manifest)) },
    ...[...payload].map(([name, content]) => ({ name, content })),
  ];
  return {
    manifest,
    entries,
    manifestSha256: digest(entries[0].content),
    bytes: Buffer.from(`fixture-zip:${id}:${version}`),
  };
}

async function tempRoot(t) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-plugin-sync-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

function pluginsDir(root) {
  return path.join(root, 'plugins');
}

function hexGeneration(value) {
  return createHash('sha256').update(String(value)).digest('hex');
}

function canonicalPath(pkg) {
  return `${PLUGIN_SYNC_DEFAULT_DOWNLOAD_PREFIX}${NODE_ID}/${pkg.manifest.id}/${pkg.manifest.version}/package`;
}

function declarationItem(pkg, overrides = {}) {
  return {
    id: pkg.manifest.id,
    version: pkg.manifest.version,
    manifestSha256: pkg.manifestSha256,
    enabled: true,
    runtimeEnabled: true,
    distributable: true,
    signatureStatus: 'LOCAL_UNSIGNED',
    signatureKeyId: null,
    packageSha256: digest(pkg.bytes),
    packageSizeBytes: pkg.bytes.length,
    downloadPath: canonicalPath(pkg),
    ...overrides,
  };
}

function declarationFor(pkg, overrides = {}) {
  return { generation: hexGeneration('1'), items: [declarationItem(pkg, overrides)] };
}

function packageVerifier(pkg) {
  const calls = [];
  const verify = async (zip, options) => {
    calls.push({ zip, options });
    return {
      manifest: pkg.manifest,
      entries: pkg.entries,
      manifestSha256: pkg.manifestSha256,
      signatureStatus: 'LOCAL_UNSIGNED',
      signatureKeyId: null,
    };
  };
  verify.calls = calls;
  return verify;
}

function responseFor(bytes, { status = 200, headers = {} } = {}) {
  return new Response(bytes, {
    status,
    headers: { 'content-type': 'application/zip', 'content-length': String(bytes.length), ...headers },
  });
}

function fetchReturning(bytes, { status = 200, headers = {} } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    return responseFor(bytes, { status, headers });
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}

function forbiddenFetch() {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    throw new Error('fetch must not be called');
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}

function baseOptions(root, declaration, overrides = {}) {
  return {
    pluginDir: pluginsDir(root),
    controlUrl: CONTROL_URL,
    nodeId: NODE_ID,
    getToken: () => TOKEN,
    declaration,
    ...overrides,
  };
}

async function materialize(root, pkg, { withHash = false, pointer = {}, tamper = null } = {}) {
  const id = pkg.manifest.id;
  const versionRoot = path.join(pluginsDir(root), id, pkg.manifest.version);
  for (const entry of pkg.entries) {
    const destination = path.join(versionRoot, entry.name);
    await mkdir(path.dirname(destination), { recursive: true });
    await writeFile(destination, entry.content);
  }
  const now = new Date().toISOString();
  const pointerValue = {
    id,
    version: pkg.manifest.version,
    enabled: true,
    runtimeEnabled: true,
    installedAt: now,
    updatedAt: now,
    ...(withHash ? { manifestSha256: pkg.manifestSha256 } : {}),
    ...pointer,
  };
  await writeFile(path.join(pluginsDir(root), id, 'current.json'), JSON.stringify(pointerValue));
  if (tamper) await writeFile(path.join(versionRoot, tamper), 'tampered');
  return { versionRoot, pointer: pointerValue };
}

async function readPointer(root, id) {
  return JSON.parse(await readFile(path.join(pluginsDir(root), id, 'current.json'), 'utf8'));
}

async function assertOnlyWriteLock(root, id) {
  const directory = path.join(pluginsDir(root), id);
  assert.deepEqual(await readdir(directory), ['.write-lock.sqlite']);
  const stat = await lstat(path.join(directory, '.write-lock.sqlite'));
  assert.equal(stat.isFile(), true);
  assert.equal(stat.isSymbolicLink(), false);
}

function newRegistry() {
  return new CloudDrivePluginRegistry({ includeBuiltins: false });
}

async function installFixture(t, {
  pkg = fixturePackage(), registry = newRegistry(), options = {},
} = {}) {
  const root = await tempRoot(t);
  const verifier = packageVerifier(pkg);
  const fetchImpl = fetchReturning(pkg.bytes);
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry,
    verifyPackage: verifier,
    fetchImpl,
    ...options,
  }));
  return { root, pkg, registry, verifier, fetchImpl, result };
}

test('never throws for invalid input and reports safe failure data', async () => {
  const missing = await syncAgentPlugins(null);
  assert.equal(missing.ok, false);
  assert.equal(missing.code, 'PLUGIN_SYNC_CONFIG_INVALID');
  assert.deepEqual(missing.results, []);

  const noToken = await syncAgentPlugins({ pluginDir: '/tmp/never', controlUrl: CONTROL_URL });
  assert.equal(noToken.ok, false);
  assert.equal(noToken.code, 'PLUGIN_SYNC_CONFIG_INVALID');
});

test('installs a pinned package with node auth, atomic pointer and atomic loader reload', async t => {
  const pkg = fixturePackage();
  const registry = newRegistry();
  const { root, result } = await installFixture(t, { pkg, registry });

  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.state, '同步完成');
  assert.deepEqual(result.results.map(item => [item.id, item.action, item.version]), [
    ['fake-drive', '已安装', '1.0.0'],
  ]);
  assert.deepEqual(result.loaded.map(item => [item.id, item.version]), [['fake-drive', '1.0.0']]);
  assert.equal(registry.has('fake-drive'), true);
  assert.equal(registry.externalRegistration('fake-drive').version, '1.0.0');

  const pointer = await readPointer(root, 'fake-drive');
  assert.equal(pointer.version, '1.0.0');
  assert.equal(pointer.manifestSha256, pkg.manifestSha256);
  assert.equal(pointer.enabled, true);
  assert.equal(pointer.runtimeEnabled, true);
  assert.equal(typeof pointer.installedAt, 'string');
  assert.equal(typeof pointer.updatedAt, 'string');

  const entry = await readFile(path.join(pluginsDir(root), 'fake-drive', '1.0.0', 'agent/index.js'), 'utf8');
  assert.match(entry, /export function registerL2Plugin/);
  const directoryEntries = await readdir(path.join(pluginsDir(root), 'fake-drive'));
  assert.equal(directoryEntries.some(name => name.startsWith('.staging-')), false);
});

test('download request uses the declared node identity and same-origin route', async t => {
  const pkg = fixturePackage();
  const root = await tempRoot(t);
  const fetchImpl = fetchReturning(pkg.bytes);
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(pkg),
    fetchImpl,
  }));
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(fetchImpl.calls.length, 1);
  const [call] = fetchImpl.calls;
  assert.equal(call.url, `${CONTROL_URL}${canonicalPath(pkg)}`);
  assert.equal(call.init.headers.authorization, `Bearer ${TOKEN}`);
  assert.equal(call.init.signal instanceof AbortSignal, true);
});

test('same declaration is a cheap no-op: no download, no pointer rewrite', async t => {
  const { root } = await installFixture(t);
  const firstPointerBytes = await readFile(path.join(pluginsDir(root), 'fake-drive', 'current.json'));
  const pkg = fixturePackage();
  const fetchImpl = forbiddenFetch();
  const verifier = packageVerifier(pkg);
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(),
    verifyPackage: verifier,
    fetchImpl,
  }));
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.results[0].action, '已是最新');
  assert.equal(fetchImpl.calls.length, 0);
  assert.equal(verifier.calls.length, 0);
  const secondPointerBytes = await readFile(path.join(pluginsDir(root), 'fake-drive', 'current.json'));
  assert.deepEqual(secondPointerBytes, firstPointerBytes);
});

test('upgrade installs a new version directory, keeps history and switches the pointer atomically', async t => {
  const root = await tempRoot(t);
  const registry = newRegistry();
  const v1 = fixturePackage({ version: '1.0.0' });
  const first = await syncAgentPlugins(baseOptions(root, declarationFor(v1), {
    registry, verifyPackage: packageVerifier(v1), fetchImpl: fetchReturning(v1.bytes),
  }));
  assert.equal(first.ok, true, JSON.stringify(first));

  const v2 = fixturePackage({ version: '2.0.0' });
  const fetchImpl = fetchReturning(v2.bytes);
  const second = await syncAgentPlugins(baseOptions(root, declarationFor(v2), {
    registry, verifyPackage: packageVerifier(v2), fetchImpl,
  }));
  assert.equal(second.ok, true, JSON.stringify(second));
  assert.equal(second.results[0].action, '已更新');
  assert.equal(second.results[0].previousVersion, '1.0.0');
  assert.equal(second.results[0].version, '2.0.0');
  assert.equal(registry.externalRegistration('fake-drive').version, '2.0.0');
  const pointer = await readPointer(root, 'fake-drive');
  assert.equal(pointer.version, '2.0.0');
  assert.deepEqual((await readdir(path.join(pluginsDir(root), 'fake-drive'))).sort(),
    ['.write-lock.sqlite', '1.0.0', '2.0.0', 'current.json']);
});

test('adopts an existing verified install only after per-file + manifest-byte digest checks', async t => {
  const pkg = fixturePackage();
  const root = await tempRoot(t);
  await materialize(root, pkg);
  const registry = newRegistry();
  const fetchImpl = forbiddenFetch();
  const verifier = packageVerifier(pkg);
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: verifier, fetchImpl,
  }));
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.results[0].action, '采纳本机版本');
  assert.equal(fetchImpl.calls.length, 0);
  assert.equal(verifier.calls.length, 0);
  const pointer = await readPointer(root, 'fake-drive');
  assert.equal(pointer.manifestSha256, pkg.manifestSha256);
  assert.equal(registry.has('fake-drive'), true);

  // A tampered installed file must fail the per-file verification, not be adopted.
  const tamperedRoot = await tempRoot(t);
  await materialize(tamperedRoot, pkg, { tamper: 'agent/package.json' });
  const tamperedRegistry = newRegistry();
  const tampered = await syncAgentPlugins(baseOptions(tamperedRoot, declarationFor(pkg), {
    registry: tamperedRegistry, verifyPackage: packageVerifier(pkg), fetchImpl: forbiddenFetch(),
  }));
  assert.equal(tampered.ok, false);
  assert.equal(tampered.results[0].action, '失败');
  assert.equal(tampered.results[0].code, 'PLUGIN_FILE_HASH_MISMATCH');
  const tamperedPointer = await readPointer(tamperedRoot, 'fake-drive');
  assert.equal(tamperedPointer.manifestSha256, undefined);
  assert.equal(tamperedRegistry.has('fake-drive'), false);
});

test('unsigned adoption is refused when unsigned packages are not allowed', async t => {
  const pkg = fixturePackage();
  const root = await tempRoot(t);
  await materialize(root, pkg);
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(pkg),
    fetchImpl: forbiddenFetch(),
    allowUnsigned: false,
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].code, 'PLUGIN_SIGNATURE_INVALID');
});

test('disabled semantics: keep imported files, only unload when runtimeEnabled=false', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const verifier = packageVerifier(pkg);
  const fetchImpl = forbiddenFetch();

  const disabledNew = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    enabled: false, runtimeEnabled: true,
  }), { registry, verifyPackage: verifier, fetchImpl }));
  assert.equal(disabledNew.ok, true, JSON.stringify(disabledNew));
  assert.equal(disabledNew.results[0].action, '已应用启停');
  let pointer = await readPointer(root, 'fake-drive');
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, true]);
  assert.equal(registry.has('fake-drive'), true, 'enabled=false/runtimeLoadable=true must stay loaded');
  assert.equal(
    await readFile(path.join(pluginsDir(root), 'fake-drive', '1.0.0', 'agent/index.js'), 'utf8').then(Boolean),
    true,
  );

  const invalidated = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    enabled: false, runtimeEnabled: false,
  }), { registry, verifyPackage: verifier, fetchImpl }));
  assert.equal(invalidated.ok, true, JSON.stringify(invalidated));
  pointer = await readPointer(root, 'fake-drive');
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false]);
  assert.equal(registry.has('fake-drive'), false, 'runtimeEnabled=false must remove the runtime registration');
  assert.equal(
    await readFile(path.join(pluginsDir(root), 'fake-drive', '1.0.0', 'agent/index.js'), 'utf8').then(Boolean),
    true,
    'runtimeEnabled=false must not delete imported files',
  );

  const reenabled = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: verifier, fetchImpl,
  }));
  assert.equal(reenabled.ok, true, JSON.stringify(reenabled));
  assert.equal(registry.has('fake-drive'), true);
});

test('syncAgentPlugins 在外部持锁时不改指针，释放后才完成启停与重载', { timeout: 10000 }, async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const id = pkg.manifest.id;
  const pointerPath = path.join(pluginsDir(root), id, 'current.json');
  const before = await readFile(pointerPath);
  const external = await acquirePluginWriteLock(pluginsDir(root), id);
  let notify;
  const contended = new Promise(resolve => { notify = resolve; });
  const pending = syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    enabled: false, runtimeEnabled: false,
  }), {
    registry,
    verifyPackage: packageVerifier(pkg),
    fetchImpl: forbiddenFetch(),
    writeLockOptions: { timeoutMs: 5000, retryDelayMs: 5, onContention: notify },
  }));
  try {
    await contended;
    assert.deepEqual(await readFile(pointerPath), before, '外部持锁期间实际同步不得改写 current.json');
    assert.equal(registry.has(id), true, '锁等待期间不得卸载既有运行实例');
    await external();
    const result = await pending;
    assert.equal(result.ok, true, JSON.stringify(result));
    assert.equal(result.results[0].action, '已应用启停');
    const pointer = await readPointer(root, id);
    assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false]);
    assert.equal(registry.has(id), false);
    assert.equal((await lstat(path.join(pluginsDir(root), id, '.write-lock.sqlite'))).isFile(), true);
  } finally {
    await external();
  }
});

test('a plugin missing from the declaration is never uninstalled or changed', async t => {
  const root = await tempRoot(t);
  const registry = newRegistry();
  const kept = fixturePackage({ id: 'kept-drive' });
  const installed = await syncAgentPlugins(baseOptions(root, declarationFor(kept), {
    registry, verifyPackage: packageVerifier(kept), fetchImpl: fetchReturning(kept.bytes),
  }));
  assert.equal(installed.ok, true, JSON.stringify(installed));
  const keptPointer = await readFile(path.join(pluginsDir(root), 'kept-drive', 'current.json'));

  const empty = await syncAgentPlugins(baseOptions(root, { generation: hexGeneration('2'), items: [] }, {
    registry, verifyPackage: packageVerifier(kept), fetchImpl: forbiddenFetch(),
  }));
  assert.equal(empty.ok, true);
  assert.equal(empty.state, '无插件声明');
  assert.deepEqual(await readFile(path.join(pluginsDir(root), 'kept-drive', 'current.json')), keptPointer);

  const other = fixturePackage({ id: 'other-drive' });
  const withOther = await syncAgentPlugins(baseOptions(root, declarationFor(other), {
    registry, verifyPackage: packageVerifier(other), fetchImpl: fetchReturning(other.bytes),
  }));
  assert.equal(withOther.ok, true, JSON.stringify(withOther));
  assert.deepEqual(await readFile(path.join(pluginsDir(root), 'kept-drive', 'current.json')), keptPointer);
  assert.equal(registry.has('kept-drive'), true);
  assert.equal(registry.has('other-drive'), true);
});

test('offline (connection/timeout) keeps current plugin and is retryable; protocol errors are not offline', async t => {
  const pkg = fixturePackage({ version: '1.0.0' });
  const root = await tempRoot(t);
  await materialize(root, pkg, { withHash: true });
  const next = fixturePackage({ version: '2.0.0' });

  const networkError = new TypeError('fetch failed', {
    cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
  });
  const offlineFetch = async () => { throw networkError; };
  const offline = await syncAgentPlugins(baseOptions(root, declarationFor(next), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(next),
    fetchImpl: offlineFetch,
  }));
  assert.equal(offline.ok, false);
  assert.equal(offline.state, '离线保留当前插件');
  assert.equal(offline.results[0].action, '离线保留');
  assert.equal(offline.results[0].code, 'PLUGIN_SYNC_OFFLINE');
  assert.equal(offline.results[0].retryable, true);
  assert.equal((await readPointer(root, 'fake-drive')).version, '1.0.0');

  const notFound = await syncAgentPlugins(baseOptions(root, declarationFor(next), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(next),
    fetchImpl: fetchReturning(Buffer.from('missing'), { status: 404 }),
  }));
  assert.equal(notFound.results[0].action, '失败');
  assert.equal(notFound.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_FAILED');
  assert.notEqual(notFound.results[0].code, 'PLUGIN_SYNC_OFFLINE');
  assert.equal(notFound.results[0].retryable, false);

  const unauthorized = await syncAgentPlugins(baseOptions(root, declarationFor(next), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(next),
    fetchImpl: fetchReturning(Buffer.from('nope'), { status: 401 }),
  }));
  assert.equal(unauthorized.results[0].code, 'AUTH_REQUIRED');
  assert.equal(unauthorized.results[0].retryable, false);

  const servfail = await syncAgentPlugins(baseOptions(root, declarationFor(next), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(next),
    fetchImpl: fetchReturning(Buffer.from('later'), { status: 503 }),
  }));
  assert.equal(servfail.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_FAILED');
  assert.equal(servfail.results[0].retryable, true);
});

test('download size is bounded by declared content-length, streamed bytes and sizeBytes', async t => {
  const pkg = fixturePackage();
  const root = await tempRoot(t);
  const verifier = packageVerifier(pkg);

  const headerLimited = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(), verifyPackage: verifier,
    fetchImpl: fetchReturning(Buffer.alloc(100), { headers: {} }),
    maxZipBytes: 64,
  }));
  assert.equal(headerLimited.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_TOO_LARGE');

  const streamFetch = async () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(Buffer.alloc(40));
      controller.enqueue(Buffer.alloc(40));
      controller.close();
    },
  }), { status: 200, headers: { 'content-type': 'application/zip' } });
  const streamLimited = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(), verifyPackage: verifier, fetchImpl: streamFetch, maxZipBytes: 64,
  }));
  assert.equal(streamLimited.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_TOO_LARGE');

  const mismatch = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    packageSizeBytes: pkg.bytes.length + 1,
  }), {
    registry: newRegistry(), verifyPackage: verifier, fetchImpl: fetchReturning(pkg.bytes),
  }));
  assert.equal(mismatch.results[0].code, 'PLUGIN_SYNC_SIZE_MISMATCH');
  assert.deepEqual(await readdir(pluginsDir(root)), ['fake-drive']);
  await assertOnlyWriteLock(root, 'fake-drive');
});

test('manifest raw-byte digest mismatch fails closed and keeps the current state', async t => {
  const pkg = fixturePackage();
  const root = await tempRoot(t);
  const first = fixturePackage();
  const installed = await syncAgentPlugins(baseOptions(root, declarationFor(first), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(first),
    fetchImpl: fetchReturning(first.bytes),
  }));
  assert.equal(installed.ok, true, JSON.stringify(installed));

  const next = fixturePackage({ version: '2.0.0' });
  const badDeclaration = declarationFor(next, { manifestSha256: '0'.repeat(64) });
  const result = await syncAgentPlugins(baseOptions(root, badDeclaration, {
    registry: newRegistry(), verifyPackage: packageVerifier(next), fetchImpl: fetchReturning(next.bytes),
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_MANIFEST_SHA_MISMATCH');
  assert.equal((await readPointer(root, 'fake-drive')).version, '1.0.0');
  assert.deepEqual((await readdir(path.join(pluginsDir(root), 'fake-drive'))).sort(),
    ['.write-lock.sqlite', '1.0.0', 'current.json']);
});

test('reload failure rolls back only the failing plugin: pointer, files and registry', async t => {
  const v1 = fixturePackage({ version: '1.0.0' });
  const root = await tempRoot(t);
  const registry = newRegistry();
  const first = await syncAgentPlugins(baseOptions(root, declarationFor(v1), {
    registry, verifyPackage: packageVerifier(v1), fetchImpl: fetchReturning(v1.bytes),
  }));
  assert.equal(first.ok, true, JSON.stringify(first));
  const oldPointer = await readFile(path.join(pluginsDir(root), 'fake-drive', 'current.json'));

  const broken = fixturePackage({
    version: '2.0.0',
    entry: "throw new Error('plugin import boom');\n",
  });
  const second = await syncAgentPlugins(baseOptions(root, declarationFor(broken), {
    registry, verifyPackage: packageVerifier(broken), fetchImpl: fetchReturning(broken.bytes),
  }));
  assert.equal(second.ok, false);
  assert.equal(second.state, '部分失败');
  assert.equal(second.results[0].action, '失败');
  assert.equal(second.results[0].code, 'PLUGIN_SYNC_RELOAD_FAILED');
  assert.deepEqual(await readFile(path.join(pluginsDir(root), 'fake-drive', 'current.json')), oldPointer);
  assert.deepEqual((await readdir(path.join(pluginsDir(root), 'fake-drive'))).sort(),
    ['.write-lock.sqlite', '1.0.0', 'current.json']);
  assert.equal(registry.has('fake-drive'), true);
  assert.equal(registry.externalRegistration('fake-drive').version, '1.0.0');
});

test('one failed declaration entry never reverts another entry that succeeded', async t => {
  const root = await tempRoot(t);
  const registry = newRegistry();
  const good = fixturePackage({ id: 'aaa-drive' });
  const bad = fixturePackage({ id: 'zzz-drive' });
  const declaration = {
    generation: hexGeneration('3'),
    items: [
      declarationItem(good),
      declarationItem(bad, {
        manifestSha256: 'f'.repeat(64),
        packageSha256: digest(good.bytes),
        packageSizeBytes: good.bytes.length,
      }),
    ],
  };
  const result = await syncAgentPlugins(baseOptions(root, declaration, {
    registry,
    verifyPackage: async (zip, options) => options.expectedId === 'aaa-drive'
      ? { manifest: good.manifest, entries: good.entries }
      : { manifest: bad.manifest, entries: bad.entries },
    fetchImpl: fetchReturning(good.bytes),
  }));
  assert.equal(result.ok, false);
  assert.deepEqual(result.results.map(item => [item.id, item.action]), [
    ['aaa-drive', '已安装'],
    ['zzz-drive', '失败'],
  ]);
  assert.equal(result.results[1].code, 'PLUGIN_SYNC_MANIFEST_SHA_MISMATCH');
  assert.equal(registry.has('aaa-drive'), true);
  assert.equal(registry.has('zzz-drive'), false);
  assert.equal((await readPointer(root, 'aaa-drive')).version, '1.0.0');
  await assertOnlyWriteLock(root, 'zzz-drive');
});

test('invalid declarations fail closed before any network or filesystem change', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const fetchImpl = forbiddenFetch();
  const invalid = [
    { items: [{ id: 'Bad_ID', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true }] },
    { items: [{ id: 'bad-drive', version: '1.0.0/..', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true }] },
    { items: [{ id: 'bad-drive', version: '1.0.0', manifestSha256: 'xyz', enabled: true, runtimeEnabled: true }] },
    { items: [{ id: 'bad-drive', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: 'true', runtimeEnabled: true }] },
    { items: [{ id: 'bad-drive', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: true }] },
    { items: [{ id: 'bad-drive', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true, distributable: 'yes' }] },
    { items: [{ id: 'bad-drive', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true, reason: 'UNKNOWN_REASON' }] },
    { items: [{ id: 'bad-drive', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true, packageSha256: 'nope' }] },
    { items: [
      { id: 'dup-drive', version: '1.0.0', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true },
      { id: 'dup-drive', version: '1.0.1', manifestSha256: pkg.manifestSha256, enabled: true, runtimeEnabled: true },
    ] },
    { items: 'not-an-array' },
    { generation: 'not-hex', items: [] },
  ];
  for (const declaration of invalid) {
    const result = await syncAgentPlugins(baseOptions(root, declaration, {
      registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl,
    }));
    assert.equal(result.ok, false);
    assert.equal(result.code, 'PLUGIN_SYNC_DECLARATION_INVALID');
    assert.deepEqual(result.results, []);
  }
  assert.equal(fetchImpl.calls.length, 0);
  assert.equal((await readdir(root)).length, 0);
});

test('cross-origin or out-of-prefix download paths are rejected without leaking the token', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const fetchImpl = forbiddenFetch();
  for (const downloadPath of [
    'https://evil.example/api/agent/v1/plugins/fake-drive/1.0.0/package',
    '/api/agent/v1/plugins/../../admin/secret',
    `/api/agent/v1/plugins/fake-drive/1.0.0/package?token=leak`,
    '/api/other/fake-drive/1.0.0/package',
    '/api/agent/v1/plugins/fake-drive/1.0.0/package',
  ]) {
    const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, { downloadPath }), {
      registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl,
    }));
    assert.equal(result.ok, false);
    assert.equal(result.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_URL_INVALID');
  }
  assert.equal(fetchImpl.calls.length, 0);
});

test('missing node identity is AUTH_REQUIRED and never sends a request', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const fetchImpl = forbiddenFetch();
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(pkg),
    fetchImpl,
    getToken: () => '',
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].code, 'AUTH_REQUIRED');
  assert.equal(result.results[0].retryable, false);
  assert.equal(fetchImpl.calls.length, 0);
});

test('default package verifier is wired fail-closed through verifyPluginPackageBytes', async t => {
  const serverModule = await import('../../server/src/services/plugin-packages.js');
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  if (typeof serverModule.verifyPluginPackageBytes === 'function') {
    // The shared export exists: prove the default wiring reaches it. The
    // fixture bytes are intentionally not a ZIP, so the shared validator must
    // reject them as PLUGIN_ZIP_INVALID before anything is written.
    const fetchImpl = fetchReturning(pkg.bytes);
    const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
      registry: newRegistry(), fetchImpl,
    }));
    assert.equal(result.ok, false);
    assert.equal(result.results[0].code, 'PLUGIN_ZIP_INVALID');
    assert.equal(fetchImpl.calls.length, 1);
    assert.deepEqual(await readdir(pluginsDir(root)), ['fake-drive']);
  await assertOnlyWriteLock(root, 'fake-drive');
    return;
  }
  const fetchImpl = forbiddenFetch();
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(), fetchImpl,
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_VALIDATOR_UNAVAILABLE');
  assert.equal(fetchImpl.calls.length, 0);
});

test('package digest/header and exact endpoint binding are enforced before install', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();

  const tampered = Buffer.from(pkg.bytes);
  tampered[0] ^= 0xff;
  const tamperedBytes = tampered;
  const digestMismatch = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(),
    verifyPackage: packageVerifier(pkg),
    fetchImpl: fetchReturning(tamperedBytes),
  }));
  assert.equal(digestMismatch.results[0].code, 'PLUGIN_SYNC_PACKAGE_SHA_MISMATCH');

  const headerMismatchFetch = async () => responseFor(pkg.bytes, {
    headers: { 'x-plugin-manifest-sha256': '0'.repeat(64) },
  });
  const headerMismatch = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl: headerMismatchFetch,
  }));
  assert.equal(headerMismatch.results[0].code, 'PLUGIN_SYNC_MANIFEST_SHA_MISMATCH');

  const wrongPath = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    downloadPath: `${canonicalPath(pkg)}x`,
  }), {
    registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl: forbiddenFetch(),
  }));
  assert.equal(wrongPath.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_URL_INVALID');
});

test('colon node ids stay encoded and match the node-scoped endpoint exactly', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const nodeId = 'edge:us-1';
  const encodedPath = `${PLUGIN_SYNC_DEFAULT_DOWNLOAD_PREFIX}edge%3Aus-1/${pkg.manifest.id}/${pkg.manifest.version}/package`;
  const fetchImpl = fetchReturning(pkg.bytes);
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, { downloadPath: encodedPath }), {
    registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl, nodeId,
  }));
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(fetchImpl.calls.length, 1);
  assert.equal(fetchImpl.calls[0].url, `${CONTROL_URL}${encodedPath}`);
  assert.equal(fetchImpl.calls[0].init.headers.authorization, `Bearer ${TOKEN}`);
});

test('missing downloadPath falls back to the canonical node-scoped endpoint', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const item = declarationItem(pkg);
  delete item.downloadPath;
  const fetchImpl = fetchReturning(pkg.bytes);
  const result = await syncAgentPlugins(baseOptions(root, { generation: hexGeneration('4'), items: [item] }, {
    registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl,
  }));
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(fetchImpl.calls[0].url, `${CONTROL_URL}${canonicalPath(pkg)}`);
});

test('non-distributable entries converge disable flags without installing or touching files', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const verifier = packageVerifier(pkg);
  const fetchImpl = forbiddenFetch();

  // Archive problem with the declared version: keep current version, no failure.
  const archive = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    distributable: false, reason: 'ARCHIVE_MISSING',
  }), { registry, verifyPackage: verifier, fetchImpl }));
  assert.equal(archive.ok, true, JSON.stringify(archive));
  assert.equal(archive.results[0].action, '已是最新');

  // RUNTIME_DISABLED must unload without deleting imported files.
  const invalidated = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    distributable: false, reason: 'RUNTIME_DISABLED', enabled: false, runtimeEnabled: false,
  }), { registry, verifyPackage: verifier, fetchImpl }));
  assert.equal(invalidated.ok, true, JSON.stringify(invalidated));
  assert.equal(invalidated.results[0].action, '已应用启停');
  assert.equal(invalidated.results[0].code, 'PLUGIN_SYNC_NOT_DISTRIBUTABLE');
  const pointer = await readPointer(root, 'fake-drive');
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false]);
  assert.equal(registry.has('fake-drive'), false);
  assert.equal(
    await readFile(path.join(pluginsDir(root), 'fake-drive', '1.0.0', 'agent/index.js'), 'utf8').then(Boolean),
    true,
  );

  // A newer declared version that cannot be distributed stays on the current one.
  const newer = fixturePackage({ version: '2.0.0' });
  const kept = await syncAgentPlugins(baseOptions(root, declarationFor(newer, {
    distributable: false, reason: 'ARCHIVE_MISSING', enabled: true, runtimeEnabled: true,
  }), { registry, verifyPackage: packageVerifier(newer), fetchImpl }));
  assert.equal(kept.ok, true, JSON.stringify(kept));
  assert.equal(kept.results[0].action, '已应用启停');
  assert.equal(kept.results[0].version, '1.0.0');
  assert.equal((await readPointer(root, 'fake-drive')).version, '1.0.0');
  assert.equal(fetchImpl.calls.length, 0);
  void verifier;
});

test('uninstalled non-distributable entry keeps previousVersion null', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    distributable: false, reason: 'RUNTIME_DISABLED', enabled: false, runtimeEnabled: false,
  }), {
    registry: newRegistry(), verifyPackage: packageVerifier(pkg), fetchImpl: forbiddenFetch(),
  }));
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.results[0].action, '未分发');
  assert.equal(result.results[0].version, '1.0.0');
  assert.equal(result.results[0].previousVersion, null, '未安装时不得虚构上一版本');
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_NOT_DISTRIBUTABLE');
  await assertOnlyWriteLock(root, 'fake-drive');
});

test('verifier signature-status disagreement is rejected', async t => {
  const root = await tempRoot(t);
  const pkg = fixturePackage();
  const verifier = async () => ({
    manifest: pkg.manifest,
    entries: pkg.entries,
    manifestSha256: pkg.manifestSha256,
    signatureStatus: 'SIGNED',
    signatureKeyId: 'other-key',
  });
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry: newRegistry(), verifyPackage: verifier, fetchImpl: fetchReturning(pkg.bytes),
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_SIGNATURE_STATUS_MISMATCH');
  assert.deepEqual(await readdir(pluginsDir(root)), ['fake-drive']);
  await assertOnlyWriteLock(root, 'fake-drive');
});

test('matching pointer digest with a missing version directory is reinstalled, not 已是最新', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const versionRoot = path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version);
  // Simulate a vanished version directory after current.json already accepted
  // the manifest digest (crash between rename and pointer fsync, disk loss,
  // manual cleanup).
  await rm(versionRoot, { recursive: true, force: true });

  const fetchImpl = fetchReturning(pkg.bytes);
  const verifier = packageVerifier(pkg);
  const repaired = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: verifier, fetchImpl,
  }));
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.notEqual(repaired.results[0].action, '已是最新');
  assert.equal(repaired.results[0].action, '已更新');
  assert.equal(fetchImpl.calls.length, 1, 'missing install must be re-downloaded');
  assert.equal(verifier.calls.length, 1);
  assert.match(await readFile(path.join(versionRoot, 'agent/index.js'), 'utf8'), /export function registerL2Plugin/);
  const pointer = await readPointer(root, pkg.manifest.id);
  assert.equal(pointer.version, pkg.manifest.version);
  assert.equal(pointer.manifestSha256, pkg.manifestSha256);
  assert.equal(pointer.enabled, true);
  assert.equal(registry.has(pkg.manifest.id), true);
});

test('a present version directory without manifest.json is reinstalled', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const versionRoot = path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version);
  await rm(path.join(versionRoot, 'manifest.json'));
  const fetchImpl = fetchReturning(pkg.bytes);
  const repaired = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: packageVerifier(pkg), fetchImpl,
  }));
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(repaired.results[0].action, '已更新');
  assert.equal(fetchImpl.calls.length, 1);
  const manifest = JSON.parse(await readFile(path.join(versionRoot, 'manifest.json'), 'utf8'));
  assert.equal(manifest.id, pkg.manifest.id);
  assert.equal((await readPointer(root, pkg.manifest.id)).manifestSha256, pkg.manifestSha256);
});

test('missing install plus changed flags reinstalls and converges the flags', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  await rm(path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version), { recursive: true, force: true });
  const fetchImpl = fetchReturning(pkg.bytes);
  const repaired = await syncAgentPlugins(baseOptions(root, declarationFor(pkg, {
    enabled: false, runtimeEnabled: false,
  }), {
    registry, verifyPackage: packageVerifier(pkg), fetchImpl,
  }));
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.notEqual(repaired.results[0].action, '已应用启停');
  assert.equal(repaired.results[0].action, '已更新');
  assert.equal(fetchImpl.calls.length, 1);
  const pointer = await readPointer(root, pkg.manifest.id);
  assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false]);
  assert.equal(registry.has(pkg.manifest.id), false);
  assert.equal(
    await readFile(path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version, 'agent/index.js'), 'utf8').then(Boolean),
    true,
    'flags must not be applied by deleting the install',
  );
});

test('failed repair of a missing version keeps the pointer byte-identical', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const pointerPath = path.join(pluginsDir(root), pkg.manifest.id, 'current.json');
  const pointerBefore = await readFile(pointerPath);
  await rm(path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version), { recursive: true, force: true });
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry,
    verifyPackage: packageVerifier(pkg),
    fetchImpl: fetchReturning(Buffer.from('gone'), { status: 404 }),
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].action, '失败');
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_FAILED');
  assert.deepEqual(await readFile(pointerPath), pointerBefore,
    'a failed repair attempt must preserve the previous pointer');
  await assert.rejects(readdir(path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version)));
  assert.equal(registry.has(pkg.manifest.id), true, 'failed repair keeps the previous runtime registration');
});

test('missing top-level payload file is reinstalled, not 已是最新', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const versionRoot = path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version);
  await rm(path.join(versionRoot, 'agent/package.json'));
  const fetchImpl = fetchReturning(pkg.bytes);
  const repaired = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: packageVerifier(pkg), fetchImpl,
  }));
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(repaired.results[0].action, '已更新');
  assert.equal(fetchImpl.calls.length, 1, 'missing payload must be re-downloaded');
  assert.equal((await lstat(path.join(versionRoot, 'agent/package.json'))).isFile(), true);
  assert.equal((await readdir(versionRoot)).some(name => name.startsWith('.stale-')), false);
});

test('missing nested payload file is reinstalled, not 已是最新', async t => {
  const pkg = fixturePackage({ extraFiles: { 'agent/nested/deep.js': 'export const deep = 1\n' } });
  const { root, registry } = await installFixture(t, { pkg });
  const versionRoot = path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version);
  const deepPath = path.join(versionRoot, 'agent/nested/deep.js');
  await rm(deepPath);
  const fetchImpl = fetchReturning(pkg.bytes);
  const repaired = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: packageVerifier(pkg), fetchImpl,
  }));
  assert.equal(repaired.ok, true, JSON.stringify(repaired));
  assert.equal(repaired.results[0].action, '已更新');
  assert.equal(fetchImpl.calls.length, 1);
  assert.equal((await lstat(deepPath)).isFile(), true);
  assert.equal((await lstat(deepPath)).isSymbolicLink(), false);
});

test('symlinked payload file or parent directory forces reinstall', async t => {
  const pkg = fixturePackage({ extraFiles: { 'agent/nested/deep.js': 'export const deep = 1\n' } });
  const { root, registry } = await installFixture(t, { pkg });
  const versionRoot = path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version);
  const deepPath = path.join(versionRoot, 'agent/nested/deep.js');

  // A payload file replaced by a symlink must not count as present.
  await rm(deepPath);
  await symlink(path.join(versionRoot, 'agent/package.json'), deepPath);
  const fileFetch = fetchReturning(pkg.bytes);
  const fileRepair = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: packageVerifier(pkg), fetchImpl: fileFetch,
  }));
  assert.equal(fileRepair.ok, true, JSON.stringify(fileRepair));
  assert.equal(fileRepair.results[0].action, '已更新');
  assert.equal(fileFetch.calls.length, 1);
  assert.equal((await lstat(deepPath)).isSymbolicLink(), false);
  assert.equal((await lstat(deepPath)).isFile(), true);

  // A symlinked parent directory must also force the atomic reinstall path.
  const external = path.join(root, 'external-payload');
  await mkdir(external, { recursive: true });
  await writeFile(path.join(external, 'deep.js'), 'export const deep = 1\n');
  const nestedPath = path.join(versionRoot, 'agent/nested');
  await rm(nestedPath, { recursive: true, force: true });
  await symlink(external, nestedPath);
  const nestedFetch = fetchReturning(pkg.bytes);
  const nestedRepair = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry, verifyPackage: packageVerifier(pkg), fetchImpl: nestedFetch,
  }));
  assert.equal(nestedRepair.ok, true, JSON.stringify(nestedRepair));
  assert.equal(nestedRepair.results[0].action, '已更新');
  assert.equal(nestedFetch.calls.length, 1);
  const nestedStat = await lstat(nestedPath);
  assert.equal(nestedStat.isSymbolicLink(), false);
  assert.equal(nestedStat.isDirectory(), true);
  assert.equal((await lstat(path.join(nestedPath, 'deep.js'))).isSymbolicLink(), false);
});

test('failed repair of a missing payload file keeps the pointer byte-identical', async t => {
  const pkg = fixturePackage();
  const { root, registry } = await installFixture(t, { pkg });
  const versionRoot = path.join(pluginsDir(root), pkg.manifest.id, pkg.manifest.version);
  const pointerPath = path.join(pluginsDir(root), pkg.manifest.id, 'current.json');
  const pointerBefore = await readFile(pointerPath);
  await rm(path.join(versionRoot, 'agent/package.json'));
  const result = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
    registry,
    verifyPackage: packageVerifier(pkg),
    fetchImpl: fetchReturning(Buffer.from('gone'), { status: 404 }),
  }));
  assert.equal(result.ok, false);
  assert.equal(result.results[0].action, '失败');
  assert.equal(result.results[0].code, 'PLUGIN_SYNC_DOWNLOAD_FAILED');
  assert.deepEqual(await readFile(pointerPath), pointerBefore,
    'a failed payload repair must preserve the previous pointer');
  assert.equal(await lstat(path.join(versionRoot, 'agent/package.json')).then(() => true, () => false), false);
  assert.equal(registry.has(pkg.manifest.id), true, 'failed repair keeps the previous runtime registration');
});

test('锁释放异常归一到当前条目失败并继续其他条目，不整轮报错', { timeout: 10000 }, async t => {
  const root = await tempRoot(t);
  const registry = newRegistry();
  const first = fixturePackage({ id: 'aaa-release' });
  const second = fixturePackage({ id: 'zzz-release' });
  for (const pkg of [first, second]) {
    const installed = await syncAgentPlugins(baseOptions(root, declarationFor(pkg), {
      registry, verifyPackage: packageVerifier(pkg), fetchImpl: fetchReturning(pkg.bytes),
    }));
    assert.equal(installed.ok, true, JSON.stringify(installed));
  }
  const releaseError = Object.assign(new Error('release failed'), { code: 'PLUGIN_WRITE_LOCK_UNAVAILABLE' });
  const result = await syncAgentPlugins(baseOptions(root, {
    generation: hexGeneration('release-fail'),
    items: [
      declarationItem(first, { enabled: false, runtimeEnabled: false }),
      declarationItem(second, { enabled: false, runtimeEnabled: false }),
    ],
  }, {
    registry,
    verifyPackage: async () => { throw new Error('verify must not be called for a flag-only sync'); },
    fetchImpl: forbiddenFetch(),
    acquireWriteLock: async () => async () => { throw releaseError; },
  }));
  assert.equal(result.ok, false);
  assert.notEqual(result.code, 'PLUGIN_SYNC_INTERNAL_ERROR', '释放异常不得升级为整轮内部错误');
  assert.equal(result.results.length, 2, '每个声明条目恰好一个结果，不得出现重复成功');
  assert.deepEqual(result.results.map(item => item.id).sort(), [first.manifest.id, second.manifest.id].sort());
  for (const item of result.results) {
    assert.equal(item.action, '失败');
    assert.equal(item.code, 'PLUGIN_WRITE_LOCK_UNAVAILABLE');
    assert.equal(item.retryable, false);
  }
  // The real flag transaction did commit; only the release failed and is
  // reported instead of a faked success.
  for (const pkg of [first, second]) {
    const pointer = await readPointer(root, pkg.manifest.id);
    assert.deepEqual([pointer.enabled, pointer.runtimeEnabled], [false, false]);
  }
  assert.equal(registry.has(first.manifest.id), false);
  assert.equal(registry.has(second.manifest.id), false);
});
