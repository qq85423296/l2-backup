import test from 'node:test';
import assert from 'node:assert/strict';
import { CloudDrivePluginRegistry } from '../src/plugins/registry.js';
import {
  DISPATCHER_OPERATIONS,
  PROVIDER_CAPABILITIES,
  dispatchProviderOperation,
  providerSupports,
  requireProviderCapability,
  supportsProviderCapability,
} from '../src/provider-capabilities.js';

function demoProvider() {
  return {
    id: 'demo-drive',
    type: 'stateful-demo',
    capabilities: { accountBrowse: true, manualUpload: true, accountAuth: true },
    calls: [],
    browseDirectory(input, options) { this.calls.push(['browse', input, options]); return { entries: [input.path] }; },
    prepareManualUpload(input, options) { this.calls.push(['prepare', input, options]); return { path: input.path }; },
    accountStatus: async () => ({ authorized: true, status: 'READY' }),
    useAccount: async () => ({}),
  };
}

function verifiedRegistry(providerFactory = demoProvider, capabilities = { accountBrowse: true, manualUpload: true }) {
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  registry.installExternal('demo-drive', {
    version: '1.0.0',
    statefulFactory: async () => providerFactory(),
    capabilities,
  });
  return registry;
}

test('provider capability requires explicit declaration and matching operation', () => {
  const provider = { capabilities: { accountBrowse: true }, useAccount() {} };
  assert.equal(PROVIDER_CAPABILITIES.ACCOUNT_BROWSE, 'accountBrowse');
  assert.equal(supportsProviderCapability(provider, 'accountBrowse', 'useAccount'), true);
  assert.equal(supportsProviderCapability(provider, 'accountBrowse', 'missing'), false);
  assert.equal(supportsProviderCapability({ type: 'vendor', useAccount() {} }, 'accountBrowse', 'useAccount'), false);
  assert.equal(supportsProviderCapability({ capabilities: { accountBrowse: false }, useAccount() {} }, 'accountBrowse', 'useAccount'), false);
  assert.equal(requireProviderCapability(provider, 'accountBrowse', 'useAccount'), provider);
  assert.throws(() => requireProviderCapability(provider, 'recoveryDownload', 'downloadBackupArtifact'), { code: 'CAPABILITY_UNAVAILABLE' });
});

test('interactive capabilities are explicit and default to false', () => {
  const provider = { capabilities: { manualUpload: true } };
  for (const [key, capability] of Object.entries(PROVIDER_CAPABILITIES)) {
    assert.equal(supportsProviderCapability(provider, capability), key === 'MANUAL_UPLOAD');
  }
  assert.equal(supportsProviderCapability({ capabilities: {} }, 'preview'), false);
  assert.equal(supportsProviderCapability({}, 'remoteDelete'), false);
});

test('dispatchProviderOperation routes neutral operations and forwards generic runtime options', async () => {
  const provider = demoProvider();
  const registry = verifiedRegistry(() => provider);
  const abort = new AbortController().signal;
  const now = () => 42;
  const credential = { account: 'vault-account', token: 'opaque' };

  const browsed = await dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, {
    registry, provider, credential, abort, now,
  });
  assert.deepEqual(browsed, { entries: ['/'] });
  const uploaded = await dispatchProviderOperation('demo-drive', 'upload.prepare', { path: '/f' }, {
    registry, provider, credential, abort, now,
  });
  assert.deepEqual(uploaded, { path: '/f' });

  // 回归：通用 options 必须作为第二个参数转发，而不是被丢弃。
  assert.deepEqual(provider.calls, [
    ['browse', { path: '/' }, { credential, abort, now }],
    ['prepare', { path: '/f' }, { credential, abort, now }],
  ]);

  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'upload.complete', { path: '/f' }, { registry, provider }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'not.an.operation', {}, { registry, provider }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('Bad_Id', 'storage.browse', {}, { registry, provider }),
    { code: 'INVALID_CONFIG' },
  );
});

test('dispatchProviderOperation serves authorization begin/poll from the runtime object', async () => {
  const sessions = [];
  const authorization = {
    async begin(input, options) { sessions.push(['begin', input, options]); return { session: 's1' }; },
    async poll(input, options) { sessions.push(['poll', input, options]); return { status: 'SUCCEEDED' }; },
  };
  // 真实签名清单形状：authMode 字符串元数据 + accountAuth 布尔显式声明。
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  registry.installExternal('demo-drive', {
    version: '1.0.0',
    directModule: {
      createDirectAuth: () => authorization,
      createDirectProvider: () => { throw new Error('not used'); },
    },
    capabilities: { authMode: 'official-direct', accountAuth: true },
  });
  assert.equal(registry.hasDirectAuthorization('demo-drive'), true);
  assert.equal(providerSupports('demo-drive', 'accountAuth', { registry }), true);

  const begun = await dispatchProviderOperation('demo-drive', 'auth.begin', { authId: 'a1' }, { registry, authorization });
  assert.deepEqual(begun, { session: 's1' });
  const polled = await dispatchProviderOperation('demo-drive', 'auth.poll', { session: 's1' }, { registry, authorization });
  assert.deepEqual(polled, { status: 'SUCCEEDED' });
  assert.deepEqual(sessions, [
    ['begin', { authId: 'a1' }, {}],
    ['poll', { session: 's1' }, {}],
  ]);

  // 回归：仅提供直接授权运行时、metadata 未显式声明 accountAuth 必须 fail closed。
  const noCapability = new CloudDrivePluginRegistry({ includeBuiltins: false });
  noCapability.installExternal('demo-drive', {
    version: '1.0.0',
    directModule: { createDirectAuth: () => authorization },
    capabilities: { authMode: 'official-direct' },
  });
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'auth.begin', {}, { registry: noCapability, authorization }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
  const empty = new CloudDrivePluginRegistry({ includeBuiltins: false });
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'auth.begin', {}, { registry: empty, authorization }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'auth.begin', {}, { registry }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
});

test('registry separates legacy authMode metadata from boolean manifest capabilities', () => {
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  // 真实签名清单形状：authMode 字符串 + 部分能力缺失（缺省一律 false）。
  registry.installExternal('demo-drive', {
    version: '1.0.0',
    statefulFactory: async () => ({ id: 'demo-drive', type: 'demo', capabilities: {} }),
    capabilities: { authMode: 'official-direct', manualUpload: true },
  });
  const registration = registry.externalRegistration('demo-drive');
  assert.equal(registration.authMode, 'official-direct');             // legacy 元数据保留
  assert.deepEqual(registration.capabilities, { manualUpload: true }); // 布尔能力面与元数据分离
  assert.equal(providerSupports('demo-drive', 'manualUpload', { registry }), true);
  assert.equal(providerSupports('demo-drive', 'accountAuth', { registry }), false); // 缺失不默认 true
  assert.equal(providerSupports('demo-drive', 'accountBrowse', { registry }), false);

  // 完整清单形状：authMode + 全部布尔能力 + 未知布尔能力可共存。
  registry.installExternal('full-drive', {
    version: '1.0.0',
    statefulFactory: async () => ({ id: 'full-drive', type: 'demo', capabilities: {} }),
    capabilities: {
      authMode: 'local-app',
      accountBrowse: true, accountAuth: true, recoveryDownload: true,
      backupDraft: true, targetNamespace: true, manualUpload: true,
      plaintextBackup: true, preview: false, folder: false, quota: false,
      recycle: false, downloadUrl: false, remoteDelete: false,
      runtimeAuthorized: false, physicalDelete: true,
    },
  });
  const full = registry.externalRegistration('full-drive');
  assert.equal(full.authMode, 'local-app');
  assert.equal(full.capabilities.runtimeAuthorized, false);
  assert.equal(full.capabilities.physicalDelete, true);
  assert.equal(providerSupports('full-drive', 'accountAuth', { registry }), true);
  assert.equal(providerSupports('full-drive', 'recoveryDownload', { registry }), true);
  assert.equal(providerSupports('full-drive', 'preview', { registry }), false);

  // 未知非布尔元数据 fail closed；非法 authMode 与非布尔能力同样拒绝。
  assert.throws(() => registry.installExternal('bad-meta', {
    version: '1.0.0',
    statefulFactory: async () => ({}),
    capabilities: { accountBrowse: true, extraProfile: 'legacy-string' },
  }), { code: 'INVALID_CONFIG' });
  assert.throws(() => registry.installExternal('bad-mode', {
    version: '1.0.0',
    statefulFactory: async () => ({}),
    capabilities: { authMode: 'Not Valid' },
  }), { code: 'INVALID_CONFIG' });
  assert.throws(() => registry.installExternal('non-bool', {
    version: '1.0.0',
    statefulFactory: async () => ({}),
    capabilities: { accountBrowse: 'yes' },
  }), { code: 'INVALID_CONFIG' });
  assert.throws(() => registry.installExternal('accessor-meta', {
    version: '1.0.0',
    statefulFactory: async () => ({}),
    capabilities: (() => {
      const record = {};
      Object.defineProperty(record, 'accountBrowse', { enumerable: true, get: () => true });
      return record;
    })(),
  }), { code: 'INVALID_CONFIG' });

  // 未提供 capabilities 的安装得到空布尔面：一切能力 false，不隐式授予。
  registry.installExternal('bare-drive', {
    version: '1.0.0',
    statefulFactory: async () => ({ id: 'bare-drive', type: 'demo', capabilities: {} }),
  });
  const bare = registry.externalRegistration('bare-drive');
  assert.deepEqual(bare.capabilities, {});
  assert.equal(bare.authMode, undefined);
  assert.equal(providerSupports('bare-drive', 'accountAuth', { registry }), false);
});

test('operation names never contain vendor brands', () => {
  // 通过拼接构造检测词，避免测试夹具本身携带任何供应商标识。
  const brandWords = ['cm' + 'cloud', 'cloud' + '189', 'ali' + 'pan', 'pan' + '123', 'wo' + 'pan',
    'qu' + 'ark', 'pan' + '115', 'uc' + 'pan', 'lan' + 'zou', 'bai' + 'du', 'yun' + '139',
    '移动' + '云盘', '和彩' + '云'].map((word) => new RegExp(word, 'i'));
  for (const [operation, spec] of Object.entries(DISPATCHER_OPERATIONS)) {
    assert.equal(brandWords.some((re) => re.test(operation)), false, `operation 名单出现品牌: ${operation}`);
    assert.equal(brandWords.some((re) => re.test(spec.capability)), false, `能力名出现品牌: ${spec.capability}`);
    assert.equal(brandWords.some((re) => re.test(spec.method)), false, `方法名出现品牌: ${spec.method}`);
  }
});

test('providerSupports reads only verified registry metadata and rejects injected fake metadata', () => {
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  registry.installExternal('demo-drive', {
    version: '1.0.0',
    statefulFactory: async () => ({ id: 'demo-drive', type: 'demo', capabilities: {} }),
    capabilities: { accountBrowse: true, manualUpload: false },
  });
  assert.equal(registry.externalRegistration('demo-drive').source, 'external');
  assert.equal(providerSupports('demo-drive', 'accountBrowse', { registry }), true);
  assert.equal(providerSupports('demo-drive', 'manualUpload', { registry }), false);
  assert.equal(providerSupports('demo-drive', 'recoveryDownload', { registry }), false);
  assert.equal(providerSupports('missing-drive', 'accountBrowse', { registry }), false);
  assert.equal(providerSupports('demo-drive', 'accountBrowse', {}), false);

  // 回归：伪 installed 元数据不得绕过注册表；未验证注册一律 false。
  assert.equal(providerSupports('demo-drive', 'accountBrowse', {
    installed: { capabilities: { accountBrowse: true } },
  }), false);
  const localRegistry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  localRegistry.register('demo-drive', () => ({}));
  assert.equal(localRegistry.externalRegistration('demo-drive').source, 'local');
  assert.equal(providerSupports('demo-drive', 'accountBrowse', { registry: localRegistry }), false);

  // 无效能力声明必须被注册表拒绝，保证 metadata 只能是显式布尔。
  assert.throws(() => registry.installExternal('bad-meta', {
    version: '1.0.0',
    statefulFactory: async () => ({ id: 'bad-meta', type: 'demo', capabilities: {} }),
    capabilities: { accountBrowse: 'yes' },
  }), { code: 'INVALID_CONFIG' });
});

test('dispatch works against an actually installed verified registry instance', async () => {
  const seen = [];
  const provider = {
    id: 'demo-drive',
    type: 'stateful-demo',
    capabilities: { accountBrowse: true },
    browseDirectory(input, options) { seen.push([input, options]); return { entries: [input.path] }; },
    accountStatus: async () => ({ authorized: true, status: 'READY' }),
    useAccount: async () => ({}),
  };
  const registry = new CloudDrivePluginRegistry({ includeBuiltins: false });
  registry.installExternal('demo-drive', {
    version: '1.0.0',
    statefulFactory: async () => provider,
    capabilities: { accountBrowse: true },
  });
  assert.equal(registry.has('demo-drive'), true);
  assert.equal(registry.hasDirectProvider('demo-drive'), true);
  assert.equal(providerSupports('demo-drive', 'accountBrowse', { registry }), true);

  const opened = await registry.openDirectProvider('demo-drive', {});
  const result = await dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/x' }, { registry, provider: opened });
  assert.deepEqual(result, { entries: ['/x'] });
  assert.deepEqual(seen, [[{ path: '/x' }, {}]]);
});

test('dispatch rejects a provider instance that does not match pluginId', async () => {
  const provider = demoProvider();
  const registry = verifiedRegistry(() => provider);

  // 回归：已注册 demo-drive，但传入另一个插件实例（id 不一致）必须拒绝。
  const impostor = { ...demoProvider(), id: 'other-drive', type: 'stateful-demo' };
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { registry, provider: impostor }),
    { code: 'PROVIDER_MISMATCH' },
  );
  // 无 id/type 的实例同样拒绝。
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { registry, provider: { capabilities: {} } }),
    { code: 'PROVIDER_MISMATCH' },
  );
  // 插件未在注册表验签安装时拒绝。
  const stranger = demoProvider();
  await assert.rejects(
    () => dispatchProviderOperation('stranger-drive', 'storage.browse', { path: '/' }, { registry, provider: stranger }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
  // 缺少注册表/实例时拒绝。
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { provider }),
    { code: 'INVALID_CONFIG' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { registry }),
    { code: 'CAPABILITY_UNAVAILABLE' },
  );
});

test('dispatch rejects non-JSON or unbounded input', async () => {
  const provider = demoProvider();
  const registry = verifiedRegistry(() => provider);
  const dispatch = (input) =>
    dispatchProviderOperation('demo-drive', 'storage.browse', input, { registry, provider });

  await assert.rejects(() => dispatch({ path: '/', helper: () => {} }), { code: 'INVALID_COMMAND' });
  await assert.rejects(() => dispatch({ path: '/', mark: Symbol('x') }), { code: 'INVALID_COMMAND' });
  // JSON 传输会产生自有 __proto__ 键（非字面量原型设置）；必须拒绝。
  await assert.rejects(() => dispatch(JSON.parse('{"path":"/","__proto__":1}')), { code: 'INVALID_COMMAND' });
  await assert.rejects(() => dispatch(JSON.parse('{"path":"/","constructor":{"name":"x"}}')), { code: 'INVALID_COMMAND' });
  await assert.rejects(() => dispatch({ path: '/', deep: Number.NaN }), { code: 'INVALID_COMMAND' });
  await assert.rejects(() => dispatch([, ,]), { code: 'INVALID_COMMAND' }); // eslint-disable-line no-sparse-arrays
  const accessor = {};
  Object.defineProperty(accessor, 'path', { enumerable: true, get: () => '/' });
  await assert.rejects(() => dispatch(accessor), { code: 'INVALID_COMMAND' });
  let deep = {};
  for (let index = 0; index < 40; index += 1) deep = { child: deep };
  await assert.rejects(() => dispatch({ path: '/', deep }), { code: 'INVALID_COMMAND' });

  // 合法 JSON 边界：嵌套普通对象可以通过。
  const nested = await dispatch({ path: '/', meta: { cursor: null, flags: [true, 0, 'x'] } });
  assert.deepEqual(nested, { entries: ['/'] });
});

test('dispatch rejects non-generic or malformed options without forwarding them', async () => {
  const provider = demoProvider();
  const registry = verifiedRegistry(() => provider);
  const base = { registry, provider };

  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { ...base, spoolDir: '/data' }),
    { code: 'INVALID_CONFIG' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { ...base, abort: 'not-a-signal' }),
    { code: 'INVALID_CONFIG' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { ...base, credential: 'raw-token' }),
    { code: 'INVALID_CONFIG' },
  );
  await assert.rejects(
    () => dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, { ...base, now: 'not-a-function' }),
    { code: 'INVALID_CONFIG' },
  );

  // AbortSignal 传递回归：有效 signal 必须转发并允许中止语义由插件处理。
  const controller = new AbortController();
  await dispatchProviderOperation('demo-drive', 'storage.browse', { path: '/' }, {
    ...base, abort: controller.signal, fetchImpl: async () => {}, transport: async () => {},
  });
  assert.deepEqual(provider.calls.at(-1)[2], {
    abort: controller.signal, fetchImpl: provider.calls.at(-1)[2].fetchImpl, transport: provider.calls.at(-1)[2].transport,
  });
  assert.equal(typeof provider.calls.at(-1)[2].fetchImpl, 'function');
});
