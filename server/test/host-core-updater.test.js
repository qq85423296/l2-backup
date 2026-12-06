import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { buildCoreUpdate } from '../../scripts/build-core-update.mjs'
import { applyHostCoreUpdate, dockerComposeAdapter } from '../../scripts/host-core-updater.mjs'
import { currentNodeArch } from '../src/services/updates.js'

function write(root, relative, content) {
  const filename = path.join(root, relative)
  fs.mkdirSync(path.dirname(filename), { recursive: true })
  fs.writeFileSync(filename, content)
}

function treeDigest(root) {
  const files = []
  function walk(directory, relative = '') {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const name = relative ? `${relative}/${entry.name}` : entry.name
      const absolute = path.join(directory, entry.name)
      if (entry.isDirectory()) walk(absolute, name)
      else files.push([name, createHash('sha256').update(fs.readFileSync(absolute)).digest('hex')])
    }
  }
  walk(root)
  return JSON.stringify(files.sort())
}

class FakeContainer {
  constructor(databasePath, failTarget) {
    this.databasePath = databasePath
    this.failTarget = failTarget
    this.image = 'sha256:old-image'
    this.version = '0.1.0'
    this.running = true
    this.history = []
  }
  async current() { return { image: this.image, version: this.version } }
  async tagRollback(image, rollback) { this.history.push(['保留旧镜像', image, rollback]) }
  async build({ context, image }) {
    this.history.push(['构建镜像', image])
    assert.equal(fs.existsSync(path.join(context, 'Dockerfile.host-update')), true)
    assert.equal(fs.existsSync(path.join(context, 'data')), false)
    assert.equal(fs.existsSync(path.join(context, 'plugins')), false)
  }
  async start(image) {
    this.image = image
    this.version = image.includes(':0.2.0') ? '0.2.0' : '0.1.0'
    this.running = true
    this.history.push(['启动', image])
    if (this.version === '0.2.0') {
      const db = new DatabaseSync(this.databasePath)
      if (!db.prepare('PRAGMA table_info(state)').all().some(column => column.name === 'target_change')) db.exec('ALTER TABLE state ADD COLUMN target_change TEXT')
      db.close()
    }
    if (this.failTarget === 'throw' && this.version === '0.2.0') throw Object.assign(new Error('partial recreate'), { code: 'HOST_RECREATE_FAILED' })
  }
  async stop() { this.running = false; this.history.push(['停止']) }
  async waitForHealth(version) {
    return this.running && this.version === version && !(this.failTarget && version === '0.2.0')
  }
}

async function fixture(t, failTarget) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'host-core-updater-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const sourceRoot = path.join(directory, 'source')
  write(sourceRoot, 'package.json', JSON.stringify({ name: 'l2-backup', version: '0.2.0', type: 'module' }))
  write(sourceRoot, 'server/src/services/updates.js', '// updates\n')
  write(sourceRoot, 'scripts/apply-core-update.mjs', '// updater\n')
  write(sourceRoot, 'agent/src/plugins/framework.js', '// framework\n')
  write(sourceRoot, 'public/index.html', '<title>host update</title>\n')
  const database = path.join(directory, 'control', 'control.db')
  write(directory, 'control/control.db', '')
  const db = new DatabaseSync(database)
  db.exec("CREATE TABLE state(id TEXT PRIMARY KEY,value TEXT NOT NULL);INSERT INTO state VALUES('account','credential')")
  db.close()
  const pluginsDir = path.join(directory, 'plugins')
  const pluginArchiveDir = path.join(directory, 'plugin-archives')
  fs.mkdirSync(pluginArchiveDir, { recursive: true })
  write(pluginArchiveDir, 'fixture/1.0.0.zip', 'PK\u0005\u0006generic-original-archive\n')
  write(pluginsDir, 'fixture/1.0.0/agent/index.js', 'export function createDirectProvider(){return {}}\n')
  write(pluginsDir, 'fixture/1.0.0/server/provider.json', JSON.stringify({ id: 'fixture', version: '1.0.0', authMode: 'official-direct' }))
  const files = Object.fromEntries(['agent/index.js', 'server/provider.json'].map(name => [name, createHash('sha256').update(fs.readFileSync(path.join(pluginsDir, 'fixture/1.0.0', name))).digest('hex')]))
  write(pluginsDir, 'fixture/1.0.0/manifest.json', JSON.stringify({
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1, id: 'fixture', version: '1.0.0', name: 'fixture',
    entry: 'agent/index.js', signature: 'local-unsigned', compatibility: { core: '>=0.1.0 <0.3.0', providerApi: 1 }, files,
  }))
  write(pluginsDir, 'fixture/current.json', JSON.stringify({
    id: 'fixture', version: '1.0.0', enabled: true, runtimeEnabled: true,
    installedAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  }))
  // 主程序升级/回滚必须保留多个彼此独立插件及各自启停状态。
  const secondId = 'fixture-two'
  const secondRoot = path.join(pluginsDir, secondId, '2.1.0')
  write(pluginsDir, `${secondId}/2.1.0/agent/index.js`, `export const provider={id:'${secondId}',version:'2.1.0'}\n`)
  write(pluginsDir, `${secondId}/2.1.0/server/provider.json`, JSON.stringify({ id: secondId, version: '2.1.0', authMode: 'local-app' }))
  const secondFiles = Object.fromEntries(['agent/index.js', 'server/provider.json'].map(name => [
    name, createHash('sha256').update(fs.readFileSync(path.join(secondRoot, name))).digest('hex'),
  ]))
  write(pluginsDir, `${secondId}/2.1.0/manifest.json`, JSON.stringify({
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1, id: secondId, version: '2.1.0', name: secondId,
    entry: 'agent/index.js', signature: 'local-unsigned', compatibility: { core: '>=0.1.0 <0.3.0', providerApi: 1 }, files: secondFiles,
  }))
  write(pluginsDir, `${secondId}/current.json`, JSON.stringify({
    id: secondId, version: '2.1.0', enabled: false, runtimeEnabled: false,
    installedAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  }))
  const { privateKey } = generateKeyPairSync('ed25519')
  const keyPath = path.join(directory, 'key.pem')
  fs.writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
  const built = await buildCoreUpdate({
    coreRoot: sourceRoot, output: path.join(directory, 'artifacts'), privateKey: keyPath,
    keyId: 'host-test', frontendBuild: false, downloadUrl: 'http://127.0.0.1:37000/core.tar.gz',
  })
  const id = 'host-update-00000000000001'
  const stage = path.join(directory, 'updates', 'staging', id)
  fs.mkdirSync(stage, { recursive: true })
  const archive = path.join(stage, 'package.tar.gz')
  fs.copyFileSync(built.packagePath, archive)
  const requestPath = path.join(stage, 'request.json')
  fs.writeFileSync(requestPath, JSON.stringify({
    format: 'l2-backup-container-update/1', id, coreRoot: '/app', workDir: '/data/control/updates',
    archivePath: '/data/control/updates/staging/host-update/package.tar.gz', statusPath: '/data/control/updates/status.json',
    release: JSON.parse(fs.readFileSync(built.releasePath, 'utf8')), previousVersion: '0.1.0', currentArch: currentNodeArch(),
    pluginDir: '/data/plugins', pluginArchiveDir: '/data/plugin-archives', databasePath: '/data/control/control.db',
  }))
  return {
    directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey: built.publicKeyPem,
    container: new FakeContainer(database, failTarget),
  }
}

for (const failTarget of [false, true]) {
  test(`host orchestration ${failTarget ? 'restores database plugins and old image' : 'starts a verified healthy image'}`, async t => {
    const { directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey, container } = await fixture(t, failTarget)
    const pluginsBefore = treeDigest(pluginsDir)
    const archivesBefore = treeDigest(pluginArchiveDir)
    const originalZipBefore = fs.readFileSync(path.join(pluginArchiveDir, 'fixture', '1.0.0.zip'))
    const result = await applyHostCoreUpdate(requestPath, {
      container, publicKey, database, pluginsDir, pluginArchiveDir, pluginTrustedKeys: path.join(directory, 'missing.json'),
      imageRepository: 'localhost/l2-backup',
    })
    if (failTarget) {
      assert.equal(result.state, 'ROLLED_BACK', JSON.stringify(result.error))
      assert.equal(container.version, '0.1.0')
      const db = new DatabaseSync(database, { readOnly: true })
      assert.equal(db.prepare('PRAGMA table_info(state)').all().some(column => column.name === 'target_change'), false)
      assert.equal(db.prepare("SELECT value FROM state WHERE id='account'").get().value, 'credential')
      db.close()
    } else {
      assert.equal(result.state, 'SUCCEEDED', JSON.stringify(result.error))
      assert.equal(container.version, '0.2.0')
      const db = new DatabaseSync(database, { readOnly: true })
      assert.equal(db.prepare('PRAGMA table_info(state)').all().some(column => column.name === 'target_change'), true)
      assert.equal(db.prepare("SELECT value FROM state WHERE id='account'").get().value, 'credential')
      db.close()
    }
    assert.equal(treeDigest(pluginsDir), pluginsBefore)
    assert.equal(treeDigest(pluginArchiveDir), archivesBefore)
    assert.deepEqual(fs.readFileSync(path.join(pluginArchiveDir, 'fixture', '1.0.0.zip')), originalZipBefore)
    const archivedBackup = path.join(directory, 'updates', 'backups', requestPath.split(path.sep).at(-2), 'plugin-archives', 'fixture', '1.0.0.zip')
    assert.deepEqual(fs.readFileSync(archivedBackup), originalZipBefore)
    const secondCurrent = JSON.parse(fs.readFileSync(path.join(pluginsDir, 'fixture-two', 'current.json'), 'utf8'))
    assert.equal(secondCurrent.version, '2.1.0')
    assert.equal(secondCurrent.enabled, false)
    assert.equal(secondCurrent.runtimeEnabled, false)
    const status = JSON.parse(fs.readFileSync(path.join(directory, 'updates', 'status.json'), 'utf8'))
    assert.equal(status.state, failTarget ? 'ROLLED_BACK' : 'SUCCEEDED')
    assert.equal(status.hostOrchestration, true)
    assert.equal(container.history.some(item => item[0] === '保留旧镜像'), true)
  })
}

test('host rejects a same-version signed downgrade before backup or build', async t => {
  const { directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey, container } = await fixture(t, false)
  container.version = '0.2.0'
  const request = JSON.parse(fs.readFileSync(requestPath, 'utf8'))
  request.previousVersion = '0.2.0'
  fs.writeFileSync(requestPath, JSON.stringify(request))
  const result = await applyHostCoreUpdate(requestPath, {
    container, publicKey, database, pluginsDir, pluginArchiveDir, pluginTrustedKeys: path.join(directory, 'missing.json'),
    imageRepository: 'localhost/l2-backup',
  })
  assert.equal(result.state, 'FAILED')
  assert.equal(result.error.code, 'UPDATE_NOT_NEWER')
  assert.equal(container.history.some(item => item[0] === '构建镜像'), false)
  assert.equal(fs.existsSync(path.join(directory, 'updates', 'backups')), false)
})

test('host rejects overlapping persistent roots before locking, backup or container changes', async t => {
  const { directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey, container } = await fixture(t, false)
  const scenarios = [
    { pluginsDir, pluginArchiveDir: pluginsDir },
    { pluginsDir, pluginArchiveDir: path.join(pluginsDir, 'archives') },
    { pluginsDir: path.dirname(pluginsDir), pluginArchiveDir },
    { pluginsDir, pluginArchiveDir: path.dirname(database) },
    { pluginsDir, pluginArchiveDir: path.join(directory, 'updates') },
    { pluginsDir, pluginArchiveDir: directory },
  ]
  for (const paths of scenarios) {
    await assert.rejects(applyHostCoreUpdate(requestPath, {
      container, publicKey, database, ...paths,
      pluginTrustedKeys: path.join(directory, 'missing.json'), imageRepository: 'localhost/l2-backup',
    }), error => error.code === 'UPDATE_PATH_OVERLAP')
  }
  assert.equal(container.history.length, 0)
  assert.equal(fs.existsSync(path.join(directory, 'updates', '.host-updater.lock')), false)
  assert.equal(fs.existsSync(path.join(directory, 'updates', 'backups')), false)
})

test('host rejects a symlink alias that makes plugin and archive roots identical before any write', async t => {
  const { directory, database, requestPath, publicKey, container } = await fixture(t, false)
  const realRoot = path.join(directory, 'real')
  const shared = path.join(realRoot, 'shared')
  const aliasRoot = path.join(directory, 'alias')
  fs.mkdirSync(shared, { recursive: true })
  fs.symlinkSync(realRoot, aliasRoot, 'dir')
  await assert.rejects(applyHostCoreUpdate(requestPath, {
    container, publicKey, database,
    pluginsDir: shared, pluginArchiveDir: path.join(aliasRoot, 'shared'),
    pluginTrustedKeys: path.join(directory, 'missing.json'), imageRepository: 'localhost/l2-backup',
  }), error => error.code === 'UPDATE_PATH_OVERLAP')
  assert.equal(container.history.length, 0, '别名重叠必须在任何容器操作前拒绝')
  assert.equal(fs.existsSync(path.join(directory, 'updates', '.host-updater.lock')), false)
  assert.equal(fs.existsSync(path.join(directory, 'updates', 'backups')), false)
  assert.equal(fs.existsSync(path.join(directory, 'updates', 'staging', 'host-update-00000000000001', 'image-context')), false)
})

test('host canonicalizes database and update-work aliases before persistent containment checks', async t => {
  const { directory, database, pluginsDir, requestPath, publicKey, container } = await fixture(t, false)
  const controlAlias = path.join(directory, 'control-alias')
  fs.symlinkSync(path.dirname(database), controlAlias, 'dir')
  await assert.rejects(applyHostCoreUpdate(requestPath, {
    container, publicKey, database, pluginsDir, pluginArchiveDir: controlAlias,
    pluginTrustedKeys: path.join(directory, 'missing.json'), imageRepository: 'localhost/l2-backup',
  }), error => error.code === 'UPDATE_PATH_OVERLAP')

  const updates = path.join(directory, 'updates')
  const updatesAlias = path.join(directory, 'updates-alias')
  fs.symlinkSync(updates, updatesAlias, 'dir')
  const aliasedRequest = path.join(updatesAlias, 'staging', 'host-update-00000000000001', 'request.json')
  await assert.rejects(applyHostCoreUpdate(aliasedRequest, {
    container, publicKey, database, pluginsDir, pluginArchiveDir: updates,
    pluginTrustedKeys: path.join(directory, 'missing.json'), imageRepository: 'localhost/l2-backup',
  }), error => error.code === 'UPDATE_PATH_OVERLAP')
  assert.equal(container.history.length, 0)
  assert.equal(fs.existsSync(path.join(updates, '.host-updater.lock')), false)
  assert.equal(fs.existsSync(path.join(updates, 'backups')), false)
})

test('host keeps a legacy deployment with a not-yet-created archive directory working', async t => {
  const { directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey, container } = await fixture(t, false)
  fs.rmSync(pluginArchiveDir, { recursive: true, force: true })
  const result = await applyHostCoreUpdate(requestPath, {
    container, publicKey, database, pluginsDir, pluginArchiveDir,
    pluginTrustedKeys: path.join(directory, 'missing.json'), imageRepository: 'localhost/l2-backup',
  })
  assert.equal(result.state, 'SUCCEEDED', JSON.stringify(result.error))
  assert.equal(fs.existsSync(pluginArchiveDir), false, '无归档旧部署不应被强制创建或拒绝')
  assert.equal(container.version, '0.2.0')
})

test('host work directory lock rejects concurrent processing and releases afterwards', async t => {
  const { directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey, container } = await fixture(t, false)
  const health = container.waitForHealth.bind(container)
  container.waitForHealth = async version => {
    await new Promise(resolve => setTimeout(resolve, 150))
    return health(version)
  }
  const options = {
    container, publicKey, database, pluginsDir, pluginArchiveDir, pluginTrustedKeys: path.join(directory, 'missing.json'),
    imageRepository: 'localhost/l2-backup',
  }
  const first = applyHostCoreUpdate(requestPath, options)
  const deadline = Date.now() + 5000
  while (!container.history.some(item => item[0] === '构建镜像')) {
    if (Date.now() > deadline) throw new Error('first host update did not reach build')
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  await assert.rejects(applyHostCoreUpdate(requestPath, options), error => error.code === 'UPDATE_IN_PROGRESS')
  const result = await first
  assert.equal(result.state, 'SUCCEEDED', JSON.stringify(result.error))
  assert.equal(fs.existsSync(path.join(directory, 'updates', '.host-updater.lock')), false)
})

test('compose adapter preserves env source and rejects mismatched persistent mappings', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'compose-adapter-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const control = path.join(directory, 'control')
  const plugins = path.join(directory, 'plugins')
  const archives = path.join(directory, 'plugin-archives')
  fs.mkdirSync(path.join(control, 'updates'), { recursive: true })
  fs.mkdirSync(plugins, { recursive: true })
  fs.mkdirSync(archives, { recursive: true })
  const composeFile = path.join(directory, 'compose.yaml')
  const envFile = path.join(directory, 'runtime.env')
  const log = path.join(directory, 'docker-args.jsonl')
  fs.writeFileSync(composeFile, 'services: {}\n')
  fs.writeFileSync(envFile, '')
  const wrong = path.join(directory, 'wrong-marker')
  const fake = path.join(directory, 'fake-docker.mjs')
  write(directory, 'fake-docker.mjs', `#!/usr/bin/env node
import fs from 'node:fs';const args=process.argv.slice(2);fs.appendFileSync(${JSON.stringify(log)},JSON.stringify(args)+'\\n');
const control=${JSON.stringify(control)},plugins=${JSON.stringify(plugins)},archives=${JSON.stringify(archives)},wrong=${JSON.stringify(wrong)};
if(args.includes('ps')){console.log('container-id');process.exit(0)}
if(args.includes('exec')){console.log('0.1.0');process.exit(0)}
if(args.includes('config')){const source=fs.existsSync(wrong)?control+'-wrong':plugins;console.log(JSON.stringify({services:{'control-plane':{volumes:[{type:'bind',source:control,target:'/data/control'},{type:'bind',source,target:'/data/plugins'},{type:'bind',source:archives,target:'/data/plugin-archives'}]},agent:{volumes:[]}}}));process.exit(0)}
if(args[0]==='inspect'&&args.includes('--format')){console.log('sha256:old');process.exit(0)}
if(args[0]==='inspect'){console.log(JSON.stringify([{Mounts:[{Source:control,Destination:'/data/control'},{Source:plugins,Destination:'/data/plugins'},{Source:archives,Destination:'/data/plugin-archives'}],Config:{Env:['CONTROL_DB_PATH=/data/control/control.db','L2_PLUGIN_DIR=/data/plugins','L2_PLUGIN_ARCHIVE_DIR=/data/plugin-archives']}}]));process.exit(0)}
process.exit(2)
`)
  fs.chmodSync(fake, 0o755)
  const adapter = dockerComposeAdapter({
    composeFile, composeEnvFile: envFile, service: 'control-plane', agentService: 'agent',
    imageRepository: 'localhost/l2-backup', healthTimeoutMs: 100, dockerCommand: fake,
  })
  assert.equal((await adapter.current()).version, '0.1.0')
  const request = {
    databasePath: '/data/control/control.db', pluginDir: '/data/plugins', pluginArchiveDir: '/data/plugin-archives',
    workDir: '/data/control/updates', hostWorkDir: path.join(control, 'updates'),
  }
  await adapter.verifyConfiguration(request, { database: path.join(control, 'control.db'), pluginsDir: plugins, pluginArchiveDir: archives })
  fs.writeFileSync(wrong, 'wrong rendered plugin source')
  await assert.rejects(adapter.verifyConfiguration(request, {
    database: path.join(control, 'control.db'), pluginsDir: plugins, pluginArchiveDir: archives,
  }), error => error.code === 'UPDATE_CONFIG_MISMATCH')
  const calls = fs.readFileSync(log, 'utf8')
  assert.match(calls, /--env-file/)
  assert.equal(calls.includes('stop'), false)
})

test('compose adapter supports the single app service with one /data bind', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'compose-adapter-single-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const data = path.join(directory, 'data')
  fs.mkdirSync(path.join(data, 'control', 'updates'), { recursive: true })
  const plugins = path.join(data, 'plugins')
  const archives = path.join(data, 'plugin-archives')
  fs.mkdirSync(plugins, { recursive: true })
  fs.mkdirSync(archives, { recursive: true })
  const database = path.join(data, 'control', 'control.db')
  const composeFile = path.join(directory, 'compose.all-in-one.yaml')
  const envFile = path.join(directory, 'runtime.env')
  const log = path.join(directory, 'docker-args.jsonl')
  fs.writeFileSync(composeFile, 'services: {}\n')
  fs.writeFileSync(envFile, '')
  const wrong = path.join(directory, 'wrong-marker')
  const fake = path.join(directory, 'fake-docker.mjs')
  write(directory, 'fake-docker.mjs', `#!/usr/bin/env node
import fs from 'node:fs';const args=process.argv.slice(2);fs.appendFileSync(${JSON.stringify(log)},JSON.stringify(args)+'\\n');
const data=${JSON.stringify(data)},wrong=${JSON.stringify(wrong)};
if(args.includes('ps')){console.log('single-app-container-id');process.exit(0)}
if(args.includes('exec')){console.log('0.1.0');process.exit(0)}
if(args.includes('config')){const source=fs.existsSync(wrong)?data+'-wrong':data;console.log(JSON.stringify({services:{app:{volumes:[{type:'bind',source,target:'/data'}]}}}));process.exit(0)}
if(args[0]==='inspect'&&args.includes('--format')){console.log(args.some(item=>String(item).includes('State.Health'))?'healthy':'sha256:old');process.exit(0)}
if(args[0]==='inspect'){console.log(JSON.stringify([{Mounts:[{Source:data,Destination:'/data'}],Config:{Env:[]}}]));process.exit(0)}
if(args.includes('up')){process.exit(0)}
if(args.includes('stop')){process.exit(0)}
process.exit(2)
`)
  fs.chmodSync(fake, 0o755)
  const adapter = dockerComposeAdapter({
    composeFile, composeEnvFile: envFile, service: 'app', agentService: 'app',
    imageRepository: 'localhost/l2-backup', healthTimeoutMs: 2000, dockerCommand: fake,
  })
  const current = await adapter.current()
  assert.equal(current.image, 'sha256:old')
  assert.equal(current.version, '0.1.0')
  const request = {
    databasePath: '/data/control/control.db', pluginDir: '/data/plugins', pluginArchiveDir: '/data/plugin-archives',
    workDir: '/data/control/updates',
    hostWorkDir: path.join(data, 'control', 'updates'),
  }
  // 单容器 /data bind 必须让数据库、插件与请求工作目录都落到对应主机路径。
  await adapter.verifyConfiguration(request, { database, pluginsDir: plugins, pluginArchiveDir: archives })
  await assert.rejects(adapter.verifyConfiguration(request, {
    database, pluginsDir: path.join(directory, 'other-plugins'), pluginArchiveDir: archives,
  }), error => error.code === 'UPDATE_CONFIG_MISMATCH')
  await assert.rejects(adapter.verifyConfiguration(request, {
    database: path.join(directory, 'other.db'), pluginsDir: plugins, pluginArchiveDir: archives,
  }), error => error.code === 'UPDATE_CONFIG_MISMATCH')
  await assert.rejects(adapter.verifyConfiguration({ ...request, hostWorkDir: path.join(directory, 'other-updates') }, {
    database, pluginsDir: plugins, pluginArchiveDir: archives,
  }), error => error.code === 'UPDATE_CONFIG_MISMATCH')
  // 渲染 Compose 的 /data bind 与实际运行容器挂载不一致时必须拒绝停止容器。
  fs.writeFileSync(wrong, 'wrong rendered data source')
  await assert.rejects(adapter.verifyConfiguration(request, {
    database, pluginsDir: plugins, pluginArchiveDir: archives,
  }), error => error.code === 'UPDATE_CONFIG_MISMATCH')
  fs.rmSync(wrong, { force: true })
  assert.equal(await adapter.waitForHealth('0.1.0'), true)
  await adapter.start('localhost/l2-backup:0.2.0')
  await adapter.stop()
  const calls = fs.readFileSync(log, 'utf8').trim().split('\n').map(line => JSON.parse(line))
  const up = calls.find(args => args.includes('up'))
  assert.deepEqual(up.slice(up.indexOf('up')), ['up', '-d', '--no-deps', '--force-recreate', 'app'])
  const stop = calls.find(args => args.includes('stop'))
  assert.deepEqual(stop.slice(stop.indexOf('stop')), ['stop', 'app'])
  // 重复服务名不得进入任何 Compose 命令。
  assert.equal(calls.every(args => args.filter(name => name === 'app').length <= 1), true)
  assert.match(fs.readFileSync(log, 'utf8'), /--env-file/)
})

test('partial container recreate errors also restore the previous installation', async t => {
  const { directory, database, pluginsDir, pluginArchiveDir, requestPath, publicKey, container } = await fixture(t, 'throw')
  const pluginsBefore = treeDigest(pluginsDir)
  const result = await applyHostCoreUpdate(requestPath, {
    container, publicKey, database, pluginsDir, pluginArchiveDir, pluginTrustedKeys: path.join(directory, 'missing.json'),
    imageRepository: 'localhost/l2-backup',
  })
  assert.equal(result.state, 'ROLLED_BACK', JSON.stringify(result.error))
  assert.equal(result.error.code, 'HOST_RECREATE_FAILED')
  assert.equal(container.version, '0.1.0')
  const db = new DatabaseSync(database, { readOnly: true })
  assert.equal(db.prepare('PRAGMA table_info(state)').all().some(column => column.name === 'target_change'), false)
  assert.equal(db.prepare("SELECT value FROM state WHERE id='account'").get().value, 'credential')
  db.close()
  assert.equal(treeDigest(pluginsDir), pluginsBefore)
})
