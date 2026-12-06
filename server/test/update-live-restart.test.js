import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import net from 'node:net'
import { spawn } from 'node:child_process'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { buildCoreUpdate } from '../../scripts/build-core-update.mjs'
import { applyCoreUpdate } from '../../scripts/apply-core-update.mjs'
import { currentNodeArch } from '../src/services/updates.js'

const TARGET = `import http from 'node:http'; import fs from 'node:fs'; import { DatabaseSync } from 'node:sqlite';
const [core,port,pidFile,failTarget]=process.argv.slice(2); const version=JSON.parse(fs.readFileSync(core+'/package.json','utf8')).version;
if(version==='0.2.0'){const db=new DatabaseSync(core+'/data/control.db'); if(!db.prepare('PRAGMA table_info(state)').all().some(c=>c.name==='target_change'))db.exec('ALTER TABLE state ADD COLUMN target_change TEXT'); db.close()}
const server=http.createServer((req,res)=>{const healthy=version!=='0.2.0'||failTarget!=='1'; const body=JSON.stringify({data:{status:healthy?'ok':'degraded',database:'ok',version}}); res.writeHead(healthy?200:503,{'content-type':'application/json'});res.end(body)});
server.listen(Number(port),'127.0.0.1',()=>fs.writeFileSync(pidFile,String(process.pid)));
process.on('SIGTERM',()=>server.close(()=>process.exit(0))); setTimeout(()=>{},2147483647);
`
const SUPERVISOR = `import fs from 'node:fs'; import {spawn} from 'node:child_process';
const [target,core,port,pidFile,control,failTarget]=process.argv.slice(2); let child=null,suspended=false,shutting=false,readAt=0,pendingStop=false;
function launch(){if(child||suspended||shutting)return; child=spawn(process.execPath,[target,core,port,pidFile,failTarget],{stdio:'ignore'}); child.once('close',()=>{child=null;if(pendingStop){pendingStop=false;fs.writeFileSync(control+'.ack','stop')}if(!suspended&&!shutting)setTimeout(launch,40)})}
fs.writeFileSync(control,''); fs.watchFile(control,{interval:20},()=>{const text=fs.readFileSync(control,'utf8');const lines=text.slice(readAt).split('\\n').filter(Boolean);readAt=text.length;for(const action of lines){if(action==='stop'){suspended=true;if(child){pendingStop=true;child.kill('SIGTERM')}else fs.writeFileSync(control+'.ack','stop')}else if(action==='restart'){suspended=false;if(child)child.kill('SIGTERM');else launch()}}});launch();
process.on('SIGTERM',()=>{shutting=true;if(child)child.kill('SIGTERM');setTimeout(()=>process.exit(0),100)});setTimeout(()=>{},2147483647);
`

function write(root, relative, content) {
  const filename = path.join(root, relative)
  fs.mkdirSync(path.dirname(filename), { recursive: true })
  fs.writeFileSync(filename, content)
}

async function availablePort() {
  for (let port = 37000; port <= 37999; port += 1) {
    const probe = net.createServer()
    const listening = await new Promise(resolve => {
      probe.once('error', () => resolve(false))
      probe.listen(port, '127.0.0.1', () => resolve(true))
    })
    if (listening) {
      await new Promise(resolve => probe.close(resolve))
      return port
    }
  }
  throw new Error('37000–37999 没有可用测试端口')
}

async function waitHealth(port, version, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/health/ready`, { signal: AbortSignal.timeout(300) })
      const body = await response.json()
      if (response.ok && body.data?.status === 'ok' && body.data?.database === 'ok' && body.data?.version === version) return body.data
    } catch { /* process may be restarting */ }
    await new Promise(resolve => setTimeout(resolve, 40))
  }
  throw new Error(`健康检查未通过: ${version}`)
}

function pluginDigest(root) {
  const files = []
  function walk(directory, relative = '') {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const name = relative ? `${relative}/${entry.name}` : entry.name
      const absolute = path.join(directory, entry.name)
      if (entry.isDirectory()) walk(absolute, name)
      else files.push([name, fs.readFileSync(absolute).toString('base64')])
    }
  }
  walk(root)
  return JSON.stringify(files.sort())
}

async function fixture(t, failTarget) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'live-core-update-'))
  const coreRoot = path.join(directory, 'core')
  const sourceRoot = path.join(directory, 'source')
  const databasePath = path.join(coreRoot, 'data', 'control.db')
  for (const root of [coreRoot, sourceRoot]) {
    write(root, 'package.json', JSON.stringify({ name: 'l2-backup', version: root === coreRoot ? '0.1.0' : '0.2.0', type: 'module' }))
    write(root, 'server/src/services/updates.js', '// update service\n')
    write(root, 'server/src/index.js', `// ${root === coreRoot ? 'old' : 'new'} core\n`)
    write(root, 'scripts/apply-core-update.mjs', '// updater\n')
    write(root, 'agent/src/plugins/framework.js', '// generic framework\n')
    write(root, 'public/index.html', '<title>fixture</title>\n')
  }
  write(coreRoot, 'data/control.db', '')
  const db = new DatabaseSync(databasePath)
  db.exec("CREATE TABLE state(id TEXT PRIMARY KEY,value TEXT NOT NULL);INSERT INTO state VALUES('account','credential')")
  db.close()
  const pluginRoot = path.join(directory, 'plugins')
  const pluginArchiveRoot = path.join(directory, 'plugin-archives')
  const originalZip = Buffer.alloc(22)
  originalZip.writeUInt32LE(0x06054b50, 0)
  const originalZipWithComment = Buffer.concat([originalZip, Buffer.from('generic-original-plugin-archive')])
  originalZipWithComment.writeUInt16LE(Buffer.byteLength('generic-original-plugin-archive'), 20)
  write(pluginArchiveRoot, 'fixture-plugin/1.0.0.zip', originalZipWithComment)
  write(pluginRoot, 'fixture-plugin/1.0.0/agent/index.js', "export const provider={id:'fixture-plugin',version:'1.0.0',authMode:'official-direct'};export function createDirectProvider(){return {}}\n")
  write(pluginRoot, 'fixture-plugin/1.0.0/server/provider.json', JSON.stringify({ id: 'fixture-plugin', version: '1.0.0', authMode: 'official-direct' }))
  const digest = value => createHash('sha256').update(value).digest('hex')
  const files = Object.fromEntries(['agent/index.js', 'server/provider.json'].map(name => [name, digest(fs.readFileSync(path.join(pluginRoot, 'fixture-plugin', '1.0.0', name)))]))
  write(pluginRoot, 'fixture-plugin/1.0.0/manifest.json', JSON.stringify({
    app: 'l2-backup', kind: 'storage-plugin', apiVersion: 1, id: 'fixture-plugin', version: '1.0.0', name: 'fixture-plugin',
    entry: 'agent/index.js', signature: 'local-unsigned', compatibility: { core: '>=0.1.0 <0.3.0', providerApi: 1 }, files,
  }))
  write(pluginRoot, 'fixture-plugin/current.json', JSON.stringify({
    id: 'fixture-plugin', version: '1.0.0', enabled: true, runtimeEnabled: true,
    installedAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  }))
  const { privateKey } = generateKeyPairSync('ed25519')
  const keyPath = path.join(directory, 'signing.pem')
  fs.writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
  const built = await buildCoreUpdate({
    coreRoot: sourceRoot, output: path.join(directory, 'artifacts'), privateKey: keyPath,
    keyId: 'live-update-test', frontendBuild: false, downloadUrl: 'http://127.0.0.1:37000/core.tar.gz',
  })
  const target = path.join(directory, 'target.mjs')
  const supervisor = path.join(directory, 'supervisor.mjs')
  const control = path.join(directory, 'control.txt')
  const pidFile = path.join(directory, 'target.pid')
  fs.writeFileSync(target, TARGET)
  fs.writeFileSync(supervisor, SUPERVISOR)
  const port = await availablePort()
  const supervisorProcess = spawn(process.execPath, [supervisor, target, coreRoot, String(port), pidFile, control, failTarget ? '1' : '0'], {
    detached: true, stdio: 'ignore',
  })
  t.after(async () => {
    try { process.kill(-supervisorProcess.pid, 'SIGTERM') } catch { /* already stopped */ }
    await new Promise(resolve => setTimeout(resolve, 150))
    try { process.kill(-supervisorProcess.pid, 'SIGKILL') } catch { /* already stopped */ }
    fs.rmSync(directory, { recursive: true, force: true })
  })
  await waitHealth(port, '0.1.0')
  const stage = path.join(directory, 'update-state', 'staging', 'live')
  fs.mkdirSync(stage, { recursive: true })
  const archivePath = path.join(stage, 'package.tar.gz')
  fs.copyFileSync(built.packagePath, archivePath)
  const release = JSON.parse(fs.readFileSync(built.releasePath, 'utf8'))
  const request = {
    format: 'l2-backup-core-update/1', id: 'live-update-0000000000000001', coreRoot,
    workDir: path.join(directory, 'update-state'), archivePath,
    statusPath: path.join(directory, 'update-state', 'status.json'), release,
    previousVersion: '0.1.0', currentArch: currentNodeArch(), healthUrl: `http://127.0.0.1:${port}/health/ready`,
    healthTimeoutMs: failTarget ? 350 : 5000, healthIntervalMs: 40,
    serverPid: Number(fs.readFileSync(pidFile, 'utf8')), installMode: 'source',
    restartCommand: [process.execPath, path.join(directory, 'restart-command.mjs'), 'restart'],
    stopCommand: [process.execPath, path.join(directory, 'restart-command.mjs'), 'stop'],
    databasePath, pluginDir: pluginRoot, pluginArchiveDir: pluginArchiveRoot, pluginTrustedPublicKeys: '', pluginTrustedKeysPath: path.join(directory, 'missing-keys.json'),
    limits: { maxPackageBytes: 64 * 1024 * 1024, maxUnpackedBytes: 128 * 1024 * 1024, maxFiles: 100 },
  }
  write(directory, 'restart-command.mjs', `import fs from 'node:fs';const [control,action]=process.argv.slice(2);if(action==='stop')fs.rmSync(control+'.ack',{force:true});fs.appendFileSync(control,action+'\\n');if(action==='stop'){const deadline=Date.now()+5000;while(!fs.existsSync(control+'.ack')){if(Date.now()>deadline)process.exit(2);Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,20)}}`)
  request.restartCommand = [process.execPath, path.join(directory, 'restart-command.mjs'), control]
  request.stopCommand = [process.execPath, path.join(directory, 'restart-command.mjs'), control]
  // Append the requested action after the shared control filename.
  request.restartCommand.push('restart')
  request.stopCommand.push('stop')
  return { directory, coreRoot, databasePath, pluginRoot, pluginArchiveRoot, request, port, publicKey: built.publicKeyPem }
}

for (const failTarget of [false, true]) {
  test(`real signed update process ${failTarget ? 'rolls back program and database' : 'restarts into a healthy version'}`, { timeout: 30000 }, async t => {
    const { coreRoot, databasePath, pluginRoot, pluginArchiveRoot, request, port, publicKey } = await fixture(t, failTarget)
    const pluginsBefore = pluginDigest(pluginRoot)
    const archivesBefore = pluginDigest(pluginArchiveRoot)
    const result = await applyCoreUpdate(request, { publicKey })
    if (failTarget) {
      assert.equal(result.state, 'ROLLED_BACK', JSON.stringify(result.error))
      assert.equal(result.error.code, 'HEALTH_CHECK_FAILED')
      await waitHealth(port, '0.1.0')
      const db = new DatabaseSync(databasePath, { readOnly: true })
      assert.equal(db.prepare('PRAGMA table_info(state)').all().some(column => column.name === 'target_change'), false)
      assert.equal(db.prepare("SELECT value FROM state WHERE id='account'").get().value, 'credential')
      db.close()
    } else {
      assert.equal(result.state, 'SUCCEEDED')
      await waitHealth(port, '0.2.0')
      const db = new DatabaseSync(databasePath, { readOnly: true })
      assert.equal(db.prepare('PRAGMA table_info(state)').all().some(column => column.name === 'target_change'), true)
      assert.equal(db.prepare("SELECT value FROM state WHERE id='account'").get().value, 'credential')
      db.close()
    }
    assert.equal(pluginDigest(pluginRoot), pluginsBefore)
    assert.equal(pluginDigest(pluginArchiveRoot), archivesBefore, '真实进程升级/回滚必须保留原始 ZIP 字节')
    assert.equal(fs.readFileSync(path.join(pluginArchiveRoot, 'fixture-plugin', '1.0.0.zip')).subarray(0, 2).toString(), 'PK')
    assert.equal(JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8')).version, failTarget ? '0.1.0' : '0.2.0')
  })
}
