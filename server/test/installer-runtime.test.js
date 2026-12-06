import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { INSTALLER_SCRIPT } from '../src/services/installer.js'

const root = fileURLToPath(new URL('../../', import.meta.url))
const node = fs.realpathSync(process.execPath)
const token = 'runtime-test-enrollment-token-123456789'
const secondToken = 'runtime-test-fresh-enrollment-token-987654321'
const nodeId = 'runtime-test-node'
const trustKeyUrl = 'https://installer.invalid/api/agent-installer/plugin-trusted-public-keys.json'
const { publicKey: runtimeTrustKey } = generateKeyPairSync('ed25519')
const runtimeTrustPem = runtimeTrustKey.export({ type: 'spki', format: 'pem' })
const runtimeTrustManifest = JSON.stringify({ keys: [{ keyId: 'runtime-release', publicKey: runtimeTrustPem }] })

function executable(directory, name, source) {
  fs.writeFileSync(path.join(directory, name), source, { mode: 0o700 })
}

function harness(t, { missingDependency = false, trustedKeysBody = runtimeTrustManifest } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-installer-runtime-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const bin = path.join(directory, 'bin')
  const install = path.join(directory, 'install')
  const data = path.join(directory, 'data')
  const units = path.join(directory, 'units')
  const tmp = path.join(directory, 'tmp')
  const archive = path.join(directory, 'agent.tar.gz')
  const checksum = `${archive}.sha256`
  const calls = path.join(directory, 'calls.jsonl')
  const running = path.join(directory, 'service-running')
  for (const name of [bin, install, data, units, tmp]) fs.mkdirSync(name, { recursive: true })

  // A whitelist PATH prevents fallback to the host's systemctl, curl, or Node.
  for (const name of ['awk', 'sed', 'tar', 'sha256sum', 'uname', 'mktemp', 'install', 'stat', 'tr', 'mkdir', 'mv', 'rm', 'chmod', 'cat', 'gzip']) {
    const command = execFileSync('/bin/sh', ['-c', 'command -v "$1"', 'find-command', name], { encoding: 'utf8' }).trim()
    assert.ok(path.isAbsolute(command), `missing test prerequisite ${name}`)
    fs.symlinkSync(command, path.join(bin, name))
  }
  fs.symlinkSync(node, path.join(bin, 'node'))
  // id only substitutes the root check. Registration and service state are
  // simulated below. Node imports, checksums, and tar extraction are real.
  executable(bin, 'id', '#!/bin/sh\n[ "$1" = "-u" ] || exit 92\nprintf "0\\n"\n')
  executable(bin, 'sleep', '#!/bin/sh\nprintf "unexpected enrollment polling\\n" >&2\nexit 93\n')
  const shimPrelude = `#!${node}\nimport fs from 'node:fs';\nimport path from 'node:path';\nconst record = value => fs.appendFileSync(${JSON.stringify(calls)}, JSON.stringify(value) + '\\n');\n`
  executable(bin, 'curl', shimPrelude + `
const args = process.argv.slice(2);
const url = args[args.indexOf('--url') + 1];
record({ command: 'curl', url });
if (url === 'https://installer.invalid/api/agent-installer/log') {
  fs.readFileSync(0);
} else if (url === 'https://installer.invalid/api/agent-installer/agent.tar.gz' || url === 'https://installer.invalid/api/agent-installer/agent.tar.gz.sha256') {
  const source = url.endsWith('.sha256') ? ${JSON.stringify(checksum)} : ${JSON.stringify(archive)};
  const output = args[args.indexOf('--output') + 1];
  if (!output.startsWith(${JSON.stringify(tmp + path.sep)})) throw new Error('download escaped test tmp');
  fs.copyFileSync(source, output);
} else if (url === ${JSON.stringify(trustKeyUrl)}) {
  const output = args[args.indexOf('--output') + 1];
  if (!output.startsWith(${JSON.stringify(tmp + path.sep)})) throw new Error('trust download escaped test tmp');
  fs.writeFileSync(output, ${JSON.stringify(trustedKeysBody)});
} else {
  throw new Error('unexpected network request ' + url);
}
`)
  executable(bin, 'systemctl', shimPrelude + `
const args = process.argv.slice(2);
record({ command: 'systemctl', args });
const running = ${JSON.stringify(running)};
if (args[0] === 'stop') {
  fs.rmSync(running, { force: true });
} else if (args[0] === 'restart') {
  const data = ${JSON.stringify(data)};
  const env = Object.fromEntries(fs.readFileSync(path.join(data, 'agent.env'), 'utf8').trim().split('\\n').map(line => {
    const at = line.indexOf('=');
    return [line.slice(0, at), line.slice(at + 1).replace(/^"|"$/g, '')];
  }));
  if (env.AGENT_NODE_ID !== ${JSON.stringify(nodeId)} || env.AGENT_STATE_DIR !== path.join(data, 'state')) throw new Error('unexpected service environment');
  const identity = path.join(env.AGENT_STATE_DIR, 'identity.json');
  if (fs.existsSync(identity)) throw new Error('old identity was not cleared before restart');
  const enrollmentToken = fs.readFileSync(env.AGENT_ENROLLMENT_TOKEN_FILE, 'utf8').trim();
  record({ command: 'enroll', nodeId: env.AGENT_NODE_ID, enrollmentToken });
  fs.writeFileSync(identity, JSON.stringify({ nodeId: env.AGENT_NODE_ID, agentToken: 'shim-' + enrollmentToken }));
  fs.writeFileSync(running, 'running');
} else if (args[0] === 'is-active') {
  process.exitCode = fs.existsSync(running) ? 0 : 3;
} else if (!['daemon-reload', 'enable'].includes(args[0])) {
  throw new Error('unexpected systemctl command');
}
`)

  const source = path.join(directory, 'source')
  fs.mkdirSync(source)
  for (const relative of ['package.json', 'agent/package.json', 'agent/src', 'server/src']) {
    const destination = path.join(source, relative)
    fs.mkdirSync(path.dirname(destination), { recursive: true })
    fs.cpSync(path.join(root, relative), destination, { recursive: true })
  }
  if (missingDependency) fs.unlinkSync(path.join(source, 'server/src/services/plugin-packages.js'))
  execFileSync('tar', ['-czf', archive, '-C', source, 'package.json', 'server', 'agent'])
  fs.writeFileSync(checksum, `${createHash('sha256').update(fs.readFileSync(archive)).digest('hex')}  agent.tar.gz\n`)

  // Rewrite both unit-file destinations before shell execution. Fail closed
  // if a future installer introduces any other literal /etc target.
  assert.equal(INSTALLER_SCRIPT.split('/etc/systemd/system/').length - 1, 2)
  const script = INSTALLER_SCRIPT.replaceAll('/etc/systemd/system/', `${units}/`)
  assert.equal(script.includes('/etc/'), false, 'installer still contains a host /etc path')
  const scriptFile = path.join(directory, 'install.sh')
  fs.writeFileSync(scriptFile, script, { mode: 0o700 })
  execFileSync('/bin/bash', ['-n', scriptFile])

  const readCalls = () => fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line)) : []
  const run = (enrollmentToken = token) => spawnSync('/bin/bash', [scriptFile,
    '--server', 'https://installer.invalid', '--node-id', nodeId, '--token', enrollmentToken,
    '--install-dir', install, '--data-dir', data, '--allow-root', path.join(directory, 'source-data'),
  ], { encoding: 'utf8', timeout: 15000, env: { PATH: bin, HOME: directory, TMPDIR: tmp, LANG: 'C.UTF-8' } })
  return { directory, bin, install, data, units, running, source, run, readCalls }
}

function succeeded(result) {
  assert.ifError(result.error)
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`)
  assert.match(result.stdout, /Agent 运行时导入验证通过/)
  assert.match(result.stdout, /Agent 安装完成/)
  assert.match(result.stdout, /插件受信公钥/)
}

function assertTrustStore(h, expectedKeys) {
  const control = path.join(h.data, 'control')
  const trustFile = path.join(control, 'plugin-trusted-public-keys.json')
  const written = JSON.parse(fs.readFileSync(trustFile, 'utf8'))
  assert.deepEqual(written, { keys: expectedKeys })
  assert.equal(fs.statSync(trustFile).mode & 0o777, 0o600)
  assert.equal(fs.statSync(control).mode & 0o777, 0o700)
  assert.equal(fs.readdirSync(control).includes('.plugin-trusted-public-keys.json.new'), false)
  // The distributed trust store is public key material only.
  assert.equal(fs.readFileSync(trustFile, 'utf8').includes('PRIVATE'), false)
}

function assertNoOfficialDownload(h) {
  assert.equal(h.readCalls().some(call => call.command === 'curl' && call.url.includes('nodejs.org')), false)
}

function seedOldInstallation(h) {
  const oldIdentity = { nodeId, agentToken: 'old-agent-token' }
  fs.mkdirSync(path.join(h.data, 'state'), { recursive: true })
  fs.writeFileSync(path.join(h.data, 'state/identity.json'), JSON.stringify(oldIdentity))
  fs.writeFileSync(path.join(h.data, 'state/cursor.json'), '{"lastBackup":42}')
  for (const name of ['repository', 'restore']) {
    fs.mkdirSync(path.join(h.data, name), { recursive: true })
    fs.writeFileSync(path.join(h.data, name, 'keep.bin'), `old-${name}`)
  }
  const key = `base64:${Buffer.alloc(32, 7).toString('base64')}\n`
  fs.writeFileSync(path.join(h.data, 'backup-master-key'), key, { mode: 0o600 })
  fs.writeFileSync(h.running, 'running')
  return { oldIdentity, key }
}

test('installation executes real source archive imports and installs package, server, and agent', t => {
  const h = harness(t)
  const result = h.run()
  succeeded(result)
  assert.match(result.stdout, /插件受信公钥清单校验并写入完成/)
  for (const relative of ['package.json', 'server/src/services/plugin-packages.js', 'agent/src/index.js']) {
    assert.deepEqual(fs.readFileSync(path.join(h.install, relative)), fs.readFileSync(path.join(h.source, relative)))
  }
  // The one-line command also installs the signed-plugin trust store into the
  // exact Agent fallback location with restrictive permissions.
  assertTrustStore(h, [{ keyId: 'runtime-release', publicKey: runtimeTrustPem }])
  const imported = spawnSync(node, ['--input-type=module', '-e',
    'const api = await import((await import("node:url")).pathToFileURL(process.argv[2]).href); if (typeof api.BackupAgent !== "function") process.exit(9)',
    'l2-import-check', path.join(h.install, 'agent/src/index.js')], { encoding: 'utf8', timeout: 5000, env: { PATH: h.bin } })
  assert.ifError(imported.error)
  assert.equal(imported.status, 0, imported.stderr)
  // No AGENT_* configuration is supplied to either import. Calling main would
  // fail configuration or start an agent and time out instead of exiting 0.
  assert.equal(imported.stdout, '')
  assert.equal(h.readCalls().filter(call => call.command === 'enroll').length, 1)
  assert.equal(fs.existsSync(path.join(h.data, 'enrollment.token')), false)
  assert.match(fs.readFileSync(path.join(h.units, 'l2-cloud-backup-agent.service'), 'utf8'), /ExecStart=/)
  assertNoOfficialDownload(h)
})

test('repeat installation reuses existing Node 24 runtime when PATH has no node', t => {
  const h = harness(t)
  succeeded(h.run())
  const runtime = path.join(h.install, `runtime/node-v${process.versions.node}-linux-x64/bin`)
  fs.mkdirSync(runtime, { recursive: true })
  fs.symlinkSync(node, path.join(runtime, 'node'))
  fs.unlinkSync(path.join(h.bin, 'node'))
  const result = h.run(secondToken)
  succeeded(result)
  assert.match(result.stdout, /复用已安装的 Node.js 运行时/)
  const unit = fs.readFileSync(path.join(h.units, 'l2-cloud-backup-agent.service'), 'utf8')
  assert.ok(unit.includes(`ExecStart=${runtime}/node `))
  assert.equal(h.readCalls().filter(call => call.command === 'enroll').length, 2)
  assertNoOfficialDownload(h)
})

test('same-node overwrite reenrolls fresh token and preserves old state, key, repository, and restore', t => {
  const h = harness(t)
  const { oldIdentity, key } = seedOldInstallation(h)
  // The trust file is persistent node configuration: a valid custom store (a
  // different key than the server currently distributes) survives a reinstall
  // byte-for-byte instead of being replaced by the downloaded manifest.
  const customTrust = JSON.stringify({ keys: [{ keyId: 'custom-release', publicKey: runtimeTrustPem }] })
  fs.mkdirSync(path.join(h.data, 'control'), { recursive: true })
  fs.writeFileSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json'), customTrust, { mode: 0o600 })
  for (const component of ['agent', 'server']) {
    fs.mkdirSync(path.join(h.install, component), { recursive: true })
    fs.writeFileSync(path.join(h.install, component, 'obsolete.txt'), 'remove on overwrite')
  }
  fs.writeFileSync(path.join(h.install, 'package.json'), '{"type":"module","old":true}')
  const reinstall = h.run(secondToken)
  succeeded(reinstall)
  assert.match(reinstall.stdout, /已有插件受信公钥文件有效；升级与重装保持原样/)
  const identity = JSON.parse(fs.readFileSync(path.join(h.data, 'state/identity.json'), 'utf8'))
  assert.equal(identity.nodeId, nodeId)
  assert.equal(identity.agentToken, `shim-${secondToken}`)
  assert.equal(fs.readFileSync(path.join(h.data, 'backup-master-key'), 'utf8'), key)
  assert.equal(fs.statSync(path.join(h.data, 'backup-master-key')).mode & 0o777, 0o600)
  for (const name of ['repository', 'restore']) assert.equal(fs.readFileSync(path.join(h.data, name, 'keep.bin'), 'utf8'), `old-${name}`)
  const previous = fs.readdirSync(h.data).filter(name => name.startsWith('state.previous-'))
  assert.equal(previous.length, 1)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(h.data, previous[0], 'state/identity.json'), 'utf8')), oldIdentity)
  assert.equal(fs.readFileSync(path.join(h.data, previous[0], 'state/cursor.json'), 'utf8'), '{"lastBackup":42}')
  for (const component of ['agent', 'server']) assert.equal(fs.existsSync(path.join(h.install, component, 'obsolete.txt')), false)
  // Byte-for-byte preservation: the custom store is untouched (mtime included)
  // and never replaced by the downloaded manifest.
  const preservedTrust = path.join(h.data, 'control', 'plugin-trusted-public-keys.json')
  assert.equal(fs.readFileSync(preservedTrust, 'utf8'), customTrust)
  assert.equal(fs.statSync(preservedTrust).mode & 0o777, 0o600)
  assert.equal(fs.readdirSync(path.join(h.data, 'control')).includes('.plugin-trusted-public-keys.json.new'), false)
  const events = h.readCalls()
  const stop = events.findIndex(call => call.command === 'systemctl' && call.args[0] === 'stop')
  const registration = events.findIndex(call => call.command === 'enroll')
  assert.ok(stop >= 0 && registration > stop)
  assert.equal(events[registration].enrollmentToken, secondToken)
})

test('missing plugin-packages dependency fails preflight before old app or service is changed', t => {
  const h = harness(t, { missingDependency: true })
  const { oldIdentity, key } = seedOldInstallation(h)
  // Preflight runs after trust handling: an existing valid trust file must stay
  // byte-for-byte even when a later installer step fails.
  const customTrust = JSON.stringify({ keys: [{ keyId: 'custom-release', publicKey: runtimeTrustPem }] })
  fs.mkdirSync(path.join(h.data, 'control'), { recursive: true })
  fs.writeFileSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json'), customTrust, { mode: 0o600 })
  const oldFiles = { 'package.json': '{"type":"module","old":true}', 'agent/src/index.js': 'old agent source', 'server/src/keep.js': 'old server source' }
  for (const [relative, content] of Object.entries(oldFiles)) {
    fs.mkdirSync(path.dirname(path.join(h.install, relative)), { recursive: true })
    fs.writeFileSync(path.join(h.install, relative), content)
  }
  const result = h.run(secondToken)
  assert.ifError(result.error)
  assert.equal(result.status, 1, result.stdout + result.stderr)
  assert.match(result.stderr, /plugin-packages\.js/)
  assert.match(result.stderr, /Agent 运行时依赖不完整/)
  assert.equal(fs.readFileSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json'), 'utf8'), customTrust)
  assert.equal(h.readCalls().some(call => call.command === 'systemctl'), false)
  assert.equal(fs.readFileSync(h.running, 'utf8'), 'running')
  for (const [relative, content] of Object.entries(oldFiles)) assert.equal(fs.readFileSync(path.join(h.install, relative), 'utf8'), content)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(h.data, 'state/identity.json'), 'utf8')), oldIdentity)
  assert.equal(fs.readFileSync(path.join(h.data, 'backup-master-key'), 'utf8'), key)
  assert.equal(fs.readdirSync(h.data).some(name => name.startsWith('state.previous-')), false)
  assert.equal(fs.readdirSync(h.units).length, 0)
})

test('a control directory symlink is rejected before any trust write', t => {
  const h = harness(t)
  fs.mkdirSync(path.join(h.data, 'outside'), { recursive: true })
  fs.symlinkSync(path.join(h.data, 'outside'), path.join(h.data, 'control'))
  const result = h.run(token)
  assert.ifError(result.error)
  assert.equal(result.status, 1, result.stdout + result.stderr)
  assert.match(result.stderr, /插件受信公钥目录不得是符号链接/)
  // Nothing was written through the symlink and no service change happened.
  assert.equal(fs.readdirSync(path.join(h.data, 'outside')).length, 0)
  assert.equal(h.readCalls().some(call => call.command === 'systemctl'), false)
  assert.equal(h.readCalls().some(call => call.command === 'enroll'), false)
  assert.equal(fs.existsSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json')), false)
})

test('an existing invalid trust file is never silently replaced by the downloaded manifest', t => {
  const h = harness(t)
  const { oldIdentity } = seedOldInstallation(h)
  fs.mkdirSync(path.join(h.data, 'control'), { recursive: true })
  fs.writeFileSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json'),
    '{"keys":[{"keyId":"broken-release","publicKey":"not-a-real-key"}]}', { mode: 0o600 })
  const result = h.run(secondToken)
  assert.ifError(result.error)
  assert.equal(result.status, 1, result.stdout + result.stderr)
  assert.match(result.stderr, /已有插件受信公钥文件无效/)
  assert.equal(fs.readFileSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json'), 'utf8'),
    '{"keys":[{"keyId":"broken-release","publicKey":"not-a-real-key"}]}')
  assert.equal(h.readCalls().some(call => call.command === 'systemctl'), false)
  assert.equal(h.readCalls().some(call => call.command === 'enroll'), false)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(h.data, 'state/identity.json'), 'utf8')), oldIdentity)
})

test('a directory placeholder at the trust file path fails closed instead of mv-succeeding', t => {
  const h = harness(t)
  const { oldIdentity } = seedOldInstallation(h)
  fs.mkdirSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json'), { recursive: true })
  const result = h.run(secondToken)
  assert.ifError(result.error)
  assert.equal(result.status, 1, result.stdout + result.stderr)
  assert.match(result.stderr, /已有插件受信公钥目标不是普通文件/)
  // The placeholder directory is untouched and no service change happened.
  assert.equal(fs.statSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json')).isDirectory(), true)
  assert.equal(fs.readdirSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json')).length, 0)
  assert.equal(h.readCalls().some(call => call.command === 'systemctl'), false)
  assert.equal(h.readCalls().some(call => call.command === 'enroll'), false)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(h.data, 'state/identity.json'), 'utf8')), oldIdentity)
})

test('an empty trusted key list completes installation for unsigned-only deployments', t => {
  const h = harness(t, { trustedKeysBody: '{"keys":[]}' })
  succeeded(h.run())
  assertTrustStore(h, [])
  assert.equal(h.readCalls().filter(call => call.command === 'enroll').length, 1)
  assertNoOfficialDownload(h)
})

test('invalid or non-Ed25519 trusted key material fails the install before any service change', t => {
  for (const body of [
    'not-json-at-all',
    '{"keys":[{"keyId":"fake-release","publicKey":"not-a-real-key"}]}',
    '{"keys":[{"keyId":"fake-release","publicKey":42}]}',
  ]) {
    const h = harness(t, { trustedKeysBody: body })
    const { oldIdentity, key } = seedOldInstallation(h)
    const oldFiles = { 'package.json': '{"type":"module","old":true}', 'agent/src/index.js': 'old agent source', 'server/src/keep.js': 'old server source' }
    for (const [relative, content] of Object.entries(oldFiles)) {
      fs.mkdirSync(path.dirname(path.join(h.install, relative)), { recursive: true })
      fs.writeFileSync(path.join(h.install, relative), content)
    }
    const result = h.run(secondToken)
    assert.ifError(result.error)
    assert.equal(result.status, 1, `${result.stdout}\n${result.stderr}`)
    assert.match(result.stderr, /插件受信公钥清单无效/)
    // The failure precedes unpacking, credential writes, and systemd changes.
    assert.equal(h.readCalls().some(call => call.command === 'systemctl'), false)
    assert.equal(h.readCalls().some(call => call.command === 'enroll'), false)
    assert.equal(fs.readFileSync(h.running, 'utf8'), 'running')
    for (const [relative, content] of Object.entries(oldFiles)) {
      assert.equal(fs.readFileSync(path.join(h.install, relative), 'utf8'), content)
    }
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(h.data, 'state/identity.json'), 'utf8')), oldIdentity)
    assert.equal(fs.readFileSync(path.join(h.data, 'backup-master-key'), 'utf8'), key)
    // No trust file is activated: the staging temp is never moved into place.
    assert.equal(fs.existsSync(path.join(h.data, 'control', 'plugin-trusted-public-keys.json')), false)
    assert.equal(fs.existsSync(path.join(h.data, 'control', '.plugin-trusted-public-keys.json.new')), false)
    assert.equal(fs.readdirSync(h.units).length, 0)
  }
})
