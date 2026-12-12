import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, createPublicKey, generateKeyPairSync, randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { AGENT_TOKEN, createUser, enrollAgent, login, request, startTestServer } from './helpers.js'
import { nowIso } from '../src/db.js'
import { MAX_INSTALLATION_LOGS_PER_NODE, recordInstallationLog } from '../src/services/installer.js'

let server
let admin
let artifactDirectory
const artifact = Buffer.from('mock-agent-artifact; tests never execute an installation\n')
const artifactSha256 = createHash('sha256').update(artifact).digest('hex')
const { publicKey: trustedKey } = generateKeyPairSync('ed25519')
const trustedPem = trustedKey.export({ type: 'spki', format: 'pem' })

before(async () => {
  artifactDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-installer-test-'))
  server = await startTestServer({ withPublic: true, env: { INSTALLER_ARTIFACT_DIR: artifactDirectory } })
  const installers = server.config.installerArtifactDir
  fs.mkdirSync(installers, { recursive: true })
  fs.writeFileSync(path.join(installers, 'agent.tar.gz'), artifact)
  fs.writeFileSync(path.join(installers, 'agent.tar.gz.sha256'), `${artifactSha256}  agent.tar.gz\n`)
  fs.symlinkSync(path.join(server.directory, 'secret.txt'), path.join(installers, 'escape.tar.gz'))
  fs.symlinkSync(path.join(server.directory, 'secret.txt'), path.join(installers, 'agent.tar.gz.sha256.backup'))
  admin = await login(server)
})

after(async () => {
  await server.cleanup()
  fs.rmSync(artifactDirectory, { recursive: true, force: true })
})

test('public install.sh is static, shell-parseable, and never embeds deployment credentials', async () => {
  const response = await request(server, 'GET', '/api/agent-installer/install.sh', {
    headers: { origin: 'https://unrelated.example' },
  })
  assert.equal(response.status, 200, response.text)
  assert.match(response.headers.get('content-type'), /text\/x-shellscript/)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  assert.match(response.text, /^#!\/usr\/bin\/env bash\n/)
  assert.equal(response.text.includes(AGENT_TOKEN), false)
  assert.equal(response.text.includes(server.baseUrl), false)
  for (const expected of [
    '# L2云备份 agent installer.', '--allow-root',
    '/opt/l2-cloud-backup-agent', '/var/lib/l2-cloud-backup-agent',
    "SERVICE_NAME='l2-cloud-backup-agent.service'", 'Description=L2云备份 Agent',
    '/api/agent-installer/agent.tar.gz', '/api/agent-installer/agent.tar.gz.sha256',
    'latest-v24.x/SHASUMS256.txt', 'verify_official_archive', 'chmod 0600',
    '/api/agent-installer/plugin-trusted-public-keys.json', 'verify_trusted_keys',
    '$DATA_DIR/control/plugin-trusted-public-keys.json', 'install -d -m 0700 "$DATA_DIR/control"',
    '插件受信公钥清单校验并写入完成', '已有插件受信公钥文件有效；升级与重装保持原样',
    '插件受信公钥目录不得是符号链接', '已有插件受信公钥目标不是普通文件',
    'BACKUP_MASTER_KEY=', 'backup-master-key', 'EnvironmentFile=', 'AGENT_CONTROL_URL=',
    'AGENT_NODE_ID=', 'AGENT_NODE_NAME=', 'AGENT_STATE_DIR=', 'AGENT_SOURCE_ROOTS=',
    'AGENT_REPOSITORY_ROOT=', 'AGENT_RESTORE_ROOT=', 'AGENT_ENROLLMENT_TOKEN_FILE=',
    'ExecStart=$NODE_BIN $INSTALL_DIR/agent/src/index.js', 'systemctl restart',
    'Restart=always', 'StartLimitIntervalSec=0',
    '/api/agent-installer/log', 'rm -f -- "$TOKEN_FILE"',
    'state.previous-', '已保留旧节点身份；将重新注册',
    'Agent 运行时导入验证通过',
  ]) assert.ok(response.text.includes(expected), `installer is missing ${expected}`)
  assert.doesNotMatch(response.text, /yidongyunpan|Yidong Yunpan/i)
  const script = path.join(server.directory, 'install-syntax.sh')
  fs.writeFileSync(script, response.text, { mode: 0o600 })
  execFileSync('bash', ['-n', script])
  const help = execFileSync('bash', [script, '--help'], { encoding: 'utf8' })
  assert.match(help, /--token TOKEN/)
  assert.match(help, /--allow-root DIR/)
  assert.ok(response.text.includes('--allow-root) SOURCE_ROOT="$2"'))
  assert.equal(help.includes(AGENT_TOKEN), false)
})

test('artifact routes require the current node enrollment token and return only safe files', async () => {
  const headers = { 'X-Agent-Node-Id': 'mvp-agent', 'X-Agent-Enrollment-Token': AGENT_TOKEN }
  const anonymous = await fetch(`${server.baseUrl}/api/agent-installer/agent.tar.gz`)
  assert.equal(anonymous.status, 401)
  const staticArtifact = await fetch(`${server.baseUrl}/installers/agent.tar.gz`)
  assert.equal(staticArtifact.status, 404)
  const archive = await fetch(`${server.baseUrl}/api/agent-installer/agent.tar.gz`, { headers })
  assert.equal(archive.status, 200)
  assert.equal(archive.headers.get('content-type'), 'application/gzip')
  const archiveBytes = Buffer.from(await archive.arrayBuffer())
  assert.equal(archiveBytes.equals(artifact), false, '旧静态制品必须被当前核心重建产物替换')
  const unpacked = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-current-agent-artifact-'))
  const downloaded = path.join(unpacked, 'agent.tar.gz')
  fs.writeFileSync(downloaded, archiveBytes)
  execFileSync('tar', ['-xzf', downloaded, '-C', unpacked, 'package.json', 'agent/package.json'])
  const expectedVersion = JSON.parse(fs.readFileSync(path.join(server.config.updateCoreRoot, 'package.json'), 'utf8')).version
  assert.equal(JSON.parse(fs.readFileSync(path.join(unpacked, 'package.json'), 'utf8')).version, expectedVersion)
  assert.equal(JSON.parse(fs.readFileSync(path.join(unpacked, 'agent', 'package.json'), 'utf8')).version, expectedVersion)
  const currentSha256 = createHash('sha256').update(archiveBytes).digest('hex')
  const checksum = await request(server, 'GET', '/api/agent-installer/agent.tar.gz.sha256', { headers })
  assert.equal(checksum.status, 200)
  assert.equal(checksum.text, `${currentSha256}  agent.tar.gz\n`)
  const head = await fetch(`${server.baseUrl}/api/agent-installer/agent.tar.gz`, { method: 'HEAD', headers })
  assert.equal(head.status, 200)
  assert.equal(Number(head.headers.get('content-length')), archiveBytes.length)
  assert.equal((await head.text()).length, 0)
  for (const route of [
    '/api/agent-installer/missing.tar.gz',
    '/api/agent-installer/agent.tar.gz.sha256.backup',
    '/api/agent-installer/escape.tar.gz',
    '/api/agent-installer/%2e%2e/secret.txt',
  ]) {
    const response = await request(server, 'GET', route)
    assert.ok([401, 404].includes(response.status), `${route}: ${response.status}`)
    assert.equal(response.text.includes('must-not-be-served'), false)
    assert.equal(response.text.includes(server.directory), false)
  }
})

test('plugin trusted public keys route is node-bound, rejects anonymous/used tokens, and allows an empty key list', async () => {
  const route = '/api/agent-installer/plugin-trusted-public-keys.json'
  const anonymous = await fetch(`${server.baseUrl}${route}`)
  assert.equal(anonymous.status, 401)
  const headers = { 'X-Agent-Node-Id': 'mvp-agent', 'X-Agent-Enrollment-Token': AGENT_TOKEN }
  const keys = await fetch(`${server.baseUrl}${route}`, { headers })
  assert.equal(keys.status, 200)
  assert.equal(keys.headers.get('content-type'), 'application/json; charset=utf-8')
  // This server configures no plugin trust keys: an empty list is the valid
  // response so an unsigned-only deployment still completes installation.
  assert.deepEqual(JSON.parse(await keys.text()), { keys: [] })
  const head = await fetch(`${server.baseUrl}${route}`, { method: 'HEAD', headers })
  assert.equal(head.status, 200)
  assert.equal(Number(head.headers.get('content-length')), JSON.stringify({ keys: [] }).length)
  assert.equal((await head.text()).length, 0)
  // A valid token bound to a different node must never serve trust material.
  const wrongNode = await fetch(`${server.baseUrl}${route}`, {
    headers: { 'X-Agent-Node-Id': 'other-node', 'X-Agent-Enrollment-Token': AGENT_TOKEN },
  })
  assert.equal(wrongNode.status, 401)
  assert.equal((await wrongNode.text()).includes(AGENT_TOKEN), false)

  // A used (enrolled) token is burned: the same distribution contract as the
  // agent artifacts. This uses its own node so other fixtures keep their token.
  const created = await request(server, 'POST', '/api/v1/nodes', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { id: 'trust-burn-node', name: 'Trust burn node', sourceRoots: [server.source] },
  })
  assert.equal(created.status, 201, created.text)
  const burnToken = created.body.data.enrollmentToken
  const burnHeaders = { 'X-Agent-Node-Id': 'trust-burn-node', 'X-Agent-Enrollment-Token': burnToken }
  const before = await fetch(`${server.baseUrl}${route}`, { headers: burnHeaders })
  assert.equal(before.status, 200)
  const enrolled = await request(server, 'POST', '/api/agent/v1/enroll', {
    body: { nodeId: 'trust-burn-node', enrollmentToken: burnToken, protocolVersion: '1.0' },
  })
  assert.equal(enrolled.status, 200, enrolled.text)
  const after = await fetch(`${server.baseUrl}${route}`, { headers: burnHeaders })
  assert.equal(after.status, 401)
  assert.equal((await after.text()).includes(burnToken), false)
})

test('plugin trusted public keys route serves the server-normalized Ed25519 trust store', async () => {
  const { publicKey: rawEd25519 } = generateKeyPairSync('ed25519')
  const rawBase64 = rawEd25519.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
  const bootstrapToken = 'signed-keys-scenario-token-123456789'
  const keysServer = await startTestServer({
    env: {
      BOOTSTRAP_AGENT_TOKEN: bootstrapToken,
      BOOTSTRAP_NODE_ID: 'signed-keys-node',
      INSTALLER_ARTIFACT_DIR: artifactDirectory,
      PLUGIN_TRUSTED_PUBLIC_KEYS: JSON.stringify({
        keys: [
          { keyId: 'pem-release', publicKey: trustedPem },
          { keyId: 'raw-release', publicKey: rawBase64 },
        ],
      }),
    },
  })
  try {
    const response = await fetch(`${keysServer.baseUrl}/api/agent-installer/plugin-trusted-public-keys.json`, {
      headers: { 'X-Agent-Node-Id': 'signed-keys-node', 'X-Agent-Enrollment-Token': bootstrapToken },
    })
    assert.equal(response.status, 200)
    const text = await response.text()
    const body = JSON.parse(text)
    assert.deepEqual(Object.keys(body), ['keys'])
    assert.equal(body.keys.length, 2)
    assert.deepEqual(body.keys.map(item => item.keyId).sort(), ['pem-release', 'raw-release'])
    for (const item of body.keys) {
      assert.deepEqual(Object.keys(item).sort(), ['keyId', 'publicKey'])
      assert.match(item.publicKey, /^-----BEGIN PUBLIC KEY-----/)
      assert.equal(item.publicKey.includes('PRIVATE'), false)
      const parsed = createPublicKey(item.publicKey)
      assert.equal(parsed.asymmetricKeyType, 'ed25519')
      // Both configured formats normalize to the same SPKI key material.
      assert.equal(parsed.export({ type: 'spki', format: 'der' }).toString('hex'),
        (item.keyId === 'pem-release' ? trustedKey : rawEd25519).export({ type: 'spki', format: 'der' }).toString('hex'))
    }
  } finally {
    await keysServer.cleanup()
  }
})

test('curl log ingestion authenticates a current token, sanitizes secrets, and is additive/idempotent', async () => {
  const secretBearer = 'abcdefghijklmnopqrstuvwxyz123456'
  const message = `download\u0000\u001b[31m\n${AGENT_TOKEN} --token ${AGENT_TOKEN} token=another-test-secret Bearer ${secretBearer} BACKUP_MASTER_KEY=base64:mock-key`
  const first = await request(server, 'POST', '/api/agent-installer/log', {
    headers: { origin: 'https://cross-origin-is-allowed-for-curl.invalid' },
    body: { nodeId: 'mvp-agent', token: AGENT_TOKEN, message, sequence: 1 },
  })
  assert.equal(first.status, 200, first.text)
  assert.deepEqual(first.body.data, { accepted: true, duplicate: false, sequence: 1 })
  assert.equal(first.text.includes(AGENT_TOKEN), false)
  assert.equal(first.text.includes(secretBearer), false)

  const duplicate = await request(server, 'POST', '/api/agent-installer/log', {
    body: { nodeId: 'mvp-agent', token: AGENT_TOKEN, message, sequence: 1 },
  })
  assert.equal(duplicate.status, 200)
  assert.equal(duplicate.body.data.duplicate, true)
  const conflict = await request(server, 'POST', '/api/agent-installer/log', {
    body: { nodeId: 'mvp-agent', token: AGENT_TOKEN, message: 'different sequence content', sequence: 1 },
  })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.text.includes(AGENT_TOKEN), false)
  const second = await request(server, 'POST', '/api/agent-installer/log', {
    body: { nodeId: 'mvp-agent', token: AGENT_TOKEN, message: 'artifact checksum verified', sequence: 2 },
  })
  assert.equal(second.status, 200)

  const logs = await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: admin.cookie })
  assert.equal(logs.status, 200, logs.text)
  assert.equal(logs.body.data.registered, false)
  assert.equal(logs.body.data.items.length, 2)
  assert.deepEqual(logs.body.data.items.map(item => item.sequence), [1, 2])
  assert.equal(logs.body.data.items[1].message, 'artifact checksum verified')
  assert.equal(logs.text.includes(AGENT_TOKEN), false)
  assert.equal(logs.text.includes(secretBearer), false)
  assert.equal(logs.text.includes('another-test-secret'), false)
  assert.equal(logs.text.includes('mock-key'), false)
  assert.doesNotMatch(logs.body.data.items[0].message, /[\u0000-\u001f\u007f-\u009f]/)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM installation_logs').get().count, 2)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM installation_logs WHERE message LIKE ?').get(`%${AGENT_TOKEN}%`).count, 0)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM enrollment_tokens WHERE token_hash=?').get(AGENT_TOKEN).count, 0)
})

test('log ingestion rejects invalid, expired, mismatched, or overlong input without echoing tokens', async () => {
  const expiredToken = `expired_${randomUUID()}`
  server.db.prepare('INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,used_at,created_at) VALUES(?,?,?,?,?,?)')
    .run(randomUUID(), 'mvp-agent', createHash('sha256').update(expiredToken).digest('hex'), nowIso(), null, nowIso())
  const cases = [
    { nodeId: 'other-node', token: AGENT_TOKEN, message: 'mismatch', sequence: 3 },
    { nodeId: 'mvp-agent', token: expiredToken, message: 'expired', sequence: 3 },
    { nodeId: 'mvp-agent', token: 'invalid-token-that-is-long-enough', message: 'invalid', sequence: 3 },
    { nodeId: 'mvp-agent', token: AGENT_TOKEN, message: 'x'.repeat(2001), sequence: 3 },
    { nodeId: 'mvp-agent', token: AGENT_TOKEN, message: 'bad sequence', sequence: 0 },
  ]
  for (const body of cases) {
    const response = await request(server, 'POST', '/api/agent-installer/log', { body })
    assert.ok([400, 401].includes(response.status), response.text)
    assert.equal(response.text.includes(AGENT_TOKEN), false)
    assert.equal(response.text.includes(expiredToken), false)
  }
})

test('installation logs honor node grants and require a heartbeat after the latest enrollment', async () => {
  const allowed = await createUser(server, admin, { email: 'installer-viewer@example.test', role: 'viewer' })
  const denied = await createUser(server, admin, { email: 'installer-nobody@example.test', role: 'viewer', nodeIds: [] })
  const allowedSession = await login(server, { email: allowed.email, password: allowed.password })
  const deniedSession = await login(server, { email: denied.email, password: denied.password })
  assert.equal((await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs')).status, 401)
  assert.equal((await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: allowedSession.cookie })).status, 200)
  assert.equal((await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: deniedSession.cookie })).status, 404)
  server.db.prepare("UPDATE nodes SET agent_token_hash=?,last_heartbeat=? WHERE id='mvp-agent'")
    .run(createHash('sha256').update('previous-agent-token').digest('hex'), '2000-01-01T00:00:00.000Z')
  server.db.prepare(`INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,used_at,created_at)
    VALUES(?,?,?,?,?,?)`).run(randomUUID(), 'mvp-agent', randomUUID(), nowIso(), nowIso(), nowIso())
  const enrolledByToken = await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: admin.cookie })
  assert.equal(enrolledByToken.body.data.registered, false, 'an old heartbeat cannot confirm the latest registration')

  const enrollResponse = await request(server, 'POST', '/api/agent/v1/enroll', {
    body: { nodeId: 'mvp-agent', enrollmentToken: AGENT_TOKEN, protocolVersion: '1.0' },
  })
  assert.equal(enrollResponse.status, 200, enrollResponse.text)
  const agentToken = enrollResponse.body.data.agentToken
  const pendingHeartbeat = await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: admin.cookie })
  assert.equal(pendingHeartbeat.body.data.registered, false)
  const heartbeat = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken,
    body: { nodeId: 'mvp-agent', protocolVersion: '1.0', agentVersion: '1.0.0', provider: { type: 'local-fs', status: '可用' }, configVersion: 0, appliedVersion: 0 },
  })
  assert.equal(heartbeat.status, 200, heartbeat.text)
  const logs = await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: admin.cookie })
  assert.equal(logs.body.data.registered, true)
  server.db.prepare(`INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,used_at,created_at)
    VALUES(?,?,?,?,?,?)`).run(randomUUID(), 'mvp-agent', randomUUID(), nowIso(), null, nowIso())
  const freshInstaller = await request(server, 'GET', '/api/v1/nodes/mvp-agent/installation-logs', { cookie: admin.cookie })
  assert.equal(freshInstaller.body.data.registered, false, 'a new unused installer token starts a new registration attempt')
  const consumed = await request(server, 'POST', '/api/agent-installer/log', {
    body: { nodeId: 'mvp-agent', token: AGENT_TOKEN, message: 'must not persist', sequence: 3 },
  })
  assert.equal(consumed.status, 401)
  assert.equal(consumed.text.includes(AGENT_TOKEN), false)
})

test('log persistence is bounded per node without replacing newer history', async () => {
  const created = await request(server, 'POST', '/api/v1/nodes', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { id: 'bounded-node', name: 'Bounded installer', sourceRoots: [server.source] },
  })
  assert.equal(created.status, 201, created.text)
  const token = created.body.data.enrollmentToken
  for (let sequence = 1; sequence <= MAX_INSTALLATION_LOGS_PER_NODE + 5; sequence += 1) {
    recordInstallationLog(server.db, { nodeId: 'bounded-node', token, message: `bounded step ${sequence}`, sequence })
  }
  const logs = await request(server, 'GET', '/api/v1/nodes/bounded-node/installation-logs', { cookie: admin.cookie })
  assert.equal(logs.body.data.items.length, MAX_INSTALLATION_LOGS_PER_NODE)
  assert.equal(logs.body.data.items[0].sequence, 6)
  assert.equal(logs.body.data.items.at(-1).sequence, MAX_INSTALLATION_LOGS_PER_NODE + 5)
  assert.equal(logs.body.data.items.at(-1).message, `bounded step ${MAX_INSTALLATION_LOGS_PER_NODE + 5}`)
  assert.equal(logs.text.includes(token), false)
})

test('installer log endpoint is rate limited by request IP', async () => {
  server.db.prepare("DELETE FROM rate_limits WHERE key LIKE 'installer-log-ip:%'").run()
  let last
  for (let count = 0; count < 61; count += 1) {
    last = await request(server, 'POST', '/api/agent-installer/log', {
      body: { nodeId: 'bounded-node', token: 'rate-limit-token-that-is-not-valid', message: 'rate test', sequence: count + 1 },
    })
  }
  assert.equal(last.status, 429)
  assert.equal(last.body.code, 'RATE_LIMITED')
  assert.equal(last.text.includes('rate-limit-token-that-is-not-valid'), false)
  server.db.prepare("DELETE FROM rate_limits WHERE key LIKE 'installer-log-ip:%'").run()
})
