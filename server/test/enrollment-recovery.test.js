import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import os from 'node:os'
import { mkdtemp, rm, stat } from 'node:fs/promises'
import { openDatabase } from '../src/db.js'
import { sha256 } from '../src/lib/crypto.js'
import { enroll, authenticateAgent, heartbeat } from '../src/services/agent.js'
import { BackupAgent } from '../../agent/src/agent.js'
import { ControlClient } from '../../agent/src/control-client.js'

function fixture(t) {
  const db = openDatabase(':memory:')
  t.after(() => db.close())
  const now = new Date().toISOString()
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES (?,?,?)').run('org', 'test', now)
  db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,created_at,updated_at,last_heartbeat,status)
    VALUES (?,?,?, ?,?,?,?,'在线')`).run('node', 'org', 'test', '[]', now, now, now)
  function addToken(token) {
    db.prepare('INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)')
      .run(token, 'node', sha256(token), '2999-01-01T00:00:00.000Z', now)
  }
  addToken('test-enrollment-token')
  const body = { nodeId: 'node', protocolVersion: '1.0', enrollmentToken: 'test-enrollment-token', enrollmentNonce: 'a'.repeat(64) }
  return { db, body, addToken }
}

function authenticatedHeartbeat(db, agentToken) {
  const body = { nodeId: 'node', protocolVersion: '1.0', provider: { type: 'local-fs', status: '可用' } }
  const node = authenticateAgent(db, { headers: { authorization: `Bearer ${agentToken}` } }, body)
  return heartbeat(db, node, body)
}

test('lost enrollment response recovers the same credential, and only authenticated heartbeat confirms registration', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-01-01T00:00:00.000Z') })
  const { db, body } = fixture(t)
  const first = enroll(db, body)
  let node = db.prepare('SELECT * FROM nodes WHERE id=?').get('node')
  assert.equal(node.last_heartbeat, null)
  assert.equal(node.status, '待注册')
  const usedAt = db.prepare('SELECT used_at FROM enrollment_tokens').get().used_at
  assert.deepEqual(enroll(db, body), first)
  assert.equal(db.prepare('SELECT used_at FROM enrollment_tokens').get().used_at, usedAt)
  assert.throws(() => authenticatedHeartbeat(db, 'invalid-agent-token-123456'), { code: 'AGENT_AUTH_REQUIRED' })
  assert.equal(db.prepare('SELECT last_heartbeat FROM nodes').get().last_heartbeat, null)
  authenticatedHeartbeat(db, first.agentToken)
  node = db.prepare('SELECT * FROM nodes').get()
  assert.equal(node.status, '在线')
  assert.equal(node.last_heartbeat, usedAt)
  assert.deepEqual(enroll(db, body), first)
  assert.equal(db.prepare('SELECT last_heartbeat FROM nodes').get().last_heartbeat, node.last_heartbeat)
  // Expiry gates initial use. Possession of the bound attempt still recovers an
  // issued credential after expiry, including a process restart much later.
  db.prepare("UPDATE enrollment_tokens SET expires_at='2000-01-01T00:00:00.000Z'").run()
  assert.deepEqual(enroll(db, body), first)
})

test('consumed token cannot take over a node without its bound nonce or after rotation/revocation', (t) => {
  const { db, body, addToken } = fixture(t)
  const first = enroll(db, body)
  for (const enrollmentNonce of [undefined, 'b'.repeat(64)]) {
    assert.throws(() => enroll(db, { ...body, enrollmentNonce }), { code: 'ENROLLMENT_INVALID' })
  }
  for (const enrollmentNonce of [null, '', 123, 'short']) {
    assert.throws(() => enroll(db, { ...body, enrollmentNonce }), { code: 'ENROLLMENT_NONCE_INVALID' })
  }
  assert.throws(() => enroll(db, { ...body, nodeId: 'another' }), { code: 'ENROLLMENT_INVALID' })
  db.prepare('UPDATE nodes SET enabled=0').run()
  assert.throws(() => enroll(db, body), { code: 'NODE_DISABLED' })
  db.prepare('UPDATE nodes SET enabled=1').run()
  addToken('new-enrollment-token')
  const rotated = enroll(db, { ...body, enrollmentToken: 'new-enrollment-token' })
  assert.notEqual(rotated.agentToken, first.agentToken)
  assert.throws(() => enroll(db, body), { code: 'ENROLLMENT_INVALID' })
  assert.throws(() => authenticatedHeartbeat(db, first.agentToken), { code: 'AGENT_AUTH_REQUIRED' })
  db.prepare('UPDATE nodes SET agent_token_hash=NULL').run()
  assert.throws(() => enroll(db, { ...body, enrollmentToken: 'new-enrollment-token' }), { code: 'ENROLLMENT_INVALID' })
})

test('legacy enrollment stays one-time, and unused expired enrollment remains rejected', (t) => {
  const { db, body, addToken } = fixture(t)
  const legacy = { ...body, enrollmentNonce: undefined }
  assert.ok(enroll(db, legacy).agentToken)
  assert.throws(() => enroll(db, legacy), { code: 'ENROLLMENT_INVALID' })
  assert.throws(() => enroll(db, body), { code: 'ENROLLMENT_INVALID' })
  addToken('expired-token')
  db.prepare("UPDATE enrollment_tokens SET expires_at='2000-01-01T00:00:00.000Z' WHERE id='expired-token'").run()
  assert.throws(() => enroll(db, { ...body, enrollmentToken: 'expired-token' }), { code: 'ENROLLMENT_INVALID' })
})

test('Agent persists nonce before sending and recovers after lost response and identity write failure across restarts', async (t) => {
  const { db, body } = fixture(t)
  const directory = await mkdtemp(path.join(os.tmpdir(), 'enrollment-recovery-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const config = { nodeId: 'node', controlUrl: 'http://control.invalid', stateDir: directory, enrollmentToken: body.enrollmentToken }
  const attempts = []
  let dropResponse = true
  let issuedToken
  const createAgent = async () => {
    const controlClient = new ControlClient({ baseUrl: config.controlUrl, getToken: () => null, fetchImpl: async (url, options) => {
      assert.equal(url, 'http://control.invalid/api/agent/v1/enroll')
      const requestBody = JSON.parse(options.body)
      attempts.push(requestBody)
      const persisted = agent.state.snapshot().enrollmentAttempt
      assert.equal(persisted.nonce, requestBody.enrollmentNonce)
      assert.equal(persisted.tokenHash, sha256(body.enrollmentToken))
      assert.equal(JSON.stringify(persisted).includes(body.enrollmentToken), false)
      const response = enroll(db, requestBody)
      issuedToken ||= response.agentToken
      assert.equal(response.agentToken, issuedToken)
      if (dropResponse) { dropResponse = false; throw new Error('response lost after commit') }
      return new Response(JSON.stringify({ code: 'OK', data: response }))
    } })
    const agent = new BackupAgent({ config, controlClient })
    await agent.state.init()
    t.after(() => agent.state.database.close())
    return agent
  }
  let agent = await createAgent()
  await assert.rejects(agent.enroll(), { code: 'CONTROL_UNREACHABLE' })
  assert.equal(agent.state.getIdentity(), null)
  agent = await createAgent()
  agent.state.saveIdentity = async () => { throw new Error('identity write failure') }
  await assert.rejects(agent.enroll(), /identity write failure/)
  agent = await createAgent()
  await agent.enroll()
  assert.equal(agent.state.getIdentity().agentToken, issuedToken)
  assert.equal(new Set(attempts.map(attempt => attempt.enrollmentNonce)).size, 1)
  assert.equal((await stat(path.join(directory, 'local.db'))).mode & 0o777, 0o600)
  assert.equal((await stat(path.join(directory, 'identity.json'))).mode & 0o777, 0o600)
  await agent.enroll()
  assert.equal(attempts.length, 3)
  authenticatedHeartbeat(db, agent.state.getIdentity().agentToken)
})

test('Agent binds recovery secret to node, control origin and token, and never sends before persistence succeeds', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'enrollment-binding-'))
  const config = { nodeId: 'node', controlUrl: 'http://control.invalid', stateDir: directory, enrollmentToken: 'one-time-test-token' }
  let calls = 0
  const agent = new BackupAgent({ config, controlClient: { async enroll() { calls += 1 } } })
  await agent.state.init()
  t.after(async () => { agent.state.database.close(); await rm(directory, { recursive: true, force: true }) })
  const scope = { nodeId: config.nodeId, controlUrl: config.controlUrl, tokenHash: sha256(config.enrollmentToken) }
  const first = await agent.state.prepareEnrollment(scope)
  assert.equal(await agent.state.prepareEnrollment(scope), first)
  const anotherNode = await agent.state.prepareEnrollment({ ...scope, nodeId: 'another-node' })
  assert.notEqual(anotherNode, first)
  const anotherOrigin = await agent.state.prepareEnrollment({ ...scope, controlUrl: 'https://control.invalid' })
  assert.notEqual(anotherOrigin, anotherNode)
  const anotherToken = await agent.state.prepareEnrollment({ ...scope, tokenHash: sha256('rotated-token') })
  assert.notEqual(anotherToken, anotherOrigin)
  agent.state.persistState = () => { throw new Error('state write failure') }
  await assert.rejects(agent.enroll(), /state write failure/)
  assert.equal(calls, 0)
})
