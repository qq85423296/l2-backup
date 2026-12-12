import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createUser, login, request, startTestServer } from './helpers.js'
import {
  finalizeResourceDeletionForVersionAck,
  getResourceDeletion,
  requestResourceDeletion,
  resumeNodeDeletions,
  cancelResourceDeletion,
} from '../src/services/resource-deletions.js'
import { snapshotForRunCoordinates } from '../src/services/storage-common.js'
import { enqueueTaskRetentionCleanup } from '../src/services/backup-delete.js'
import { pullConfig } from '../src/services/agent.js'

let server, adminSession, adminAuth

before(async () => {
  server = await startTestServer()
  adminSession = await login(server)
  const admin = server.db.prepare("SELECT * FROM users WHERE email='admin@example.test'").get()
  adminAuth = authFor(admin.id)
})
after(async () => { await server.cleanup() })

function authFor(userId) {
  const row = server.db.prepare('SELECT * FROM users WHERE id=?').get(userId)
  return {
    user: {
      id: row.id, organizationId: row.organization_id, email: row.email,
      name: row.name, role: row.role, status: row.status,
    },
    rawUser: row,
  }
}

function seedFixture({ taskCount = 1, versionCount = 0, locked = false } = {}) {
  const suffix = randomUUID().replaceAll('-', '').slice(0, 16)
  const now = new Date().toISOString()
  const organizationId = adminAuth.user.organizationId
  const nodeId = `node-${suffix}`
  const accountId = `account-${suffix}`
  server.db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,enabled,last_heartbeat,created_at,updated_at)
    VALUES(?,?,?,?,1,NULL,?,?)`).run(nodeId, organizationId, `Node ${suffix}`, JSON.stringify([server.source]), now, now)
  server.db.prepare(`INSERT INTO storage_accounts(
    id,organization_id,name,provider,status,root,config_json,credential_ciphertext,credential_updated_at,credential_version,
    owner_user_id,created_at,updated_at
  ) VALUES(?,?,?,'local-fs','ready',?,'{}','encrypted-test-credential',?,9,?,?,?)`)
    .run(accountId, organizationId, `Account ${suffix}`, server.repository, now, adminAuth.user.id, now, now)
  server.db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(accountId, nodeId)
  const taskIds = []
  const versions = []
  for (let index = 0; index < taskCount; index += 1) {
    const taskId = `task-${suffix}-${index}`
    taskIds.push(taskId)
    server.db.prepare(`INSERT INTO backup_tasks(
      id,organization_id,node_id,name,source_paths,target_account_id,subdirectory,schedule_json,verification,package,
      retention_json,enabled,next_run,created_at,updated_at
    ) VALUES(?,?,?,?,?,?,?,'{}','强核验','pkg','{}',1,?,?,?)`)
      .run(taskId, organizationId, nodeId, `Task ${suffix} ${index}`, JSON.stringify([server.source]), accountId,
        `daily/${suffix}`, now, now, now)
  }
  for (let index = 0; index < versionCount; index += 1) {
    const taskId = taskIds[index % taskIds.length]
    const runId = `run-${suffix}-${index}`
    const versionId = `version-${suffix}-${index}`
    const { accountSnapshot } = snapshotForRunCoordinates(
      server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskId),
      server.db.prepare('SELECT * FROM nodes WHERE id=?').get(nodeId),
      server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId),
    )
    server.db.prepare(`INSERT INTO backup_runs(
      id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,created_at,finished_at,
      target_account_id,provider,account_snapshot_json
    ) VALUES(?,?,?,?,?,'manual','SUCCEEDED','done',0,?,? ,?,'local-fs',?)`)
      .run(runId, organizationId, taskId, nodeId, `occurrence-${runId}`, now, now, accountId, JSON.stringify(accountSnapshot))
    server.db.prepare(`INSERT INTO backup_sets(
      id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,manifest_digest,summary,locked,
      target_account_id,provider,account_snapshot_json
    ) VALUES(?,?,?,?,?,1,1,'强核验',?,'resource deletion fixture',?,?, 'local-fs',?)`)
      .run(versionId, runId, taskId, nodeId, now, `sha256:${'a'.repeat(64)}`, locked && index === 0 ? 1 : 0, accountId,
        JSON.stringify(accountSnapshot))
    versions.push({ id: versionId, runId, taskId })
  }
  return { organizationId, nodeId, accountId, taskIds, versions }
}

function requestDeletion(resourceType, resourceId, auth = adminAuth, deleteContents = resourceType !== 'task') {
  return requestResourceDeletion(server.db, auth, resourceType, resourceId, `req-${randomUUID()}`, { deleteContents })
}

function childrenFor(deletionId) {
  return server.db.prepare('SELECT * FROM backup_delete_requests WHERE parent_request_id=? ORDER BY created_at,id').all(deletionId)
}

function parentFor(resourceType, resourceId) {
  return server.db.prepare('SELECT * FROM resource_delete_requests WHERE resource_type=? AND resource_id=? ORDER BY created_at DESC LIMIT 1')
    .get(resourceType, resourceId)
}

function completeChild(child) {
  const timestamp = new Date().toISOString()
  server.db.prepare("UPDATE backup_delete_requests SET status='SUCCEEDED',error_json=NULL,finished_at=? WHERE id=?")
    .run(timestamp, child.id)
  server.db.prepare('UPDATE backup_sets SET deleted_at=COALESCE(deleted_at,?) WHERE id=?').run(timestamp, child.version_id)
  finalizeResourceDeletionForVersionAck(server.db, child.version_id)
}

function failChild(child, status, error) {
  const timestamp = new Date().toISOString()
  server.db.prepare('UPDATE backup_delete_requests SET status=?,error_json=?,finished_at=? WHERE id=?')
    .run(status, JSON.stringify(error), timestamp, child.id)
  // Even contradictory/external tombstone evidence must not turn a failed child
  // into a successful parent deletion.
  server.db.prepare('UPDATE backup_sets SET deleted_at=COALESCE(deleted_at,?) WHERE id=?').run(timestamp, child.version_id)
  finalizeResourceDeletionForVersionAck(server.db, child.version_id)
}

function assertErrorCode(fn, code, status = 409) {
  assert.throws(fn, error => {
    assert.equal(error.status, status)
    assert.equal(error.code, code)
    return true
  })
}

test('task/account/node without nondeleted versions finalize immediately and retain history rows', () => {
  const taskFixture = seedFixture()
  const taskResult = requestDeletion('task', taskFixture.taskIds[0])
  assert.equal(taskResult.deletion.status, '已完成')
  assert.deepEqual(Object.keys(taskResult.deletion).sort(), ['deleteContents', 'deletionId', 'preserveVersions', 'resourceId', 'resourceType', 'status', 'statusCode'])
  assert.equal(taskResult.deletion.deleteContents, false)
  assert.equal(taskResult.deletion.preserveVersions, true)
  const task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskFixture.taskIds[0])
  assert.ok(task.deleted_at)
  assert.equal(task.enabled, 0)
  assert.equal(task.next_run, null)
  assert.equal(childrenFor(taskResult.deletion.deletionId).length, 0)
  assert.ok(server.db.prepare("SELECT 1 AS ok FROM audit_logs WHERE action='删除备份任务' AND resource=?").get(task.id))
  const taskDto = getResourceDeletion(server.db, adminAuth, taskResult.deletion.deletionId).deletion
  assert.equal(taskDto.resourceType, 'task')
  assert.ok(taskDto.createdAt)
  assert.ok(taskDto.finishedAt)
  assert.equal(taskDto.error, null)

  const accountFixture = seedFixture({ taskCount: 2 })
  const accountResult = requestDeletion('account', accountFixture.accountId)
  assert.equal(accountResult.deletion.status, '已完成')
  const account = server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountFixture.accountId)
  assert.ok(account.deleted_at)
  assert.equal(account.credential_ciphertext, null)
  assert.equal(account.credential_updated_at, null)
  assert.equal(account.credential_version, 0)
  for (const taskId of accountFixture.taskIds) {
    const linked = server.db.prepare('SELECT deleted_at,enabled FROM backup_tasks WHERE id=?').get(taskId)
    assert.ok(linked.deleted_at)
    assert.equal(linked.enabled, 0)
  }
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE id IN (?,?)').get(...accountFixture.taskIds).count, 2)

  const nodeFixture = seedFixture()
  const nodeResult = requestDeletion('node', nodeFixture.nodeId)
  assert.equal(nodeResult.deletion.status, '已完成')
  const node = server.db.prepare('SELECT * FROM nodes WHERE id=?').get(nodeFixture.nodeId)
  assert.ok(node.deleted_at)
  assert.equal(node.enabled, 0)
  assert.ok(server.db.prepare('SELECT deleted_at FROM backup_tasks WHERE id=?').get(nodeFixture.taskIds[0]).deleted_at)
  assert.ok(server.db.prepare("SELECT 1 AS ok FROM audit_logs WHERE action='删除节点' AND resource=?").get(node.id))
})

test('task deleteContents=true linked deletion waits for every version tombstone before finalizing', () => {
  const fixture = seedFixture({ versionCount: 2 })
  const result = requestDeletion('task', fixture.taskIds[0], adminAuth, true)
  const deletionId = result.deletion.deletionId
  assert.equal(result.deletion.status, '删除中')
  const children = childrenFor(deletionId)
  assert.equal(children.length, 2)
  assert.deepEqual(children.map(child => child.version_id).sort(), fixture.versions.map(version => version.id).sort())
  assert.ok(children.every(child => child.reason === 'resource' && child.requester_user_id === adminAuth.user.id))
  assert.ok(children.every(child => server.db.prepare("SELECT type FROM commands WHERE id=?").get(child.command_id).type === 'BACKUP_DELETE'))

  completeChild(children[0])
  assert.equal(parentFor('task', fixture.taskIds[0]).status, 'PENDING')
  assert.equal(server.db.prepare('SELECT deleted_at FROM backup_tasks WHERE id=?').get(fixture.taskIds[0]).deleted_at, null)
  // Tombstones alone are insufficient while another child ACK remains pending.
  server.db.prepare('UPDATE backup_sets SET deleted_at=? WHERE id=?').run(new Date().toISOString(), children[1].version_id)
  finalizeResourceDeletionForVersionAck(server.db, children[1].version_id)
  assert.equal(parentFor('task', fixture.taskIds[0]).status, 'PENDING')
  completeChild(children[1])
  const parent = parentFor('task', fixture.taskIds[0])
  assert.equal(parent.status, 'SUCCEEDED')
  assert.ok(parent.finished_at)
  const task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.taskIds[0])
  assert.ok(task.deleted_at)
  assert.equal(task.enabled, 0)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE task_id=?').get(task.id).count, 2)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_runs WHERE task_id=?').get(task.id).count, 2)
  assert.equal(getResourceDeletion(server.db, adminAuth, deletionId).deletion.status, '已完成')
})

test('account linked deletion finalizes all associated tasks and wipes credentials only after all ACKs', () => {
  const fixture = seedFixture({ taskCount: 2, versionCount: 2 })
  const result = requestDeletion('account', fixture.accountId)
  const children = childrenFor(result.deletion.deletionId)
  assert.equal(children.length, 2)
  completeChild(children[0])
  assert.equal(parentFor('account', fixture.accountId).status, 'PENDING')
  assert.equal(server.db.prepare('SELECT credential_version FROM storage_accounts WHERE id=?').get(fixture.accountId).credential_version, 9)
  completeChild(children[1])
  assert.equal(parentFor('account', fixture.accountId).status, 'SUCCEEDED')
  const account = server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(fixture.accountId)
  assert.ok(account.deleted_at)
  assert.equal(account.credential_ciphertext, null)
  assert.equal(account.credential_updated_at, null)
  assert.equal(account.credential_version, 0)
  for (const taskId of fixture.taskIds) {
    assert.ok(server.db.prepare('SELECT deleted_at FROM backup_tasks WHERE id=?').get(taskId).deleted_at)
  }
})

test('node linked deletion disables and tombstones node and associated tasks after final ACK', () => {
  const fixture = seedFixture({ taskCount: 2, versionCount: 2 })
  const result = requestDeletion('node', fixture.nodeId)
  const children = childrenFor(result.deletion.deletionId)
  completeChild(children[0])
  assert.equal(parentFor('node', fixture.nodeId).status, 'PENDING')
  assert.equal(server.db.prepare('SELECT enabled FROM nodes WHERE id=?').get(fixture.nodeId).enabled, 1)
  completeChild(children[1])
  assert.equal(parentFor('node', fixture.nodeId).status, 'SUCCEEDED')
  const node = server.db.prepare('SELECT * FROM nodes WHERE id=?').get(fixture.nodeId)
  assert.ok(node.deleted_at)
  assert.equal(node.enabled, 0)
  for (const taskId of fixture.taskIds) {
    const task = server.db.prepare('SELECT deleted_at,enabled FROM backup_tasks WHERE id=?').get(taskId)
    assert.ok(task.deleted_at)
    assert.equal(task.enabled, 0)
  }
})

test('FAILED and UNKNOWN children retain resource/tasks and propagate error evidence', () => {
  const failedFixture = seedFixture({ taskCount: 2, versionCount: 2 })
  const failedResult = requestDeletion('account', failedFixture.accountId)
  const failedChildren = childrenFor(failedResult.deletion.deletionId)
  failChild(failedChildren[0], 'FAILED', { code: 'UPSTREAM_FAILED', message: 'remote delete failed' })
  completeChild(failedChildren[1])
  const failedParent = parentFor('account', failedFixture.accountId)
  assert.equal(failedParent.status, 'FAILED')
  assert.deepEqual(JSON.parse(failedParent.error_json), { code: 'UPSTREAM_FAILED', message: 'remote delete failed' })
  assert.equal(server.db.prepare('SELECT deleted_at FROM storage_accounts WHERE id=?').get(failedFixture.accountId).deleted_at, null)
  assert.equal(server.db.prepare('SELECT credential_version FROM storage_accounts WHERE id=?').get(failedFixture.accountId).credential_version, 9)
  for (const taskId of failedFixture.taskIds) {
    assert.equal(server.db.prepare('SELECT deleted_at FROM backup_tasks WHERE id=?').get(taskId).deleted_at, null)
  }
  assert.equal(getResourceDeletion(server.db, adminAuth, failedParent.id).deletion.error.code, 'UPSTREAM_FAILED')

  const unknownFixture = seedFixture({ versionCount: 1 })
  const unknownResult = requestDeletion('node', unknownFixture.nodeId)
  const unknownChild = childrenFor(unknownResult.deletion.deletionId)[0]
  failChild(unknownChild, 'UNKNOWN', { code: 'BACKUP_DELETE_UNKNOWN', message: 'outcome needs reconciliation' })
  const unknownParent = parentFor('node', unknownFixture.nodeId)
  assert.equal(unknownParent.status, 'UNKNOWN')
  assert.equal(JSON.parse(unknownParent.error_json).code, 'BACKUP_DELETE_UNKNOWN')
  assert.equal(server.db.prepare('SELECT deleted_at FROM nodes WHERE id=?').get(unknownFixture.nodeId).deleted_at, null)
  assert.equal(server.db.prepare('SELECT enabled FROM nodes WHERE id=?').get(unknownFixture.nodeId).enabled, 1)
  assert.equal(server.db.prepare('SELECT deleted_at FROM backup_tasks WHERE id=?').get(unknownFixture.taskIds[0]).deleted_at, null)
})

test('locked versions, active runs/restores, duplicate parents and online nodes reject preflight atomically', () => {
  assertErrorCode(() => requestDeletion('invalid', 'resource'), 'RESOURCE_TYPE_INVALID', 400)
  assertErrorCode(() => requestDeletion('task', ''), 'RESOURCE_ID_REQUIRED', 400)

  const locked = seedFixture({ versionCount: 1, locked: true })
  assertErrorCode(() => requestDeletion('task', locked.taskIds[0], adminAuth, true), 'VERSION_LOCKED')
  assert.equal(parentFor('task', locked.taskIds[0]), undefined)
  const preservedLocked = requestDeletion('task', locked.taskIds[0])
  assert.equal(preservedLocked.deletion.status, '已完成')
  assert.equal(server.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(locked.versions[0].id).deleted_at, null)
  assert.equal(childrenFor(preservedLocked.deletion.deletionId).length, 0)

  const activeRun = seedFixture()
  const now = new Date().toISOString()
  server.db.prepare(`INSERT INTO backup_runs(
    id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,created_at,target_account_id,provider
  ) VALUES(?,?,?,?,?,'manual','QUEUED','waiting',0,?,?,'local-fs')`)
    .run(`active-${randomUUID()}`, activeRun.organizationId, activeRun.taskIds[0], activeRun.nodeId,
      `active-${randomUUID()}`, now, activeRun.accountId)
  assertErrorCode(() => requestDeletion('task', activeRun.taskIds[0]), 'RUN_ACTIVE')
  assert.equal(parentFor('task', activeRun.taskIds[0]), undefined)

  const activeRestore = seedFixture({ versionCount: 1 })
  server.db.prepare(`INSERT INTO restore_jobs(
    id,organization_id,version_id,task_id,node_id,target_path,status,operator_user_id,created_at
  ) VALUES(?,?,?,?,?,'restore/active','等待节点受理',?,?)`)
    .run(`restore-${randomUUID()}`, activeRestore.organizationId, activeRestore.versions[0].id, activeRestore.taskIds[0],
      activeRestore.nodeId, adminAuth.user.id, now)
  assertErrorCode(() => requestDeletion('task', activeRestore.taskIds[0]), 'RESTORE_ACTIVE')
  assert.equal(parentFor('task', activeRestore.taskIds[0]), undefined)

  const duplicate = seedFixture({ versionCount: 1 })
  requestDeletion('task', duplicate.taskIds[0], adminAuth, true)
  assertErrorCode(() => requestDeletion('task', duplicate.taskIds[0], adminAuth, true), 'RESOURCE_DELETE_IN_PROGRESS')
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM resource_delete_requests WHERE resource_id=?').get(duplicate.taskIds[0]).count, 1)

  const online = seedFixture()
  server.db.prepare('UPDATE nodes SET last_heartbeat=? WHERE id=?').run(new Date().toISOString(), online.nodeId)
  const onlineResult = requestDeletion('node', online.nodeId)
  assert.equal(onlineResult.deletion.status, '已完成')
  assert.ok(server.db.prepare('SELECT deleted_at FROM nodes WHERE id=?').get(online.nodeId).deleted_at)
})

test('resource scopes, manage permissions and deletion read scope are enforced', async () => {
  const fixture = seedFixture({ versionCount: 1 })
  const outsider = await createUser(server, adminSession, {
    email: `resource-outsider-${randomUUID()}@example.test`, role: 'user', nodeIds: [], accountIds: [],
  })
  const outsiderAuth = authFor(outsider.id)
  assertErrorCode(() => requestDeletion('task', fixture.taskIds[0], outsiderAuth), 'TASK_NOT_FOUND', 404)
  assertErrorCode(() => requestDeletion('account', fixture.accountId, outsiderAuth), 'ACCOUNT_NOT_FOUND', 404)
  assertErrorCode(() => requestDeletion('node', fixture.nodeId, outsiderAuth), 'NODE_NOT_FOUND', 404)

  const owner = await createUser(server, adminSession, {
    email: `resource-owner-${randomUUID()}@example.test`, role: 'user',
    nodeIds: [fixture.nodeId], accountIds: [fixture.accountId],
  })
  const ownerAuth = authFor(owner.id)
  // Owning an account/node does not implicitly transfer an existing task owner.
  assertErrorCode(() => requestDeletion('task', fixture.taskIds[0], ownerAuth), 'TASK_NOT_FOUND', 404)
  const accountResult = requestDeletion('account', fixture.accountId, ownerAuth)
  assert.equal(accountResult.deletion.status, '删除中')
  const nodeFixture = seedFixture({ versionCount: 1 })
  server.db.prepare('UPDATE nodes SET owner_user_id=? WHERE id=?').run(owner.id, nodeFixture.nodeId)
  server.db.prepare('UPDATE storage_accounts SET owner_user_id=? WHERE id=?').run(owner.id, nodeFixture.accountId)
  const nodeResult = requestDeletion('node', nodeFixture.nodeId, ownerAuth)
  assert.equal(nodeResult.deletion.status, '等待节点上线卸载')
  assertErrorCode(() => getResourceDeletion(server.db, outsiderAuth, nodeResult.deletion.deletionId), 'NODE_NOT_FOUND', 404)
})

test('HTTP task deletion defaults to preserve, replays safely, publishes config removal and retains version operations', async () => {
  const fixture = seedFixture({ versionCount: 2 })
  const taskId = fixture.taskIds[0]
  const nodeBefore = server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.nodeId)
  const key = `delete-preserve-${randomUUID()}`
  const deleted = await request(server, 'DELETE', `/api/v1/backup-tasks/${taskId}`, {
    cookie: adminSession.cookie, csrf: adminSession.csrf, key,
  })
  assert.equal(deleted.status, 202, deleted.text)
  assert.equal(deleted.body.data.deletion.status, '已完成')
  assert.equal(deleted.body.data.deletion.deleteContents, false)
  assert.equal(deleted.body.data.deletion.preserveVersions, true)
  const replay = await request(server, 'DELETE', `/api/v1/backup-tasks/${taskId}`, {
    cookie: adminSession.cookie, csrf: adminSession.csrf, key, body: { deleteContents: false },
  })
  assert.equal(replay.status, 202, replay.text)
  assert.equal(replay.headers.get('idempotent-replay'), 'true')
  assert.deepEqual(replay.body.data, deleted.body.data)
  const conflict = await request(server, 'DELETE', `/api/v1/backup-tasks/${taskId}`, {
    cookie: adminSession.cookie, csrf: adminSession.csrf, key, body: { deleteContents: true },
  })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.code, 'IDEMPOTENCY_CONFLICT')

  const task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(taskId)
  assert.ok(task.deleted_at)
  assert.equal(task.enabled, 0)
  assert.equal(task.next_run, null)
  assert.equal(task.planned_next_run, null)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.nodeId).config_version, nodeBefore.config_version + 1)
  const config = pullConfig(server.db, server.db.prepare('SELECT * FROM nodes WHERE id=?').get(fixture.nodeId))
  assert.equal(config.tasks.some(item => item.id === taskId), false)
  assert.equal(childrenFor(deleted.body.data.deletion.deletionId).length, 0)
  assert.equal(server.db.prepare(`SELECT COUNT(*) AS count FROM backup_sets WHERE task_id=? AND deleted_at IS NULL`).get(taskId).count, 2)
  assert.equal(enqueueTaskRetentionCleanup(server.db, taskId), 0)
  assert.equal(server.db.prepare(`SELECT COUNT(*) AS count FROM backup_delete_requests WHERE version_id IN (?,?)`)
    .get(...fixture.versions.map(version => version.id)).count, 0)

  const workspace = await request(server, 'GET', '/api/v1/workspace', { cookie: adminSession.cookie })
  assert.equal(workspace.body.data.tasks.some(item => item.id === taskId), false)
  const retained = workspace.body.data.versions.filter(item => item.taskId === taskId)
  assert.equal(retained.length, 2)
  assert.ok(retained.every(item => item.taskDeleted && item.taskName === task.name))
  const manifest = await request(server, 'GET', `/api/v1/backup-sets/${fixture.versions[0].id}/manifest`, { cookie: adminSession.cookie })
  assert.equal(manifest.status, 200, manifest.text)
  const restored = await request(server, 'POST', `/api/v1/backup-sets/${fixture.versions[0].id}/restore-jobs`, {
    cookie: adminSession.cookie, csrf: adminSession.csrf, body: { targetPath: `restore/${randomUUID()}` }, key: `restore-${randomUUID()}`,
  })
  assert.equal(restored.status, 202, restored.text)
  const individuallyDeleted = await request(server, 'DELETE', `/api/v1/backup-sets/${fixture.versions[1].id}`, {
    cookie: adminSession.cookie, csrf: adminSession.csrf,
  })
  assert.equal(individuallyDeleted.status, 202, individuallyDeleted.text)
  assert.equal(server.db.prepare("SELECT type FROM commands WHERE id=?").get(individuallyDeleted.body.data.commandId).type, 'BACKUP_DELETE')

  const detail = getResourceDeletion(server.db, adminAuth, deleted.body.data.deletion.deletionId).deletion
  assert.equal(detail.deleteContents, false)
  assert.equal(detail.preserveVersions, true)
  const auditRow = server.db.prepare("SELECT * FROM audit_logs WHERE action='删除备份任务' AND resource=? ORDER BY created_at DESC LIMIT 1").get(taskId)
  assert.equal(auditRow.result, '已删除（保留版本）')
  assert.equal(JSON.parse(auditRow.details_json).deleteContents, false)
  assert.equal(JSON.parse(auditRow.details_json).preserveVersions, true)
})

test('task deleteContents=true FAILED or UNKNOWN retains the task', () => {
  for (const status of ['FAILED', 'UNKNOWN']) {
    const fixture = seedFixture({ versionCount: 1 })
    const result = requestDeletion('task', fixture.taskIds[0], adminAuth, true)
    failChild(childrenFor(result.deletion.deletionId)[0], status, { code: `CHILD_${status}`, message: status })
    assert.equal(parentFor('task', fixture.taskIds[0]).status, status)
    assert.equal(server.db.prepare('SELECT deleted_at FROM backup_tasks WHERE id=?').get(fixture.taskIds[0]).deleted_at, null)
  }
})

test('node deletion waits for delivered runs before creating an uninstall command', () => {
  const fixture = seedFixture()
  server.db.prepare('UPDATE nodes SET last_heartbeat=? WHERE id=?').run(new Date().toISOString(), fixture.nodeId)
  const timestamp = new Date().toISOString()
  server.db.prepare("UPDATE nodes SET agent_token_hash='pending-agent-token' WHERE id=?").run(fixture.nodeId)
  const runId = `running-${randomUUID()}`
  server.db.prepare(`INSERT INTO backup_runs(
    id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,created_at,target_account_id,provider
  ) VALUES(?,?,?,?,?,'manual','RUNNING','执行中',0,?,?,'local-fs')`)
    .run(runId, fixture.organizationId, fixture.taskIds[0], fixture.nodeId, `occurrence-${runId}`, timestamp, fixture.accountId)
  const result = requestDeletion('node', fixture.nodeId, adminAuth, false)
  assert.equal(result.deletion.status, '等待节点上线卸载')
  assert.equal(server.db.prepare('SELECT cancel_requested FROM backup_runs WHERE id=?').get(runId).cancel_requested, 1)
  assert.equal(server.db.prepare("SELECT COUNT(*) AS count FROM commands WHERE type='UNINSTALL' AND node_id=?").get(fixture.nodeId).count, 0)
  assert.match(server.db.prepare('SELECT steps_json FROM resource_delete_requests WHERE id=?').get(result.deletion.deletionId).steps_json, /等待在途任务/)
  server.db.prepare("UPDATE backup_runs SET status='FAILED',finished_at=? WHERE id=?").run(new Date().toISOString(), runId)
  resumeNodeDeletions(server.db, fixture.nodeId)
  assert.equal(server.db.prepare("SELECT COUNT(*) AS count FROM commands WHERE type='UNINSTALL' AND node_id=?").get(fixture.nodeId).count, 1)
})

test('account and node deletion still ACK-delete versions retained by a tombstoned task', () => {
  for (const resourceType of ['account', 'node']) {
    const fixture = seedFixture({ versionCount: 1 })
    requestDeletion('task', fixture.taskIds[0])
    const resourceId = resourceType === 'account' ? fixture.accountId : fixture.nodeId
    const result = requestDeletion(resourceType, resourceId)
    if (resourceType === 'node') assert.equal(result.deletion.status, '等待节点上线卸载')
    else assert.equal(result.deletion.status, '删除中')
    const children = childrenFor(result.deletion.deletionId)
    assert.equal(children.length, 1)
    completeChild(children[0])
    assert.equal(parentFor(resourceType, resourceId).status, 'SUCCEEDED')
    assert.ok(server.db.prepare('SELECT deleted_at FROM backup_sets WHERE id=?').get(fixture.versions[0].id).deleted_at)
  }
})

test('offline node with zero current tasks can finish deletion while preserving unknown remote outcome', () => {
  const fixture = seedFixture()
  const runId = `offline-running-${randomUUID()}`
  server.db.prepare(`INSERT INTO backup_runs(
    id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,created_at,target_account_id,provider
  ) VALUES(?,?,?,?,?,'manual','RUNNING','Agent 已受理',0,?,?,'local-fs')`)
    .run(runId, fixture.organizationId, fixture.taskIds[0], fixture.nodeId, `occurrence-${runId}`, new Date().toISOString(), fixture.accountId)
  server.db.exec('PRAGMA foreign_keys = OFF')
  server.db.prepare('DELETE FROM backup_tasks WHERE id=?').run(fixture.taskIds[0])
  server.db.exec('PRAGMA foreign_keys = ON')
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_tasks WHERE node_id=?').get(fixture.nodeId).count, 0)
  const result = requestResourceDeletion(server.db, adminAuth, 'node', fixture.nodeId, `req-${randomUUID()}`, {
    deleteContents: false, uninstall: false,
  })
  assert.equal(result.deletion.statusCode, 'SUCCEEDED')
  const run = server.db.prepare('SELECT status,stage,message FROM backup_runs WHERE id=?').get(runId)
  assert.equal(run.status, 'CANCELLED')
  assert.match(run.stage, /远端结果未知/)
  assert.match(run.message, /远端执行结果未知/)
  assert.ok(server.db.prepare('SELECT deleted_at FROM nodes WHERE id=?').get(fixture.nodeId).deleted_at)
  assert.equal(server.db.prepare("SELECT COUNT(*) AS count FROM commands WHERE type='UNINSTALL' AND node_id=?").get(fixture.nodeId).count, 0)
})

test('cancelling a pending node deletion permits a fresh choice without touching node data', () => {
  const fixture = seedFixture()
  server.db.prepare("UPDATE nodes SET agent_token_hash='pending-uninstall-token' WHERE id=?").run(fixture.nodeId)
  const pending = requestDeletion('node', fixture.nodeId)
  const cancelled = cancelResourceDeletion(server.db, adminAuth, pending.deletion.deletionId, `req-${randomUUID()}`)
  assert.equal(cancelled.deletion.statusCode, 'CANCELLED')
  assert.equal(cancelled.deletion.status, '已取消')
  assert.equal(server.db.prepare('SELECT deleted_at FROM nodes WHERE id=?').get(fixture.nodeId).deleted_at, null)
  const fresh = requestResourceDeletion(server.db, adminAuth, 'node', fixture.nodeId, `req-${randomUUID()}`, {
    deleteContents: false, uninstall: false,
  })
  assert.equal(fresh.deletion.statusCode, 'SUCCEEDED')
})
