import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { bootstrapAccountId, createUser, login, startTestServer, validTask } from './helpers.js'
import { transaction } from '../src/db.js'
import { createTask } from '../src/services/control.js'
import { exportRunEvents, listRunEvents, reconcileRun, updateTask } from '../src/services/user-operations.js'

let server
let adminSession
let admin
let accountId
let outsiderOutOfScope

function authForUser(row) {
  return {
    user: {
      id: row.id,
      organizationId: row.organization_id,
      email: row.email,
      name: row.name,
      role: row.role,
    },
  }
}

function authById(id) {
  return authForUser(server.db.prepare('SELECT id,organization_id,email,name,role FROM users WHERE id=?').get(id))
}

function expectApiError(code, callback) {
  assert.throws(callback, error => {
    assert.equal(error.code, code, error.stack)
    return true
  })
}

function makeTask(overrides = {}) {
  const body = validTask(server, { name: `用户操作任务-${randomUUID()}`, targetAccountId: accountId, ...overrides })
  const result = createTask(server.db, admin, body, `req_create_${randomUUID()}`)
  return { body, task: result.task }
}

function applicableTask(overrides = {}) {
  const fixture = makeTask(overrides)
  const node = server.db.prepare('SELECT * FROM nodes WHERE id=?').get(fixture.task.nodeId)
  server.db.prepare(`UPDATE backup_tasks SET desired_version=?,applied_version=?,apply_requested=1,
    config_status='已应用',enabled=0 WHERE id=?`).run(node.config_version, node.config_version, fixture.task.id)
  server.db.prepare('UPDATE nodes SET applied_version=MAX(applied_version,?) WHERE id=?').run(node.config_version, node.id)
  return {
    ...fixture,
    task: server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id),
    node: server.db.prepare('SELECT * FROM nodes WHERE id=?').get(node.id),
  }
}

function makeRun(events = [], { status = 'QUEUED', commandStatus = 'PENDING' } = {}) {
  const { task } = makeTask({ name: `事件任务-${randomUUID()}` })
  const id = randomUUID()
  const timestamp = new Date().toISOString()
  const account = server.db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(task.targetAccountId)
  const snapshot = JSON.stringify({ initiatorUserId: admin.user.id, profile: null, rootRef: account.root, authGeneration: 0 })
  server.db.prepare(`INSERT INTO backup_runs(id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,
    config_version,message,created_at,target_account_id,provider,account_snapshot_json,initiator_user_id,manual_only)
    VALUES(?,?,?,?,?,'manual',?,'等待对账',?,'',?,?,?,?,?,?)`)
    .run(id, task.organization_id || server.db.prepare('SELECT organization_id FROM backup_tasks WHERE id=?').get(task.id).organization_id,
      task.id, task.nodeId || task.node_id, `manual:${id}`, status, task.appliedVersion || task.applied_version || 0, timestamp,
      account.id, account.provider, snapshot, admin.user.id, task.manualOnly ? 1 : 0)
  const commandId = randomUUID()
  server.db.prepare(`INSERT INTO commands(id,node_id,run_id,type,payload_json,status,created_at,completed_at)
    VALUES(?,?,?,'BACKUP_RUN','{}',?,?,?)`)
    .run(commandId, task.nodeId || task.node_id, id, commandStatus, timestamp,
      ['COMPLETED', 'FAILED', 'UNKNOWN', 'CANCELLED'].includes(commandStatus) ? timestamp : null)
  const run = server.db.prepare('SELECT * FROM backup_runs WHERE id=?').get(id)
  for (const event of events) insertEvent(run, event)
  return server.db.prepare('SELECT * FROM backup_runs WHERE id=?').get(id)
}

function insertEvent(run, { sequence, type = 'PROGRESS', payload = {}, occurredAt } = {}) {
  server.db.prepare(`INSERT INTO run_events(id,node_id,run_id,sequence,event_type,occurred_at,payload_json,event_hash,received_at)
    VALUES(?,?,?,?,?,?,?,?,?)`)
    .run(randomUUID(), run.node_id, run.id, sequence, type, occurredAt || new Date(Date.now() + sequence * 1000).toISOString(),
      JSON.stringify(payload), `test-hash-${run.id}-${sequence}`, new Date().toISOString())
}

function successPayload(runId) {
  return {
    versionId: runId,
    createdAt: new Date().toISOString(),
    sizeBytes: 1024,
    fileCount: 2,
    verification: '强核验',
    manifestDigest: `sha256:${'a'.repeat(64)}`,
    summary: '对账测试终态证据',
  }
}

before(async () => {
  server = await startTestServer()
  adminSession = await login(server)
  admin = authById(server.db.prepare('SELECT id FROM users WHERE email=?').get('admin@example.test').id)
  accountId = await bootstrapAccountId(server)
  const outsider = await createUser(server, adminSession, {
    email: 'events-outsider@example.test', role: 'user', nodeIds: [],
  })
  outsiderOutOfScope = authById(outsider.id)
})

after(async () => { await server.cleanup() })

test('任务修订复用校验、If-Match、三版本、差异、不可变修订与审计', () => {
  const fixture = applicableTask({ name: '修订前任务' })
  const expected = fixture.task.desired_version
  const result = updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body,
    ifMatch: `"v${expected}"`,
    name: '修订后任务',
    subdirectory: 'after-revision',
    schedule: { frequency: 'weekly', time: '04:45', weekday: 2 },
    retention: { keepLast: 8, minDays: 30, protectLatest: false },
  }, 'req_revision_success')

  assert.equal(result.task.name, '修订后任务')
  assert.equal(result.revision, fixture.task.revision + 1)
  assert.equal(result.nodeConfigVersion, fixture.node.config_version + 1)
  assert.equal(result.desiredVersion, fixture.node.config_version + 1)
  assert.equal(result.appliedVersion, expected)
  assert.deepEqual(result.versions, {
    nodeConfigVersion: fixture.node.config_version + 1,
    desiredVersion: fixture.node.config_version + 1,
    appliedVersion: expected,
  })
  assert.deepEqual(result.changedFields.sort(), ['name', 'retention', 'schedule', 'subdirectory'].sort())
  assert.equal(result.changes.name.before, '修订前任务')
  assert.equal(result.changes.name.after, '修订后任务')
  assert.equal(result.changes.schedule.after.weekday, 2)
  assert.equal(result.task.enabled, false)
  assert.equal(result.task.nextRun, null)
  assert.ok(Date.parse(result.task.plannedNextRun))
  assert.equal(result.task.configStatus, '待应用')

  const stored = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id)
  assert.equal(stored.apply_requested, 1)
  assert.equal(stored.enabled, 0)
  assert.equal(stored.next_run, null)
  assert.equal(stored.desired_version, result.desiredVersion)
  assert.equal(stored.applied_version, expected)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.node.id).config_version, result.nodeConfigVersion)
  const revision = server.db.prepare('SELECT * FROM backup_task_revisions WHERE task_id=? AND revision=?').get(fixture.task.id, result.revision)
  assert.equal(JSON.parse(revision.config_json).subdirectory, 'after-revision')
  assert.equal(JSON.parse(revision.config_json).nodeId, fixture.task.node_id)
  const audit = server.db.prepare("SELECT * FROM audit_logs WHERE action='修订备份任务' AND request_id=?").get('req_revision_success')
  assert.ok(audit)
  assert.equal(audit.resource, fixture.task.id)
  assert.equal(JSON.parse(audit.details_json).after.desiredVersion, result.desiredVersion)
})

test('runtime 修订只允许 filters/retention，来源路径不可变且失败不产生写入', () => {
  const fixture = applicableTask({ name: '运行配置修订' })
  const filters = {
    include: ['**/*.txt'], exclude: ['**/*.tmp'], maxFileSizeBytes: 2048,
    stableWindowMs: 1000, watchEnabled: false, watchDebounceMs: 5000,
  }
  const retention = { keepLast: 5, minDays: 30, protectLatest: false }
  const result = updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body,
    revisionScope: 'runtime',
    ifMatch: String(fixture.task.desired_version),
    filters,
    retention,
  }, 'req_runtime_filters_retention')
  assert.deepEqual(result.changedFields.sort(), ['filters', 'retention'])
  assert.deepEqual(result.task.filters, filters)
  assert.deepEqual(result.task.retention, retention)
  assert.equal(result.revision, fixture.task.revision + 1)
  assert.equal(result.nodeConfigVersion, fixture.node.config_version + 1)
  assert.equal(result.enqueued, 0)
  const revision = server.db.prepare('SELECT config_json FROM backup_task_revisions WHERE task_id=? AND revision=?')
    .get(fixture.task.id, result.revision)
  assert.deepEqual(JSON.parse(revision.config_json).filters, filters)
  assert.deepEqual(JSON.parse(revision.config_json).retention, retention)

  const beforeTask = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id)
  const beforeNodeVersion = server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.node.id).config_version
  const beforeAudits = server.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count
  assert.throws(() => updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body,
    revisionScope: 'runtime',
    ifMatch: String(result.desiredVersion),
    filters,
    retention,
    sourcePaths: [server.source],
  }, 'req_runtime_source_immutable'), error => {
    assert.equal(error.status, 400)
    assert.equal(error.code, 'TASK_FIELD_IMMUTABLE')
    assert.deepEqual(error.details?.fields, ['sourcePaths'])
    return true
  })
  assert.deepEqual(server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id), beforeTask)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.node.id).config_version, beforeNodeVersion)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count, beforeAudits)
})

test('任务修订拒绝缺失/过期版本、启用任务、越权与越界配置，失败不推进版本', async () => {
  const fixture = applicableTask()
  const version = fixture.task.desired_version
  expectApiError('IF_MATCH_REQUIRED', () => updateTask(server.db, admin, fixture.task.id, fixture.body, 'req_missing_match'))
  expectApiError('DESIRED_VERSION_CONFLICT', () => updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body, ifMatch: String(version + 1),
  }, 'req_stale_match'))
  server.db.prepare('UPDATE backup_tasks SET enabled=1 WHERE id=?').run(fixture.task.id)
  expectApiError('TASK_NOT_PAUSED', () => updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body, ifMatch: String(version),
  }, 'req_enabled_revision'))
  server.db.prepare('UPDATE backup_tasks SET enabled=0 WHERE id=?').run(fixture.task.id)
  expectApiError('SOURCE_OUTSIDE_GRANT', () => updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body, ifMatch: String(version), sourcePaths: ['/etc/passwd'],
  }, 'req_invalid_revision'))
  const timestamp = new Date().toISOString()
  server.db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,created_at,updated_at)
    SELECT 'revision-target-node',organization_id,'修订目标节点',source_roots,?,? FROM nodes WHERE id=?`)
    .run(timestamp, timestamp, fixture.task.node_id)
  server.db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(accountId, 'revision-target-node')
  expectApiError('TASK_NODE_IMMUTABLE', () => updateTask(server.db, admin, fixture.task.id, {
    ...fixture.body, ifMatch: String(version), nodeId: 'revision-target-node',
  }, 'req_move_revision'))
  const outsiderUser = await createUser(server, adminSession, { email: 'revision-outsider@example.test', role: 'user' })
  expectApiError('TASK_NOT_FOUND', () => updateTask(server.db, authById(outsiderUser.id), fixture.task.id, {
    ...fixture.body, ifMatch: String(version), name: '只读用户不能修订',
  }, 'req_forbidden_revision'))
  const task = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id)
  assert.equal(task.desired_version, version)
  assert.equal(task.revision, fixture.task.revision)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.node.id).config_version, fixture.node.config_version)
  assert.equal(server.db.prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE request_id LIKE 'req_%revision' OR request_id='req_stale_match'").get().count, 0)
})

test('任务修订业务写入与审计同事务回滚', () => {
  const fixture = applicableTask({ name: '审计失败必须回滚' })
  const beforeTask = server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id)
  const beforeAudit = server.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count
  server.db.exec("CREATE TRIGGER reject_user_operation_audit BEFORE INSERT ON audit_logs WHEN NEW.action='修订备份任务' BEGIN SELECT RAISE(ABORT,'audit rejected'); END")
  try {
    assert.throws(() => updateTask(server.db, admin, fixture.task.id, {
      ...fixture.body, ifMatch: String(fixture.task.desired_version), name: '不能留下的修订',
    }, 'req_revision_rollback'), /audit rejected/)
  } finally {
    server.db.exec('DROP TRIGGER reject_user_operation_audit')
  }
  assert.deepEqual(server.db.prepare('SELECT * FROM backup_tasks WHERE id=?').get(fixture.task.id), beforeTask)
  assert.equal(server.db.prepare('SELECT config_version FROM nodes WHERE id=?').get(fixture.node.id).config_version, fixture.node.config_version)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_task_revisions WHERE task_id=?').get(fixture.task.id).count, 1)
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count, beforeAudit)
})

test('运行事件 limit/cursor 稳定升序分页、跨 run 游标拒绝与权限 scope', async () => {
  const run = makeRun([{ sequence: 1 }, { sequence: 2 }, { sequence: 4 }])
  const first = listRunEvents(server.db, admin, run.id, { limit: 2 })
  assert.deepEqual(first.items.map(item => item.sequence), [1, 2])
  assert.equal(first.hasMore, true)
  assert.ok(first.nextCursor)
  insertEvent(run, { sequence: 3 })
  insertEvent(run, { sequence: 5 })
  const second = listRunEvents(server.db, admin, run.id, { limit: '2', cursor: first.nextCursor })
  assert.deepEqual(second.items.map(item => item.sequence), [3, 4])
  assert.equal(second.hasMore, true)
  const third = listRunEvents(server.db, admin, run.id, { limit: 2, cursor: second.nextCursor })
  assert.deepEqual(third.items.map(item => item.sequence), [5])
  assert.equal(third.hasMore, false)
  assert.equal(third.nextCursor, null)
  for (const limit of [0, 101, 1.5, 'abc']) expectApiError('LIMIT_INVALID', () => listRunEvents(server.db, admin, run.id, { limit }))
  expectApiError('CURSOR_INVALID', () => listRunEvents(server.db, admin, run.id, { cursor: 'not-a-cursor' }))
  const other = makeRun([{ sequence: 1 }])
  expectApiError('CURSOR_INVALID', () => listRunEvents(server.db, admin, other.id, { cursor: first.nextCursor }))
  expectApiError('RUN_NOT_FOUND', () => listRunEvents(server.db, outsiderOutOfScope, run.id, { limit: 2 }))
  expectApiError('RUN_NOT_FOUND', () => exportRunEvents(server.db, outsiderOutOfScope, run.id))

  const insider = await createUser(server, adminSession, { email: 'events-insider@example.test', role: 'user' })
  const ownedRun = server.db.prepare('SELECT task_id,node_id,target_account_id FROM backup_runs WHERE id=?').get(run.id)
  server.db.prepare('UPDATE backup_tasks SET owner_user_id=? WHERE id=?').run(insider.id, ownedRun.task_id)
  server.db.prepare('UPDATE nodes SET owner_user_id=? WHERE id=?').run(insider.id, ownedRun.node_id)
  server.db.prepare('UPDATE storage_accounts SET owner_user_id=? WHERE id=?').run(insider.id, ownedRun.target_account_id)
  const viewer = authById(insider.id)
  assert.deepEqual(listRunEvents(server.db, viewer, run.id, { limit: 1 }).items.map(item => item.sequence), [1])
  assert.equal(reconcileRun(server.db, viewer, run.id).readOnly, true)
})

test('事件导出权限、稳定顺序、10000 硬上限与 CSV', () => {
  const run = makeRun()
  transaction(server.db, () => {
    for (let sequence = 1; sequence <= 10001; sequence += 1) insertEvent(run, { sequence, payload: { sequence } })
  })
  const result = exportRunEvents(server.db, admin, run.id)
  assert.equal(result.items.length, 10000)
  assert.equal(result.count, 10000)
  assert.equal(result.items[0].sequence, 1)
  assert.equal(result.items.at(-1).sequence, 10000)
  assert.equal(result.truncated, true)
  assert.equal(result.hasMore, true)
  assert.ok(result.nextCursor)
  assert.equal(result.csv.split('\n').length, 10001)
  assert.ok(result.csv.startsWith('\uFEFF"runId"'))
  expectApiError('EXPORT_LIMIT_INVALID', () => exportRunEvents(server.db, admin, run.id, { limit: 10001 }))
})

test('离线对账只读：连续事件、缺口后终态、UNKNOWN 差异与建议', () => {
  const run = makeRun([
    { sequence: 1, type: 'RUN_STARTED' },
    { sequence: 2, type: 'RUN_UNKNOWN', payload: { message: '上传结果未知' } },
    { sequence: 4, type: 'RUN_SUCCEEDED', payload: successPayload('placeholder') },
  ], { status: 'UNKNOWN', commandStatus: 'UNKNOWN' })
  server.db.prepare('UPDATE run_events SET payload_json=? WHERE run_id=? AND sequence=4')
    .run(JSON.stringify(successPayload(run.id)), run.id)
  const snapshot = () => ({
    run: server.db.prepare('SELECT * FROM backup_runs WHERE id=?').get(run.id),
    command: server.db.prepare('SELECT * FROM commands WHERE run_id=?').get(run.id),
    events: server.db.prepare('SELECT * FROM run_events WHERE run_id=? ORDER BY sequence').all(run.id),
    versions: server.db.prepare('SELECT * FROM backup_sets WHERE run_id=?').all(run.id),
    audits: server.db.prepare('SELECT COUNT(*) AS count FROM audit_logs').get().count,
  })
  const before = snapshot()
  const report = reconcileRun(server.db, admin, run.id)
  assert.equal(report.readOnly, true)
  assert.equal(report.run.id, run.id)
  assert.equal(report.command.status, 'UNKNOWN')
  assert.deepEqual(report.continuousEvents.map(event => event.sequence), [1, 2])
  assert.deepEqual(report.deferredEvents.map(event => event.sequence), [4])
  assert.deepEqual(report.gaps, [{ from: 3, to: 3 }])
  assert.equal(report.highestContiguousSequence, 2)
  assert.equal(report.terminalEvent, null)
  assert.equal(report.unknownEvent.sequence, 2)
  assert.ok(report.differences.some(item => item.code === 'EVENT_SEQUENCE_GAP'))
  assert.ok(report.differences.some(item => item.code === 'DEFERRED_TERMINAL_EVENT'))
  assert.ok(report.recommendations.some(item => item.includes('禁止自动重试')))
  assert.deepEqual(snapshot(), before)

  insertEvent(run, { sequence: 3, type: 'PROGRESS' })
  const withTerminal = reconcileRun(server.db, admin, run.id)
  assert.deepEqual(withTerminal.continuousEvents.map(event => event.sequence), [1, 2, 3, 4])
  assert.equal(withTerminal.terminalEvent.sequence, 4)
  assert.equal(withTerminal.expectedStatus, 'SUCCEEDED')
  assert.ok(withTerminal.differences.some(item => item.code === 'UNKNOWN_WITH_TERMINAL_EVENT'))
  assert.equal(server.db.prepare('SELECT status FROM backup_runs WHERE id=?').get(run.id).status, 'UNKNOWN')
  assert.equal(server.db.prepare('SELECT COUNT(*) AS count FROM backup_sets WHERE run_id=?').get(run.id).count, 0)
})

test('离线对账区分命令完成与终态证据，一致成功不误报', () => {
  const waiting = makeRun([{ sequence: 1, type: 'RUN_STARTED' }], { status: 'RUNNING', commandStatus: 'COMPLETED' })
  const waitingReport = reconcileRun(server.db, admin, waiting.id)
  assert.ok(waitingReport.differences.some(item => item.code === 'COMPLETED_WITHOUT_TERMINAL_EVENT'))
  assert.ok(waitingReport.recommendations.some(item => item.includes('不等于备份成功')))
  assert.equal(server.db.prepare('SELECT status FROM backup_runs WHERE id=?').get(waiting.id).status, 'RUNNING')

  const succeeded = makeRun([
    { sequence: 1, type: 'RUN_STARTED' },
    { sequence: 2, type: 'RUN_SUCCEEDED' },
  ], { status: 'SUCCEEDED', commandStatus: 'COMPLETED' })
  const report = reconcileRun(server.db, admin, succeeded.id)
  assert.equal(report.assessment, 'CONSISTENT')
  assert.equal(report.expectedStatus, 'SUCCEEDED')
  assert.equal(report.terminalEvent.sequence, 2)
  assert.deepEqual(report.differences, [])
})
