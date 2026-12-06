import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { closeDatabase, openDatabase } from '../src/db.js'
import { ensureRecoveryEvidenceSchema, listRecoveryEvidence, runRecoveryEvidence } from '../src/services/recovery-evidence.js'

const TIME = '2026-11-19T08:00:00.000Z'
const RESTORE_ID = 'restore-evidence-test'
const TARGET_PATH = 'staging/job-1'

function fixture(t, overrides = {}) {
  const db = openDatabase(':memory:')
  t.after(() => closeDatabase(db))
  const restore = {
    status: '待人工复核', reviewed: 0, conclusion: null, note: null, finishedAt: TIME,
    ...overrides,
  }
  db.prepare("INSERT INTO organizations(id,name,created_at) VALUES('org-1','测试组织',?)").run(TIME)
  db.prepare(`INSERT INTO users(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
    VALUES('user-1','org-1','operator@example.test','恢复操作员','admin','active','test-only','test-only',?,?)`).run(TIME, TIME)
  db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,created_at,updated_at)
    VALUES('node-1','org-1','真实 Agent 节点','[]',?,?)`).run(TIME, TIME)
  db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,root,created_at,updated_at)
    VALUES('account-1','org-1','测试仓库','local-fs','/repository',?,?)`).run(TIME, TIME)
  db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,verification,package,retention_json,created_at,updated_at)
    VALUES('task-1','org-1','node-1','测试任务','[]','account-1','{}','强核验','测试包','{}',?,?)`).run(TIME, TIME)
  db.prepare(`INSERT INTO backup_runs(id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,created_at,target_account_id,provider,account_snapshot_json)
    VALUES('run-1','org-1','task-1','node-1','occurrence-1','manual','SUCCEEDED','已完成',1,?,'account-1','local-fs',json_object('rootRef','/repository','authGeneration',0,'historical',true))`).run(TIME)
  db.prepare(`INSERT INTO backup_sets(id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,manifest_digest,summary,target_account_id,provider,account_snapshot_json)
    VALUES('version-1','run-1','task-1','node-1',?,1,1,'强核验','sha256:test','测试版本','account-1','local-fs',json_object('rootRef','/repository','authGeneration',0,'historical',true))`).run(TIME)
  db.prepare(`INSERT INTO restore_jobs(id,organization_id,version_id,task_id,node_id,target_path,status,operator_user_id,reviewed,conclusion,note,created_at,started_at,finished_at)
    VALUES(?,'org-1','version-1','task-1','node-1',?,?,'user-1',?,?,?,?,?,?)`)
    .run(RESTORE_ID, TARGET_PATH, restore.status, restore.reviewed, restore.conclusion, restore.note, TIME, TIME, restore.finishedAt)
  ensureRecoveryEvidenceSchema(db)
  const auth = { user: { id: 'user-1', organizationId: 'org-1', role: 'admin', name: '恢复操作员', email: 'operator@example.test' } }
  return { db, auth }
}

function restoreRow(db) {
  return db.prepare('SELECT status,reviewed,conclusion,note,finished_at FROM restore_jobs WHERE id=?').get(RESTORE_ID)
}

test('schema 可重复初始化，中心不伪造任何已有验证结论', (t) => {
  const { db } = fixture(t)
  ensureRecoveryEvidenceSchema(db)
  assert.deepEqual(listRecoveryEvidence(db, { user: { id: 'user-1', organizationId: 'org-1', role: 'admin' } }, RESTORE_ID), {
    items: [], nextCursor: null, hasMore: false,
  })
})

test('sqlite-integrity 只创建带真实恢复坐标的 PENDING 命令和输入摘要', (t) => {
  const { db, auth } = fixture(t)
  const before = restoreRow(db)
  const result = runRecoveryEvidence(db, auth, RESTORE_ID, {
    type: 'sqlite-integrity', targetPath: TARGET_PATH, databasePath: 'data/app.db',
  }, 'req-sqlite')

  assert.equal(result.evidence.result, 'PENDING')
  assert.equal(result.evidence.report, null)
  assert.equal(result.evidence.type, 'sqlite-integrity')
  assert.equal(result.evidence.operator, '恢复操作员')
  assert.equal(result.evidence.inputDigest, `sha256:${createHash('sha256')
    .update('{"databasePath":"data/app.db","targetPath":"staging/job-1","type":"sqlite-integrity"}', 'utf8').digest('hex')}`)
  const command = db.prepare('SELECT * FROM commands WHERE id=?').get(result.commandId)
  assert.equal(command.type, 'RECOVERY_EVIDENCE')
  assert.equal(command.status, 'PENDING')
  assert.equal(command.node_id, 'node-1')
  assert.equal(command.restore_job_id, RESTORE_ID)
  assert.deepEqual(JSON.parse(command.payload_json), {
    evidenceId: result.evidence.id,
    restoreJobId: RESTORE_ID,
    restoreScope: TARGET_PATH,
    targetPath: TARGET_PATH,
    evidenceType: 'sqlite-integrity',
    input: { databasePath: 'data/app.db' },
    inputDigest: result.evidence.inputDigest,
  })
  assert.deepEqual(restoreRow(db), before, '创建技术验证不得改变恢复状态或人工 review')
})

test('website-structure 原样绑定用户相对必需文件列表，不宣称中心已检查文件', (t) => {
  const { db, auth } = fixture(t)
  const result = runRecoveryEvidence(db, auth, RESTORE_ID, {
    type: 'website-structure', targetPath: TARGET_PATH, files: ['index.html', 'assets/中文.js'],
  }, 'req-website')
  assert.equal(result.evidence.result, 'PENDING')
  assert.deepEqual(result.evidence.input, {
    targetPath: TARGET_PATH, files: ['index.html', 'assets/中文.js'],
  })
  const payload = JSON.parse(db.prepare('SELECT payload_json FROM commands WHERE id=?').get(result.commandId).payload_json)
  assert.equal(payload.evidenceType, 'website-structure')
  assert.deepEqual(payload.input.files, ['index.html', 'assets/中文.js'])
  assert.equal(payload.targetPath, TARGET_PATH)
})

test('拒绝未暂存、scope 不符及逃逸输入，且不留下可误读为成功的记录', async (t) => {
  for (const status of ['等待节点受理', '恢复执行中', '恢复失败', '结果未知']) {
    await t.test(status, (t) => {
      const { db, auth } = fixture(t, { status })
      assert.throws(() => runRecoveryEvidence(db, auth, RESTORE_ID, {
        type: 'sqlite-integrity', targetPath: TARGET_PATH, databasePath: 'app.db',
      }, 'req-not-staged'), error => error.status === 409 && error.code === 'RESTORE_NOT_STAGED')
      assert.equal(db.prepare('SELECT COUNT(*) AS count FROM commands').get().count, 0)
    })
  }

  const { db, auth } = fixture(t)
  const invalidBodies = [
    { type: 'sqlite-integrity', targetPath: 'staging/other.db', databasePath: 'app.db', expected: 'RESTORE_SCOPE_MISMATCH' },
    { type: 'sqlite-integrity', targetPath: TARGET_PATH, databasePath: '../app.db', expected: 'UNSAFE_PATH' },
    { type: 'sqlite-integrity', targetPath: TARGET_PATH, databasePath: '/absolute/app.db', expected: 'UNSAFE_PATH' },
    { type: 'sqlite-integrity', targetPath: TARGET_PATH, databasePath: 'a\\b.db', expected: 'UNSAFE_PATH' },
    { type: 'website-structure', targetPath: TARGET_PATH, files: ['index.html', './index.html'], expected: 'UNSAFE_PATH' },
    { type: 'website-structure', targetPath: TARGET_PATH, files: ['index.html', 'index.html'], expected: 'DUPLICATE_REQUIRED_FILE' },
    { type: 'website-structure', targetPath: TARGET_PATH, files: [], expected: 'INVALID_REQUIRED_FILES' },
  ]
  for (const body of invalidBodies) {
    assert.throws(() => runRecoveryEvidence(db, auth, RESTORE_ID, body, 'req-invalid'), error => error.code === body.expected)
  }
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM recovery_evidence').get().count, 0)
})

test('list 只呈现 Agent 回报的真实失败报告，并保留人工 PASS 结论', (t) => {
  const { db, auth } = fixture(t, {
    status: '已完成', reviewed: 1, conclusion: 'PASS', note: '人工已核对；独立技术失败不得覆盖此说明',
  })
  const before = restoreRow(db)
  const actual = runRecoveryEvidence(db, auth, RESTORE_ID, {
    type: 'website-structure', targetPath: TARGET_PATH, files: ['index.html'],
  }, 'req-agent-report')

  // Simulate only the transport persistence an Agent ACK performs.  The center
  // service itself has not opened a file or produced this failure report.
  const report = {
    status: 'FAIL',
    actualTargetPath: '/agent/private-restore/staging/job-1',
    files: [{ path: 'index.html', status: 'FAIL', error: { code: 'EACCES', message: 'permission denied' } }],
  }
  db.prepare(`UPDATE recovery_evidence SET result='FAIL',report_json=?,started_at=?,finished_at=?,updated_at=? WHERE id=? AND command_id=?`)
    .run(JSON.stringify(report), TIME, '2026-11-19T08:01:00.000Z', '2026-11-19T08:01:00.000Z', actual.evidence.id, actual.commandId)
  db.prepare("UPDATE commands SET status='FAILED',completed_at=?,message=? WHERE id=?")
    .run('2026-11-19T08:01:00.000Z', 'Agent 真实回报 EACCES', actual.commandId)

  const listed = listRecoveryEvidence(db, auth, RESTORE_ID)
  assert.equal(listed.items.length, 1)
  assert.equal(listed.items[0].result, 'FAIL')
  assert.deepEqual(listed.items[0].report, report)
  assert.equal(listed.items[0].finishedAt, '2026-11-19T08:01:00.000Z')
  assert.deepEqual(restoreRow(db), before, 'Agent 技术 FAIL 不能自动改写人工 PASS')
})

test('restore scope 同时限制命令创建和报告查询', (t) => {
  const { db, auth } = fixture(t)
  const outsider = { user: { id: 'user-1', organizationId: 'org-other', role: 'admin', name: '越权用户' } }
  for (const action of [
    () => runRecoveryEvidence(db, outsider, RESTORE_ID, { type: 'sqlite-integrity', targetPath: TARGET_PATH, databasePath: 'app.db' }, 'req-outsider'),
    () => listRecoveryEvidence(db, outsider, RESTORE_ID),
  ]) assert.throws(action, error => error.status === 404 && error.code === 'RESTORE_NOT_FOUND')
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM commands').get().count, 0)
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM recovery_evidence').get().count, 0)
})
