import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'
import { closeDatabase, openDatabase } from '../src/db.js'
import { snapshotFromRun } from '../src/services/storage-common.js'

const NOW = '2026-11-19T00:00:00.000Z'

function seedCurrentThenDowngrade(db) {
  db.prepare("INSERT INTO organizations(id,name,created_at) VALUES('org','org',?)").run(NOW)
  db.prepare(`INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at)
    VALUES('user','org','u@example.test','u','admin','x','x',?,?)`).run(NOW, NOW)
  db.prepare("INSERT INTO nodes(id,organization_id,name,source_roots,created_at,updated_at) VALUES('node','org','node','[]',?,?)").run(NOW, NOW)
  db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,root,config_json,owner_user_id,created_at,updated_at)
    VALUES('account','org','account','local-fs','/current-root',?,'user',?,?)`)
    .run(JSON.stringify({ profile: 'default', namePath: '/历史目录', authGeneration: 7 }), NOW, NOW)
  db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,verification,package,retention_json,created_at,updated_at)
    VALUES('task','org','node','task','[]','account','{}','强核验','pkg','{}',?,?)`).run(NOW, NOW)
  db.prepare(`INSERT INTO backup_runs(id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,config_version,created_at,
    target_account_id,provider,account_snapshot_json,initiator_user_id,manual_only)
    VALUES('run','org','task','node','occ','manual','SUCCEEDED','done',1,?,'account','local-fs','{}','user',0)`).run(NOW)
  db.prepare(`INSERT INTO backup_sets(id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,manifest_digest,summary,
    target_account_id,provider,account_snapshot_json)
    VALUES('run','run','task','node',?,1,1,'强核验','sha256:test','summary','account','local-fs','{}')`).run(NOW)

  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('DROP TABLE IF EXISTS storage_auth_requests')
  db.exec('DROP TABLE IF EXISTS storage_download_requests')
  db.exec('DROP TABLE IF EXISTS storage_preview_requests')
  db.exec('DROP TABLE IF EXISTS backup_delete_requests')
  db.exec('DROP INDEX IF EXISTS idx_runs_account')
  db.exec('DROP INDEX IF EXISTS idx_sets_account')
  for (const index of ['idx_nodes_owner', 'idx_accounts_owner', 'idx_tasks_owner']) db.exec(`DROP INDEX IF EXISTS ${index}`)
  db.exec('ALTER TABLE backup_tasks DROP COLUMN manual_only')
  db.exec('ALTER TABLE storage_accounts DROP COLUMN owner_user_id')
  for (const column of ['manual_only', 'initiator_user_id', 'account_snapshot_json', 'provider', 'target_account_id']) {
    db.exec(`ALTER TABLE backup_runs DROP COLUMN ${column}`)
  }
  for (const column of ['account_snapshot_json', 'provider', 'target_account_id']) {
    db.exec(`ALTER TABLE backup_sets DROP COLUMN ${column}`)
  }
  db.exec('ALTER TABLE backup_sets DROP COLUMN deleted_at')
  db.exec('PRAGMA user_version=8')
  db.exec('PRAGMA foreign_keys=ON')
}

test('v8→v9 回填当前可知的账号信息并保留历史快照限制，重复迁移幂等', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-v9-migration-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const dbPath = path.join(directory, 'control.db')
  const initial = openDatabase(dbPath)
  seedCurrentThenDowngrade(initial)
  closeDatabase(initial)

  const db = openDatabase(dbPath)
  t.after(() => { try { closeDatabase(db) } catch { /* already closed for idempotency check */ } })
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 20)
  for (const table of ['storage_auth_requests', 'storage_download_requests', 'storage_preview_requests', 'backup_delete_requests']) {
    assert.equal(db.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name=?").get(table).count, 1)
  }
  assert.equal(db.prepare('PRAGMA table_info(storage_auth_requests)').all().some(column => column.name === 'qr_image_data_uri'), true)
  assert.equal(db.prepare('PRAGMA table_info(backup_sets)').all().some(column => column.name === 'deleted_at'), true)
  const commandSql = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='commands'").get().sql
  assert.match(commandSql, /BACKUP_DELETE/)
  assert.match(commandSql, /STORAGE_PREVIEW/)
  const migratedAccount = db.prepare('SELECT config_json FROM storage_accounts WHERE id=?').get('account')
  assert.equal(JSON.parse(migratedAccount.config_json).autoCleanup, false)
  const run = db.prepare('SELECT * FROM backup_runs WHERE id=?').get('run')
  assert.equal(run.target_account_id, 'account')
  assert.equal(run.provider, 'local-fs')
  assert.equal(run.initiator_user_id, null)
  assert.equal(run.manual_only, 0)
  const snapshot = JSON.parse(run.account_snapshot_json)
  assert.equal(snapshot.rootRef, '/current-root')
  assert.equal(snapshot.profile, 'default')
  assert.equal(snapshot.namePath, '/历史目录')
  assert.equal(snapshot.authGeneration, 7)
  assert.equal(snapshot.initiatorUserId, null)
  assert.equal(snapshot.historical, true)
  assert.match(snapshot.historicalLimitation, /不是执行时的不可变快照/)
  const version = db.prepare('SELECT * FROM backup_sets WHERE id=?').get('run')
  assert.equal(version.target_account_id, 'account')
  assert.equal(version.provider, 'local-fs')
  assert.equal(version.deleted_at, null)
  assert.deepEqual(JSON.parse(version.account_snapshot_json), snapshot)
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])

  const before = {
    run: db.prepare('SELECT * FROM backup_runs WHERE id=?').get('run'),
    version: db.prepare('SELECT * FROM backup_sets WHERE id=?').get('run'),
    account: db.prepare('SELECT * FROM storage_accounts WHERE id=?').get('account'),
  }
  closeDatabase(db)
  const reopened = openDatabase(dbPath)
  assert.deepEqual(reopened.prepare('SELECT * FROM backup_runs WHERE id=?').get('run'), before.run)
  assert.deepEqual(reopened.prepare('SELECT * FROM backup_sets WHERE id=?').get('run'), before.version)
  assert.deepEqual(reopened.prepare('SELECT * FROM storage_accounts WHERE id=?').get('account'), before.account)
  const legacy = { ...snapshot }
  delete legacy.namePath
  reopened.prepare('UPDATE backup_runs SET account_snapshot_json=? WHERE id=?').run(JSON.stringify(legacy), 'run')
  const legacyRun = reopened.prepare('SELECT * FROM backup_runs WHERE id=?').get('run')
  assert.doesNotThrow(() => snapshotFromRun(legacyRun))
  assert.equal(snapshotFromRun(legacyRun).namePath, undefined)
  assert.equal(snapshotFromRun(legacyRun).rootRef, '/current-root')
  assert.equal(snapshotFromRun(legacyRun).authGeneration, 7)
  closeDatabase(reopened)
})
