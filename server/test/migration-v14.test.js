import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'
import { DatabaseSync } from 'node:sqlite'
import { closeDatabase, openDatabase } from '../src/db.js'
import { packageName } from '../src/services/resource-names.js'

const NOW = '2026-11-26T00:00:00.000Z'
const TABLES = ['nodes', 'storage_accounts', 'backup_tasks']

function dropV14Constraints(db) {
  for (const table of TABLES) {
    db.exec(`DROP INDEX IF EXISTS uq_${table}_org_active_name`)
    db.exec(`DROP TRIGGER IF EXISTS trg_${table}_canonical_name_insert`)
    db.exec(`DROP TRIGGER IF EXISTS trg_${table}_canonical_name_update`)
  }
  db.exec('PRAGMA user_version=13')
}

function seedOrganization(db, id = 'org') {
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run(id, id, NOW)
}

function insertNode(db, id, name, { organizationId = 'org', createdAt = NOW, deletedAt = null } = {}) {
  db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,deleted_at,created_at,updated_at)
    VALUES(?,?,?,'[]',?,?,?)`).run(id, organizationId, name, deletedAt, createdAt, createdAt)
}

function insertAccount(db, id, name, { organizationId = 'org', createdAt = NOW, deletedAt = null } = {}) {
  db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,root,deleted_at,created_at,updated_at)
    VALUES(?,?,?,'local-fs','/repo',?,?,?)`).run(id, organizationId, name, deletedAt, createdAt, createdAt)
}

function insertTask(db, id, name, { organizationId = 'org', nodeId = 'node-a', accountId = 'account-a', createdAt = NOW } = {}) {
  db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,
    verification,package,retention_json,created_at,updated_at)
    VALUES(?,?,?,?,'[]',?,'{}','强核验','pkg','{}',?,?)`)
    .run(id, organizationId, nodeId, name, accountId, createdAt, createdAt)
}

function activeDuplicates(db, table) {
  return db.prepare(`SELECT organization_id,name,COUNT(*) AS count FROM ${table}
    WHERE deleted_at IS NULL GROUP BY organization_id,name HAVING COUNT(*)>1`).all()
}

function seedDuplicateHistory(db) {
  seedOrganization(db)
  seedOrganization(db, 'org-two')
  insertNode(db, 'node-a', '  Cafe\u0301  ', { createdAt: '2026-11-26T00:00:00.000Z' })
  insertNode(db, 'node-b', 'Café', { createdAt: '2026-11-26T00:00:01.000Z' })
  insertNode(db, 'node-c', 'Café', { createdAt: '2026-11-26T00:00:02.000Z' })
  insertNode(db, 'node-c1', 'bad\u0085name', { createdAt: '2026-11-26T00:00:03.000Z' })
  insertNode(db, 'node-deleted', '  Cafe\u0301  ', { createdAt: '2026-11-26T00:00:04.000Z', deletedAt: NOW })
  insertNode(db, 'node-other-org', 'Café', { organizationId: 'org-two' })

  insertAccount(db, 'account-a', '  团队e\u0301  ', { createdAt: '2026-11-26T00:00:00.000Z' })
  insertAccount(db, 'account-b', '团队é', { createdAt: '2026-11-26T00:00:01.000Z' })
  insertTask(db, 'task-a', '  工作e\u0301  ', { createdAt: '2026-11-26T00:00:00.000Z' })
  insertTask(db, 'task-b', '工作é', { createdAt: '2026-11-26T00:00:01.000Z' })
  db.prepare(`INSERT INTO backup_task_revisions(task_id,revision,config_json,created_at)
    VALUES('task-a',1,'{"historyMarker":"preserve"}',?)`).run(NOW)
  db.prepare(`INSERT INTO backup_runs(id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,
    config_version,created_at,target_account_id,provider,account_snapshot_json)
    VALUES('run-history','org','task-a','node-a','occurrence','manual','SUCCEEDED','done',1,?,'account-a','local-fs','{"history":true}')`).run(NOW)
  db.prepare(`INSERT INTO backup_sets(id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,
    manifest_digest,summary,target_account_id,provider,account_snapshot_json)
    VALUES('version-history','run-history','task-a','node-a',?,1,1,'强核验','sha256:test','history','account-a','local-fs','{"history":true}')`).run(NOW)
}

test('v14 canonicalizes active names, deterministically repairs duplicates and preserves history', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-v14-duplicates-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const dbPath = path.join(directory, 'control.db')
  let db = openDatabase(dbPath)
  dropV14Constraints(db)
  seedDuplicateHistory(db)
  const historyBefore = {
    deletedNode: db.prepare("SELECT * FROM nodes WHERE id='node-deleted'").get(),
    revision: db.prepare("SELECT * FROM backup_task_revisions WHERE task_id='task-a'").get(),
    run: db.prepare("SELECT * FROM backup_runs WHERE id='run-history'").get(),
    version: db.prepare("SELECT * FROM backup_sets WHERE id='version-history'").get(),
  }
  closeDatabase(db)

  db = openDatabase(dbPath)
  try {
    assert.equal(db.prepare('PRAGMA user_version').get().user_version, 21)
    assert.deepEqual(db.prepare('SELECT id,name FROM nodes WHERE organization_id=? AND deleted_at IS NULL ORDER BY id').all('org').map(row => ({ ...row })), [
      { id: 'node-a', name: 'Café' },
      { id: 'node-b', name: 'Café ~ node-b' },
      { id: 'node-c', name: 'Café ~ node-c' },
      { id: 'node-c1', name: '节点-node-c1' },
    ])
    assert.equal(db.prepare("SELECT name FROM nodes WHERE id='node-other-org'").get().name, 'Café')
    assert.equal(db.prepare("SELECT name FROM storage_accounts WHERE id='account-a'").get().name, '团队é')
    assert.equal(db.prepare("SELECT name FROM storage_accounts WHERE id='account-b'").get().name, '团队é ~ account-')
    assert.equal(db.prepare("SELECT name FROM backup_tasks WHERE id='task-a'").get().name, '工作é')
    assert.equal(db.prepare("SELECT name FROM backup_tasks WHERE id='task-b'").get().name, '工作é ~ task-b')
    for (const table of TABLES) {
      assert.deepEqual(activeDuplicates(db, table), [])
      for (const row of db.prepare(`SELECT name FROM ${table} WHERE deleted_at IS NULL`).all()) {
        assert.equal(packageName(row.name, '迁移名称'), row.name)
      }
      const index = db.prepare("SELECT sql FROM sqlite_master WHERE type='index' AND name=?").get(`uq_${table}_org_active_name`)
      assert.match(index.sql, /UNIQUE INDEX/)
      assert.match(index.sql, /WHERE deleted_at IS NULL/)
    }
    assert.deepEqual({
      deletedNode: db.prepare("SELECT * FROM nodes WHERE id='node-deleted'").get(),
      revision: db.prepare("SELECT * FROM backup_task_revisions WHERE task_id='task-a'").get(),
      run: db.prepare("SELECT * FROM backup_runs WHERE id='run-history'").get(),
      version: db.prepare("SELECT * FROM backup_sets WHERE id='version-history'").get(),
    }, historyBefore)
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok')

    assert.throws(() => insertNode(db, 'nfd-copy', 'Cafe\u0301'), /RESOURCE_NAME_NOT_CANONICAL/)
    assert.throws(() => insertNode(db, 'exact-copy', 'Café'), /UNIQUE constraint failed/)
    assert.doesNotThrow(() => insertNode(db, 'deleted-copy', 'Café', { deletedAt: NOW }))
    const beforeReopen = TABLES.map(table => db.prepare(`SELECT * FROM ${table} ORDER BY id`).all())
    closeDatabase(db)
    db = openDatabase(dbPath)
    assert.deepEqual(TABLES.map(table => db.prepare(`SELECT * FROM ${table} ORDER BY id`).all()), beforeReopen)
  } finally { closeDatabase(db) }
})

test('v14 rollback retains the v13 rows and a later retry is idempotent', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-v14-rollback-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const dbPath = path.join(directory, 'control.db')
  const initial = openDatabase(dbPath)
  dropV14Constraints(initial)
  seedOrganization(initial)
  insertNode(initial, 'node-a', 'Cafe\u0301')
  insertNode(initial, 'node-b', 'Café')
  const before = initial.prepare('SELECT * FROM nodes ORDER BY id').all()
  closeDatabase(initial)

  const blocked = new DatabaseSync(dbPath)
  blocked.exec(`CREATE TRIGGER reject_v14 BEFORE UPDATE ON nodes WHEN OLD.id='node-b'
    BEGIN SELECT RAISE(ABORT,'forced v14 rollback'); END`)
  blocked.close()
  assert.throws(() => openDatabase(dbPath), /forced v14 rollback/)
  const rejected = new DatabaseSync(dbPath)
  try {
    assert.equal(rejected.prepare('PRAGMA user_version').get().user_version, 13)
    assert.deepEqual(rejected.prepare('SELECT * FROM nodes ORDER BY id').all(), before)
    assert.equal(rejected.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE name='uq_nodes_org_active_name'").get().count, 0)
    rejected.exec('DROP TRIGGER reject_v14')
  } finally { rejected.close() }

  const migrated = openDatabase(dbPath)
  try {
    assert.equal(migrated.prepare('PRAGMA user_version').get().user_version, 21)
    assert.deepEqual(activeDuplicates(migrated, 'nodes'), [])
    const once = migrated.prepare('SELECT * FROM nodes ORDER BY id').all()
    closeDatabase(migrated)
    const reopened = openDatabase(dbPath)
    try {
      assert.deepEqual(reopened.prepare('SELECT * FROM nodes ORDER BY id').all(), once)
    } finally { closeDatabase(reopened) }
  } finally {
    try { closeDatabase(migrated) } catch { /* already closed for the reopen check */ }
  }
})

test('separate database connections cannot bypass active canonical uniqueness', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-v14-connections-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const dbPath = path.join(directory, 'control.db')
  const setup = openDatabase(dbPath)
  seedOrganization(setup)
  closeDatabase(setup)
  const first = openDatabase(dbPath)
  const second = openDatabase(dbPath)
  try {
    const insert = (db, id) => Promise.resolve().then(() => insertNode(db, id, '并发名称'))
    const results = await Promise.allSettled([insert(first, 'race-a'), insert(second, 'race-b')])
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1)
    assert.equal(results.filter(result => result.status === 'rejected').length, 1)
    assert.match(results.find(result => result.status === 'rejected').reason.message, /UNIQUE constraint failed/)
    assert.equal(first.prepare("SELECT COUNT(*) AS count FROM nodes WHERE name='并发名称' AND deleted_at IS NULL").get().count, 1)
  } finally {
    closeDatabase(first)
    closeDatabase(second)
  }
})
