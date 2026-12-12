import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'
import { closeDatabase, openDatabase } from '../src/db.js'

test('v20 将旧角色/组汇总为唯一 owner，共享或不明归属仅管理员处理', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'l2-owner-v20-'))
  const dbPath = path.join(directory, 'control.db')
  let db = openDatabase(dbPath)
  try {
    db.exec('PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON; BEGIN IMMEDIATE')
    db.exec('ALTER TABLE users RENAME TO users_v19_current')
    db.exec(`CREATE TABLE users(
      id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations(id),
      email TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
      password_hash TEXT NOT NULL, totp_secret TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )`)
    db.exec(`INSERT INTO users(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
      SELECT id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at FROM users_v19_current`)
    db.exec('DROP TABLE users_v19_current')
    db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run('org','Org','2026-01-01T00:00:00.000Z')
    db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run('org-other','Other','2026-01-01T00:00:00.000Z')
    for (const [id, role] of [['admin','admin'],['operator','operator'],['viewer','viewer'],['viewer-two','viewer'],['other','operator']]) {
      db.prepare(`INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at)
        VALUES(?,?,?,?,?,'hash','','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')`)
        .run(id,id === 'other' ? 'org-other' : 'org',`${id}@example.test`,id,role)
    }
    for (const id of ['node-one','node-shared','node-none']) {
      db.prepare(`INSERT INTO nodes(id,organization_id,name,source_roots,created_at,updated_at) VALUES(?,?,?,'[]','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')`)
        .run(id,'org',id)
    }
    for (const id of ['account-one','account-shared','account-existing']) {
      db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,root,created_at,updated_at)
        VALUES(?,?,?,'local-fs','/repository','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')`).run(id,'org',id)
    }
    db.prepare("UPDATE storage_accounts SET owner_user_id='viewer' WHERE id='account-existing'").run()
    for (const [id,nodeId,accountId] of [['task-one','node-one','account-one'],['task-shared','node-shared','account-shared']]) {
      db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,verification,package,retention_json,created_at,updated_at)
        VALUES(?,?,?,?,'[]',?,'{}','强核验','pkg','{}','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')`).run(id,'org',nodeId,id,accountId)
    }
    db.prepare("INSERT INTO user_node_grants(user_id,node_id) VALUES('operator','node-one')").run()
    db.prepare("INSERT INTO user_node_grants(user_id,node_id) VALUES('operator','node-shared')").run()
    db.prepare("INSERT INTO user_node_grants(user_id,node_id) VALUES('viewer','node-shared')").run()
    db.prepare("INSERT INTO access_groups(id,organization_id,name,created_at,updated_at) VALUES('group-one','org','旧组','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')").run()
    db.prepare("INSERT INTO access_group_members(group_id,user_id) VALUES('group-one','operator')").run()
    db.prepare("INSERT INTO access_group_accounts(group_id,account_id) VALUES('group-one','account-one')").run()
    db.prepare("INSERT INTO user_account_grants(user_id,account_id) VALUES('operator','account-shared')").run()
    db.prepare("INSERT INTO user_account_grants(user_id,account_id) VALUES('viewer-two','account-shared')").run()
    // Cross-organization grants are malformed historical input, never ownership evidence.
    db.prepare("INSERT INTO user_node_grants(user_id,node_id) VALUES('other','node-one')").run()
    db.prepare("INSERT INTO access_groups(id,organization_id,name,created_at,updated_at) VALUES('group-other','org-other','跨组织组','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')").run()
    db.prepare("INSERT INTO access_group_members(group_id,user_id) VALUES('group-other','other')").run()
    db.prepare("INSERT INTO access_group_nodes(group_id,node_id) VALUES('group-other','node-one')").run()
    db.prepare("INSERT INTO user_account_grants(user_id,account_id) VALUES('other','account-existing')").run()
    db.exec('PRAGMA user_version=19; COMMIT; PRAGMA foreign_keys=ON')
    closeDatabase(db)
    db = null

    db = openDatabase(dbPath)
    assert.equal(db.prepare('PRAGMA user_version').get().user_version, 21)
    assert.deepEqual(db.prepare('SELECT role FROM users ORDER BY id').all().map(row => row.role), ['admin','user','user','user','user'])
    assert.equal(db.prepare("SELECT owner_user_id FROM nodes WHERE id='node-one'").get().owner_user_id, 'operator')
    assert.equal(db.prepare("SELECT owner_user_id FROM storage_accounts WHERE id='account-one'").get().owner_user_id, 'operator')
    assert.equal(db.prepare("SELECT owner_user_id FROM storage_accounts WHERE id='account-existing'").get().owner_user_id, 'viewer')
    assert.equal(db.prepare("SELECT owner_user_id FROM backup_tasks WHERE id='task-one'").get().owner_user_id, 'operator')
    for (const [table,id] of [['nodes','node-shared'],['nodes','node-none'],['storage_accounts','account-shared'],['backup_tasks','task-shared']]) {
      assert.equal(db.prepare(`SELECT owner_user_id FROM ${table} WHERE id=?`).get(id).owner_user_id, null)
    }
    const sharedNode = db.prepare("SELECT * FROM ownership_migration_conflicts WHERE resource_type='node' AND resource_id='node-shared'").get()
    assert.deepEqual(JSON.parse(sharedNode.candidate_user_ids_json), ['operator','viewer'])
    assert.match(sharedNode.reason, /多个普通用户/)
    assert.ok(db.prepare("SELECT 1 AS ok FROM ownership_migration_conflicts WHERE resource_type='account' AND resource_id='account-shared'").get())
    assert.ok(db.prepare("SELECT 1 AS ok FROM ownership_migration_conflicts WHERE resource_type='task' AND resource_id='task-shared'").get())
    assert.throws(() => db.prepare(`INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at)
      VALUES('legacy','org','legacy@example.test','旧角色','viewer','hash','','2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z')`).run(), /CHECK/)
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])
    closeDatabase(db)
    db = null
    db = openDatabase(dbPath)
    assert.equal(db.prepare('PRAGMA user_version').get().user_version, 21)
    assert.equal(db.prepare("SELECT owner_user_id FROM nodes WHERE id='node-one'").get().owner_user_id, 'operator')
  } finally {
    if (db) closeDatabase(db)
    await rm(directory, { recursive: true, force: true })
  }
})
