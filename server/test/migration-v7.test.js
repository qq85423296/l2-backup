import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import path from 'node:path'
import os from 'node:os'
import { DatabaseSync } from 'node:sqlite'
import { openDatabase, closeDatabase } from '../src/db.js'
import { ensureUserAlertsSchema } from '../src/services/user-alerts.js'

test('v7 外键失败在提交前回滚且保留原始版本与结构', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-v7-invalid-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const dbPath = path.join(directory, 'control.db')
  const initial = openDatabase(dbPath)
  initial.exec('PRAGMA foreign_keys=OFF')
  initial.prepare("INSERT INTO user_account_grants(user_id,account_id) VALUES('missing-user','missing-account')").run()
  initial.exec('PRAGMA foreign_keys=ON')
  initial.exec('PRAGMA user_version=6')
  closeDatabase(initial)

  assert.throws(() => openDatabase(dbPath), /外键检查失败/)
  const rejected = new DatabaseSync(dbPath, { readOnly: true })
  assert.equal(rejected.prepare('PRAGMA user_version').get().user_version, 6)
  assert.equal(rejected.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name='storage_accounts_v7'").get().count, 0)
  assert.equal(rejected.prepare('SELECT COUNT(*) AS count FROM user_account_grants WHERE user_id=?').get('missing-user').count, 1)
  rejected.close()
})

test('通知旧表重建保留 RETRY 链且不回退当前 schema 版本', async t => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'ydy-alert-migration-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const db = openDatabase(path.join(directory, 'control.db'))
  ensureUserAlertsSchema(db)
  const now = new Date().toISOString()
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run('org', 'org', now)
  db.prepare("INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at) VALUES('user','org','u@example.test','u','admin','x','x',?,?)").run(now, now)
  db.prepare("INSERT INTO notification_channels(id,organization_id,name,type,target,enabled,created_at,updated_at) VALUES('channel','org','channel','webhook','https://example.test',1,?,?)").run(now, now)
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('DROP TABLE notification_deliveries')
  db.exec(`CREATE TABLE notification_deliveries (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE RESTRICT,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    kind TEXT NOT NULL CHECK(kind IN ('TEST','RETRY')),
    retry_of_id TEXT REFERENCES notification_deliveries(id) ON DELETE RESTRICT,
    attempt INTEGER NOT NULL CHECK(attempt > 0),
    status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED')),
    target_snapshot TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    response_status INTEGER,
    response_excerpt TEXT NOT NULL DEFAULT '',
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
  )`)
  db.prepare("INSERT INTO notification_deliveries(id,organization_id,channel_id,actor_user_id,kind,attempt,status,target_snapshot,payload_json,created_at) VALUES('t1','org','channel','user','TEST',1,'FAILED','https://example.test','{}',?)").run(now)
  db.prepare("INSERT INTO notification_deliveries(id,organization_id,channel_id,actor_user_id,kind,retry_of_id,attempt,status,target_snapshot,payload_json,created_at) VALUES('t2','org','channel','user','RETRY','t1',2,'SUCCEEDED','https://example.test','{}',?)").run(now)
  db.exec('PRAGMA foreign_keys=ON')
  db.exec('PRAGMA user_version=8')
  ensureUserAlertsSchema(db)
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 8)
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM notification_deliveries').get().count, 2)
  assert.equal(db.prepare("SELECT retry_of_id FROM notification_deliveries WHERE id='t2'").get().retry_of_id, 't1')
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])
  closeDatabase(db)
})
