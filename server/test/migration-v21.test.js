import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { openDatabase } from '../src/db.js'

test('v21 migration preserves pending deletions and permits CANCELLED', t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'l2-migration-v21-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const filename = path.join(directory, 'control.db')
  const organizationId = `org-${randomUUID()}`
  const deletionId = `deletion-${randomUUID()}`
  const now = new Date().toISOString()
  let db = openDatabase(filename)
  db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run(organizationId, '迁移组织', now)
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('DROP TABLE resource_delete_requests')
  db.exec(`CREATE TABLE resource_delete_requests (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    resource_type TEXT NOT NULL CHECK(resource_type IN ('task','account','node')),
    resource_id TEXT NOT NULL,
    requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
    delete_contents INTEGER NOT NULL DEFAULT 1 CHECK(delete_contents IN (0,1)),
    uninstall_agent INTEGER NOT NULL DEFAULT 1 CHECK(uninstall_agent IN (0,1)),
    command_id TEXT,
    steps_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT,
    error_json TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
  )`)
  db.prepare(`INSERT INTO resource_delete_requests(
    id,organization_id,resource_type,resource_id,status,delete_contents,uninstall_agent,steps_json,created_at
  ) VALUES(?,?,'node',?,'PENDING',0,1,'{}',?)`).run(deletionId, organizationId, 'offline-node', now)
  db.exec('PRAGMA user_version=20')
  db.close()

  db = openDatabase(filename)
  t.after(() => db.close())
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 21)
  const pending = db.prepare('SELECT id,status FROM resource_delete_requests WHERE id=?').get(deletionId)
  assert.equal(pending.status, 'PENDING')
  db.prepare("UPDATE resource_delete_requests SET status='CANCELLED' WHERE id=?").run(deletionId)
  assert.equal(db.prepare('SELECT status FROM resource_delete_requests WHERE id=?').get(deletionId).status, 'CANCELLED')
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])
})
