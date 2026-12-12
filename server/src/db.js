import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { auditEventHash } from './services/audit-chain.js'
import { packageName } from './services/resource-names.js'

const SCHEMA = `
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','user')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  password_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '待注册',
  enabled INTEGER NOT NULL DEFAULT 1,
  agent_token_hash TEXT,
  protocol TEXT NOT NULL DEFAULT '1.0',
  agent_version TEXT NOT NULL DEFAULT '',
  config_version INTEGER NOT NULL DEFAULT 0,
  applied_version INTEGER NOT NULL DEFAULT 0,
  source_roots TEXT NOT NULL,
  last_heartbeat TEXT,
  last_success TEXT,
  provider_type TEXT NOT NULL DEFAULT '',
  provider_status TEXT NOT NULL DEFAULT '未知',
  approval TEXT NOT NULL DEFAULT 'pre',
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  host_note TEXT NOT NULL DEFAULT '',
  metrics_json TEXT,
  metrics_sampled_at TEXT,
  metrics_received_at TEXT,
  download_root TEXT,
  deleted_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_node_grants (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id, node_id)
);
CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  permissions_json TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT '',
  system INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, name)
);
CREATE TABLE IF NOT EXISTS user_role_assignments (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
  account_id TEXT REFERENCES storage_accounts(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK(scope IN ('organization','node','account')),
  created_at TEXT NOT NULL,
  UNIQUE(user_id, role_id, scope, node_id, account_id)
);
CREATE TABLE IF NOT EXISTS access_groups (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, name)
);
CREATE TABLE IF NOT EXISTS access_group_roles (
  group_id TEXT NOT NULL REFERENCES access_groups(id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, role_id)
);
CREATE TABLE IF NOT EXISTS access_group_members (
  group_id TEXT NOT NULL REFERENCES access_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, user_id)
);
CREATE TABLE IF NOT EXISTS access_group_nodes (
  group_id TEXT NOT NULL REFERENCES access_groups(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, node_id)
);
CREATE TABLE IF NOT EXISTS access_group_accounts (
  group_id TEXT NOT NULL REFERENCES access_groups(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, account_id)
);
CREATE TABLE IF NOT EXISTS access_backfill_users (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  completed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_account_grants (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  PRIMARY KEY(user_id, account_id)
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  last_active TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS login_tickets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS storage_accounts (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT '未知',
  root TEXT NOT NULL,
  config_json TEXT NOT NULL DEFAULT '{}',
  credential_ciphertext TEXT,
  credential_updated_at TEXT,
  credential_version INTEGER NOT NULL DEFAULT 0,
  deleted_at TEXT,
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  provider_disabled_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS storage_account_nodes (
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  PRIMARY KEY(account_id, node_id)
);
CREATE TABLE IF NOT EXISTS backup_tasks (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  node_id TEXT NOT NULL REFERENCES nodes(id),
  name TEXT NOT NULL,
  source_paths TEXT NOT NULL,
  target_account_id TEXT NOT NULL REFERENCES storage_accounts(id),
  subdirectory TEXT NOT NULL DEFAULT '',
  schedule_json TEXT NOT NULL,
  verification TEXT NOT NULL,
  package TEXT NOT NULL,
  encrypted INTEGER NOT NULL DEFAULT 0 CHECK(encrypted IN (0,1)),
  encryption_legacy INTEGER NOT NULL DEFAULT 0 CHECK(encryption_legacy IN (0,1)),
  retention_json TEXT NOT NULL,
  filters_json TEXT NOT NULL DEFAULT '{}',
  timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
  task_type TEXT NOT NULL DEFAULT '普通目录完整快照',
  owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  deleted_at TEXT,
  revision INTEGER NOT NULL DEFAULT 1,
  config_status TEXT NOT NULL DEFAULT '待应用' CHECK(config_status IN ('待应用','已应用')),
  apply_requested INTEGER NOT NULL DEFAULT 0,
  desired_version INTEGER NOT NULL DEFAULT 0,
  applied_version INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 0,
  manual_only INTEGER NOT NULL DEFAULT 0 CHECK(manual_only IN (0,1)),
  next_run TEXT,
  planned_next_run TEXT,
  last_result TEXT NOT NULL DEFAULT '配置待应用',
  last_tone TEXT NOT NULL DEFAULT 'warning',
  last_success TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_node ON backup_tasks(node_id);
CREATE TABLE IF NOT EXISTS backup_task_revisions (
  task_id TEXT NOT NULL REFERENCES backup_tasks(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  config_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(task_id, revision)
);
CREATE TABLE IF NOT EXISTS backup_runs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  task_id TEXT NOT NULL REFERENCES backup_tasks(id),
  node_id TEXT NOT NULL REFERENCES nodes(id),
  occurrence_key TEXT NOT NULL,
  trigger_type TEXT NOT NULL,
  status TEXT NOT NULL,
  stage TEXT NOT NULL,
  config_version INTEGER NOT NULL,
  verification TEXT NOT NULL DEFAULT '尚未开始',
  size_bytes INTEGER,
  file_count INTEGER,
  message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  target_account_id TEXT REFERENCES storage_accounts(id),
  provider TEXT NOT NULL DEFAULT 'local-fs',
  account_snapshot_json TEXT NOT NULL DEFAULT '{}',
  initiator_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  manual_only INTEGER NOT NULL DEFAULT 0 CHECK(manual_only IN (0,1)),
  UNIQUE(task_id, occurrence_key)
);
CREATE INDEX IF NOT EXISTS idx_runs_node ON backup_runs(node_id, created_at DESC);
CREATE TABLE IF NOT EXISTS run_notes (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL REFERENCES backup_runs(id) ON DELETE CASCADE,
  author_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_run_notes_run ON run_notes(run_id,created_at,id);
CREATE TABLE IF NOT EXISTS storage_browse_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  result_json TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_storage_browse_account ON storage_browse_requests(account_id,created_at DESC);
CREATE TABLE IF NOT EXISTS run_events (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes(id),
  run_id TEXT NOT NULL REFERENCES backup_runs(id),
  sequence INTEGER NOT NULL CHECK(sequence > 0),
  event_type TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  received_at TEXT NOT NULL,
  UNIQUE(node_id, run_id, sequence)
);
CREATE TABLE IF NOT EXISTS event_batches (
  node_id TEXT NOT NULL REFERENCES nodes(id),
  batch_id TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(node_id, batch_id)
);
CREATE TABLE IF NOT EXISTS backup_sets (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL UNIQUE REFERENCES backup_runs(id),
  task_id TEXT NOT NULL REFERENCES backup_tasks(id),
  node_id TEXT NOT NULL REFERENCES nodes(id),
  created_at TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  file_count INTEGER NOT NULL,
  verification TEXT NOT NULL CHECK(verification = '强核验'),
  manifest_digest TEXT NOT NULL,
  summary TEXT NOT NULL,
  locked INTEGER NOT NULL DEFAULT 0,
  manifest_json TEXT NOT NULL DEFAULT '[]',
  objects_json TEXT NOT NULL DEFAULT '[]',
  objects_truncated INTEGER NOT NULL DEFAULT 1,
  manifest_truncated INTEGER NOT NULL DEFAULT 0,
  target_account_id TEXT REFERENCES storage_accounts(id),
  provider TEXT NOT NULL DEFAULT 'local-fs',
  account_snapshot_json TEXT NOT NULL DEFAULT '{}',
  deleted_at TEXT
);
CREATE TABLE IF NOT EXISTS commands (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes(id),
  run_id TEXT REFERENCES backup_runs(id),
  restore_job_id TEXT,
  type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','RESTORE_DOWNLOAD','UNINSTALL','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE','CLOUD_AUTH','STORAGE_DOWNLOAD','BACKUP_DELETE','STORAGE_PREVIEW','SOURCE_BROWSE','STORAGE_FOLDER_CREATE','STORAGE_QUOTA','STORAGE_RECYCLE_LIST','STORAGE_DOWNLOAD_URL','STORAGE_UPLOAD_PREPARE','STORAGE_UPLOAD_COMPLETE')),
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  ack_hash TEXT,
  message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  leased_at TEXT,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_node ON commands(node_id, status, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS storage_auth_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  requester_user_id TEXT NOT NULL REFERENCES users(id),
  status TEXT NOT NULL CHECK(status IN ('PENDING','AUTH_REQUIRED','SUCCEEDED','FAILED','UNKNOWN')),
  auth_page_url TEXT,
  qr_image_data_uri TEXT,
  root_ref TEXT,
  name_path TEXT,
  error_json TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_storage_auth_account ON storage_auth_requests(account_id,created_at DESC);
CREATE TABLE IF NOT EXISTS storage_download_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  requester_user_id TEXT NOT NULL REFERENCES users(id),
  path TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
  target_path TEXT,
  name TEXT,
  size_bytes INTEGER,
  sha256 TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_storage_download_account ON storage_download_requests(account_id,created_at DESC);
CREATE TABLE IF NOT EXISTS storage_preview_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  requester_user_id TEXT NOT NULL REFERENCES users(id),
  path TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
  result_json TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_storage_preview_account ON storage_preview_requests(account_id,created_at DESC);
CREATE TABLE IF NOT EXISTS backup_delete_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  version_id TEXT NOT NULL REFERENCES backup_sets(id) ON DELETE CASCADE,
  requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  parent_request_id TEXT REFERENCES resource_delete_requests(id) ON DELETE SET NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_delete_account ON backup_delete_requests(account_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_backup_delete_version ON backup_delete_requests(version_id);
CREATE TABLE IF NOT EXISTS source_browse_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  root TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
  result_json TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_source_browse_node ON source_browse_requests(node_id,created_at DESC);
CREATE TABLE IF NOT EXISTS storage_folder_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
  parent_path TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  path TEXT,
  status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_storage_folder_account ON storage_folder_requests(account_id,created_at DESC);
CREATE TABLE IF NOT EXISTS resource_delete_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  resource_type TEXT NOT NULL CHECK(resource_type IN ('task','account','node')),
  resource_id TEXT NOT NULL,
  requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN','CANCELLED')),
  delete_contents INTEGER NOT NULL DEFAULT 1 CHECK(delete_contents IN (0,1)),
  uninstall_agent INTEGER NOT NULL DEFAULT 1 CHECK(uninstall_agent IN (0,1)),
  command_id TEXT,
  steps_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_resource_delete_resource ON resource_delete_requests(resource_type,resource_id,created_at DESC);
CREATE TABLE IF NOT EXISTS restore_jobs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  version_id TEXT NOT NULL REFERENCES backup_sets(id),
  task_id TEXT NOT NULL REFERENCES backup_tasks(id),
  node_id TEXT NOT NULL REFERENCES nodes(id),
  target_path TEXT NOT NULL,
  operation TEXT NOT NULL DEFAULT 'legacy',
  target_root TEXT,
  files_json TEXT NOT NULL DEFAULT '[]',
  result_json TEXT,
  progress_json TEXT NOT NULL DEFAULT '{}',
  error_json TEXT,
  status TEXT NOT NULL,
  operator_user_id TEXT NOT NULL REFERENCES users(id),
  reviewed INTEGER NOT NULL DEFAULT 0,
  conclusion TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS ownership_migration_conflicts (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  candidate_user_ids_json TEXT NOT NULL DEFAULT '[]',
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(resource_type,resource_id)
);
CREATE TABLE IF NOT EXISTS idempotency_keys (
  actor_id TEXT NOT NULL,
  route TEXT NOT NULL,
  key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  response_status INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY(actor_id, route, key)
);
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_started INTEGER NOT NULL,
  count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  layer TEXT NOT NULL,
  scope TEXT NOT NULL,
  config_json TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT '草稿',
  current_version INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(organization_id, name)
);
CREATE TABLE IF NOT EXISTS policy_versions (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  config_json TEXT NOT NULL,
  digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT,
  UNIQUE(policy_id, version)
);
CREATE TABLE IF NOT EXISTS policy_bindings (
  policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  task_id TEXT NOT NULL REFERENCES backup_tasks(id) ON DELETE CASCADE,
  PRIMARY KEY(policy_id, task_id)
);
CREATE TABLE IF NOT EXISTS control_backups (
  id TEXT PRIMARY KEY,
  output_path TEXT NOT NULL UNIQUE,
  bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  integrity_check TEXT NOT NULL,
  restore_status TEXT NOT NULL DEFAULT '未验证',
  restore_report_json TEXT,
  created_at TEXT NOT NULL,
  verified_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_id TEXT,
  organization_id TEXT,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  result TEXT NOT NULL,
  request_id TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  previous_hash TEXT,
  event_hash TEXT,
  created_at TEXT NOT NULL
);
`

function migrateCommandsForProviderConfirmation(db) {
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE commands_provider_v2 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_provider_v2(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_provider_v2 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    db.exec('PRAGMA user_version = 2')
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}

function migrateAdminV3(db) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const nodeColumns = db.prepare('PRAGMA table_info(nodes)').all().map(column => column.name)
    if (!nodeColumns.includes('approval')) db.exec("ALTER TABLE nodes ADD COLUMN approval TEXT NOT NULL DEFAULT 'pre'")
    const auditColumns = db.prepare('PRAGMA table_info(audit_logs)').all().map(column => column.name)
    if (!auditColumns.includes('organization_id')) db.exec('ALTER TABLE audit_logs ADD COLUMN organization_id TEXT')
    if (!auditColumns.includes('details_json')) db.exec("ALTER TABLE audit_logs ADD COLUMN details_json TEXT NOT NULL DEFAULT '{}'")
    if (!auditColumns.includes('previous_hash')) db.exec('ALTER TABLE audit_logs ADD COLUMN previous_hash TEXT')
    if (!auditColumns.includes('event_hash')) db.exec('ALTER TABLE audit_logs ADD COLUMN event_hash TEXT')
    const organization = db.prepare('SELECT id FROM organizations ORDER BY created_at LIMIT 1').get()
    let previous = null
    const rows = db.prepare('SELECT * FROM audit_logs ORDER BY created_at,id').all()
    for (const row of rows) {
      const organizationId = row.organization_id || organization?.id || null
      const details = row.details_json || '{}'
      const eventHash = auditEventHash({ ...row, organization_id: organizationId, details_json: details, previous_hash: previous })
      db.prepare('UPDATE audit_logs SET organization_id=?,details_json=?,previous_hash=?,event_hash=? WHERE id=?')
        .run(organizationId, details, previous, eventHash, row.id)
      previous = eventHash
    }
    if (previous) db.prepare("INSERT INTO meta(key,value) VALUES('audit_chain_head',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(previous)
    db.exec('PRAGMA user_version = 3')
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}

function migrateRuntimeCommandsV4(db) {
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE commands_runtime_v4 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_runtime_v4(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_runtime_v4 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    db.exec('PRAGMA user_version = 4')
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}

function migrateStorageV7(db) {
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE storage_accounts_v7 (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id),
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT '未知',
      root TEXT NOT NULL,
      config_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`)
    db.exec(`INSERT INTO storage_accounts_v7(id,organization_id,name,provider,status,root,config_json,created_at,updated_at)
      SELECT id,organization_id,name,provider,status,root,config_json,created_at,updated_at FROM storage_accounts`)
    db.exec('DROP TABLE storage_accounts')
    db.exec('ALTER TABLE storage_accounts_v7 RENAME TO storage_accounts')
    db.exec(`CREATE TABLE commands_v7 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_v7(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_v7 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    const taskColumns = db.prepare('PRAGMA table_info(backup_tasks)').all().map(column => column.name)
    if (!taskColumns.includes('filters_json')) db.exec("ALTER TABLE backup_tasks ADD COLUMN filters_json TEXT NOT NULL DEFAULT '{}'")
    db.exec(`CREATE TABLE IF NOT EXISTS run_notes (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      run_id TEXT NOT NULL REFERENCES backup_runs(id) ON DELETE CASCADE,
      author_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_run_notes_run ON run_notes(run_id,created_at,id)')
    db.exec(`CREATE TABLE IF NOT EXISTS storage_browse_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      path TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL,
      result_json TEXT,
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_storage_browse_account ON storage_browse_requests(account_id,created_at DESC)')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('存储/任务 v7 迁移外键检查失败')
    db.exec('PRAGMA user_version=7')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* transaction may already be closed */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateManifestV8(db) {
  const columns = db.prepare('PRAGMA table_info(backup_sets)').all().map(column => column.name)
  if (!columns.includes('manifest_truncated')) {
    db.exec('ALTER TABLE backup_sets ADD COLUMN manifest_truncated INTEGER NOT NULL DEFAULT 0')
    // Pre-v8 rows may have been written by Agents that omitted the manifest.
    // Never reinterpret missing historical evidence as a complete listing.
    db.exec('UPDATE backup_sets SET manifest_truncated=1')
  }
  db.exec('PRAGMA user_version=8')
}

function migrateStorageLifecycleV9(db) {
  const addColumn = (table, name, declaration) => {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all().map(column => column.name)
    if (!columns.includes(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${declaration}`)
  }
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    addColumn('backup_tasks', 'manual_only', "INTEGER NOT NULL DEFAULT 0 CHECK(manual_only IN (0,1))")
    addColumn('storage_accounts', 'owner_user_id', 'TEXT REFERENCES users(id) ON DELETE SET NULL')
    addColumn('backup_runs', 'target_account_id', 'TEXT REFERENCES storage_accounts(id)')
    addColumn('backup_runs', 'provider', "TEXT NOT NULL DEFAULT 'local-fs'")
    addColumn('backup_runs', 'account_snapshot_json', "TEXT NOT NULL DEFAULT '{}'")
    addColumn('backup_runs', 'initiator_user_id', 'TEXT REFERENCES users(id) ON DELETE SET NULL')
    addColumn('backup_runs', 'manual_only', 'INTEGER NOT NULL DEFAULT 0 CHECK(manual_only IN (0,1))')
    addColumn('backup_sets', 'target_account_id', 'TEXT REFERENCES storage_accounts(id)')
    addColumn('backup_sets', 'provider', "TEXT NOT NULL DEFAULT 'local-fs'")
    addColumn('backup_sets', 'account_snapshot_json', "TEXT NOT NULL DEFAULT '{}'")

    // v8 had no immutable target snapshot. Reconstruct only what is knowable
    // from the task's current account and explicitly retain that limitation.
    db.exec(`
      UPDATE backup_runs SET
        target_account_id=(SELECT t.target_account_id FROM backup_tasks t WHERE t.id=backup_runs.task_id),
        provider=COALESCE((SELECT a.provider FROM backup_tasks t JOIN storage_accounts a ON a.id=t.target_account_id WHERE t.id=backup_runs.task_id),'local-fs'),
        account_snapshot_json=COALESCE((
          SELECT json_object(
            'initiatorUserId',NULL,
            'profile',json_extract(a.config_json,'$.profile'),
            'rootRef',a.root,
            'namePath',json_extract(a.config_json,'$.namePath'),
            'authGeneration',COALESCE(json_extract(a.config_json,'$.authGeneration'),0),
            'historical',json('true'),
            'historicalLimitation','v9 迁移按任务当前账号重建；不是执行时的不可变快照，发起人与历史改绑不可考'
          ) FROM backup_tasks t JOIN storage_accounts a ON a.id=t.target_account_id WHERE t.id=backup_runs.task_id
        ),json_object(
          'initiatorUserId',NULL,'profile',NULL,'rootRef',NULL,'namePath',NULL,'authGeneration',0,
          'historical',json('true'),'historicalLimitation','v9 迁移缺少可重建的当前账号；执行时快照不可考'
        )),
        manual_only=COALESCE((SELECT t.manual_only FROM backup_tasks t WHERE t.id=backup_runs.task_id),0)
    `)
    db.exec(`
      UPDATE backup_sets SET
        target_account_id=(SELECT r.target_account_id FROM backup_runs r WHERE r.id=backup_sets.run_id),
        provider=COALESCE((SELECT r.provider FROM backup_runs r WHERE r.id=backup_sets.run_id),'local-fs'),
        account_snapshot_json=COALESCE((
          SELECT r.account_snapshot_json FROM backup_runs r WHERE r.id=backup_sets.run_id
        ),json_object(
          'initiatorUserId',NULL,'profile',NULL,'rootRef',NULL,'namePath',NULL,'authGeneration',0,
          'historical',json('true'),'historicalLimitation','v9 迁移缺少对应运行；执行时账号快照不可考'
        ))
    `)

    db.exec(`CREATE TABLE commands_v9 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE','CLOUD_AUTH','STORAGE_DOWNLOAD')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_v9(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_v9 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')

    db.exec(`CREATE TABLE IF NOT EXISTS storage_auth_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      requester_user_id TEXT NOT NULL REFERENCES users(id),
      status TEXT NOT NULL CHECK(status IN ('PENDING','AUTH_REQUIRED','SUCCEEDED','FAILED','UNKNOWN')),
      auth_page_url TEXT,
      root_ref TEXT,
      name_path TEXT,
      error_json TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT,
      updated_at TEXT NOT NULL
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_storage_auth_account ON storage_auth_requests(account_id,created_at DESC)')
    db.exec(`CREATE TABLE IF NOT EXISTS storage_download_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      requester_user_id TEXT NOT NULL REFERENCES users(id),
      path TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
      target_path TEXT,
      name TEXT,
      size_bytes INTEGER,
      sha256 TEXT,
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT,
      updated_at TEXT NOT NULL
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_storage_download_account ON storage_download_requests(account_id,created_at DESC)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_runs_account ON backup_runs(target_account_id,created_at DESC)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_sets_account ON backup_sets(target_account_id,created_at DESC)')

    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('存储生命周期 v9 迁移外键检查失败')
    db.exec('PRAGMA user_version=9')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* transaction may already be closed */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateCloudAuthQrV10(db) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const columns = db.prepare('PRAGMA table_info(storage_auth_requests)').all().map(column => column.name)
    if (!columns.includes('qr_image_data_uri')) db.exec('ALTER TABLE storage_auth_requests ADD COLUMN qr_image_data_uri TEXT')
    db.exec('PRAGMA user_version=10')
    db.exec('COMMIT')
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  }
}

function migrateBackupOperationsV11(db) {
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    const versionColumns = db.prepare('PRAGMA table_info(backup_sets)').all().map(column => column.name)
    if (!versionColumns.includes('deleted_at')) db.exec('ALTER TABLE backup_sets ADD COLUMN deleted_at TEXT')
    db.exec(`CREATE TABLE commands_v11 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE','CLOUD_AUTH','STORAGE_DOWNLOAD','BACKUP_DELETE','STORAGE_PREVIEW')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_v11(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_v11 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    db.exec(`CREATE TABLE IF NOT EXISTS storage_preview_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      requester_user_id TEXT NOT NULL REFERENCES users(id),
      path TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
      result_json TEXT,
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_storage_preview_account ON storage_preview_requests(account_id,created_at DESC)')
    db.exec(`CREATE TABLE IF NOT EXISTS backup_delete_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      version_id TEXT NOT NULL REFERENCES backup_sets(id) ON DELETE CASCADE,
      requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_backup_delete_account ON backup_delete_requests(account_id,created_at DESC)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_backup_delete_version ON backup_delete_requests(version_id)')
    // Physical cleanup must never activate merely because an older installation
    // gained the retention feature. Fresh/new accounts retain the documented
    // default; upgraded accounts opt in explicitly through the retention API.
    db.exec("UPDATE storage_accounts SET config_json=json_set(config_json,'$.autoCleanup',json('false')) WHERE json_type(config_json,'$.autoCleanup') IS NULL")
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('备份删除/文件预览 v11 迁移外键检查失败')
    db.exec('PRAGMA user_version=11')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* transaction may already be closed */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateIndependentResourcesV12(db) {
  const addColumn = (table, name, declaration) => {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all().map(column => column.name)
    if (!columns.includes(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${declaration}`)
  }
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    addColumn('storage_accounts', 'credential_ciphertext', 'TEXT')
    addColumn('storage_accounts', 'credential_updated_at', 'TEXT')
    addColumn('storage_accounts', 'credential_version', 'INTEGER NOT NULL DEFAULT 0')
    addColumn('storage_accounts', 'deleted_at', 'TEXT')
    addColumn('backup_tasks', 'task_type', "TEXT NOT NULL DEFAULT '普通目录完整快照'")
    addColumn('backup_tasks', 'deleted_at', 'TEXT')
    addColumn('nodes', 'deleted_at', 'TEXT')
    addColumn('backup_delete_requests', 'parent_request_id', 'TEXT REFERENCES resource_delete_requests(id) ON DELETE SET NULL')
    db.exec(`CREATE TABLE commands_v12 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE','CLOUD_AUTH','STORAGE_DOWNLOAD','BACKUP_DELETE','STORAGE_PREVIEW','SOURCE_BROWSE','STORAGE_FOLDER_CREATE')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_v12(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_v12 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    db.exec(`CREATE TABLE IF NOT EXISTS source_browse_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      root TEXT NOT NULL,
      path TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
      result_json TEXT,
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_source_browse_node ON source_browse_requests(node_id,created_at DESC)')
    db.exec(`CREATE TABLE IF NOT EXISTS storage_folder_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      parent_path TEXT NOT NULL DEFAULT '',
      name TEXT NOT NULL,
      path TEXT,
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_storage_folder_account ON storage_folder_requests(account_id,created_at DESC)')
    db.exec(`CREATE TABLE IF NOT EXISTS resource_delete_requests (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      resource_type TEXT NOT NULL CHECK(resource_type IN ('task','account','node')),
      resource_id TEXT NOT NULL,
      requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN')),
      error_json TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    )`)
    db.exec('CREATE INDEX IF NOT EXISTS idx_resource_delete_resource ON resource_delete_requests(resource_type,resource_id,created_at DESC)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_backup_delete_parent ON backup_delete_requests(parent_request_id)')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('独立节点与存储 v12 迁移外键检查失败')
    db.exec('PRAGMA user_version=12')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* transaction may already be closed */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

// Direct control-plane QR authorization does not need an Agent execution node.
// Rebuild only the auth table so its execution evidence remains optional.
function migrateDirectCloudAuthV13(db) {
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE storage_auth_requests_v13 (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES storage_accounts(id) ON DELETE CASCADE,
      node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
      command_id TEXT UNIQUE REFERENCES commands(id) ON DELETE SET NULL,
      requester_user_id TEXT NOT NULL REFERENCES users(id),
      status TEXT NOT NULL CHECK(status IN ('PENDING','AUTH_REQUIRED','SUCCEEDED','FAILED','UNKNOWN')),
      auth_page_url TEXT,
      qr_image_data_uri TEXT,
      root_ref TEXT,
      name_path TEXT,
      error_json TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT,
      updated_at TEXT NOT NULL
    )`)
    db.exec(`INSERT INTO storage_auth_requests_v13(
      id,organization_id,account_id,node_id,command_id,requester_user_id,status,auth_page_url,qr_image_data_uri,
      root_ref,name_path,error_json,expires_at,created_at,started_at,finished_at,updated_at
    ) SELECT id,organization_id,account_id,node_id,command_id,requester_user_id,status,auth_page_url,qr_image_data_uri,
      root_ref,name_path,error_json,expires_at,created_at,started_at,finished_at,updated_at FROM storage_auth_requests`)
    db.exec('DROP TABLE storage_auth_requests')
    db.exec('ALTER TABLE storage_auth_requests_v13 RENAME TO storage_auth_requests')
    // Active pre-v13 Agent challenges cannot survive a provider/node removal.
    // Cancel their commands and continue them as direct control-plane sessions;
    // terminal authorization history keeps its original execution coordinates.
    db.exec(`UPDATE commands SET status='CANCELLED',message='v13 迁移：等待中的 Agent 授权改为控制面直连',completed_at=COALESCE(completed_at,datetime('now'))
      WHERE id IN (SELECT command_id FROM storage_auth_requests WHERE status IN ('PENDING','AUTH_REQUIRED') AND command_id IS NOT NULL)`)
    db.exec(`UPDATE storage_auth_requests SET node_id=NULL,command_id=NULL,auth_page_url=NULL,qr_image_data_uri=NULL
      WHERE status IN ('PENDING','AUTH_REQUIRED')`)
    db.exec('CREATE INDEX idx_storage_auth_account ON storage_auth_requests(account_id,created_at DESC)')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('直接云盘授权 v13 迁移外键检查失败')
    db.exec('PRAGMA user_version=13')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateCanonicalResourceNamesV14(db) {
  const tables = [
    ['nodes', '节点'],
    ['storage_accounts', '存储空间'],
    ['backup_tasks', '任务'],
  ]
  const shortId = value => {
    const safe = String(value).replace(/[^A-Za-z0-9_-]/g, '')
    return safe || createHash('sha256').update(String(value)).digest('hex')
  }
  const canonicalOrFallback = (table, label, row) => {
    try { return packageName(row.name, `${label}名称`) } catch { return `${label}-${shortId(row.id).slice(0, 8)}` }
  }
  const uniqueRename = (base, id, used) => {
    const safeId = shortId(id)
    const suffixes = [safeId.slice(0, Math.min(8, safeId.length))]
    for (let length = 12; length <= safeId.length; length += 4) suffixes.push(safeId.slice(0, length))
    if (safeId.length > 8 && suffixes.at(-1) !== safeId) suffixes.push(safeId)
    const digest = createHash('sha256').update(String(id)).digest('hex')
    for (let length = 8; length <= 64; length += 4) suffixes.push(digest.slice(0, length))
    for (const suffix of suffixes) {
      const stem = base.slice(0, Math.max(1, 117 - suffix.length)).trimEnd()
      try {
        const candidate = packageName(`${stem} ~ ${suffix}`, '迁移资源名称')
        if (!used.has(candidate)) return candidate
      } catch { /* try a longer audit-safe ID suffix */ }
    }
    throw new Error(`v14 无法为资源 ${String(id)} 分配唯一安全名称`)
  }

  db.exec('BEGIN IMMEDIATE')
  try {
    for (const [table, label] of tables) {
      const rows = db.prepare(`SELECT id,organization_id,name,created_at FROM ${table}
        WHERE deleted_at IS NULL ORDER BY organization_id,created_at,id`).all()
      const used = new Set()
      for (const row of rows) {
        const scope = row.organization_id
        const originalBase = canonicalOrFallback(table, label, row)
        const scopedBase = `${scope}\0${originalBase}`
        let nextName = originalBase
        if (used.has(scopedBase)) {
          const scopedNames = new Set([...used].filter(value => value.startsWith(`${scope}\0`)).map(value => value.slice(scope.length + 1)))
          nextName = uniqueRename(originalBase, row.id, scopedNames)
        }
        used.add(`${scope}\0${nextName}`)
        if (nextName !== row.name) db.prepare(`UPDATE ${table} SET name=? WHERE id=?`).run(nextName, row.id)
      }
      db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS uq_${table}_org_active_name
        ON ${table}(organization_id,name) WHERE deleted_at IS NULL`)
      for (const action of ['insert', 'update']) {
        const updateClause = action === 'update' ? ' OF name,deleted_at' : ''
        db.exec(`CREATE TRIGGER IF NOT EXISTS trg_${table}_canonical_name_${action}
          BEFORE ${action.toUpperCase()}${updateClause} ON ${table}
          WHEN NEW.deleted_at IS NULL AND canonical_resource_name(NEW.name) IS NOT NEW.name
          BEGIN SELECT RAISE(ABORT,'RESOURCE_NAME_NOT_CANONICAL'); END`)
      }
    }
    db.exec('PRAGMA user_version=14')
    db.exec('COMMIT')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    throw error
  }
}

function migrateOptionalEncryptionV15(db) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const columns = db.prepare('PRAGMA table_info(backup_tasks)').all().map(column => column.name)
    if (!columns.includes('encrypted')) {
      db.exec('ALTER TABLE backup_tasks ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0 CHECK(encrypted IN (0,1))')
    }
    if (!columns.includes('encryption_legacy')) {
      db.exec('ALTER TABLE backup_tasks ADD COLUMN encryption_legacy INTEGER NOT NULL DEFAULT 0 CHECK(encryption_legacy IN (0,1))')
    }
    // Before v15 the package description was the only durable cloud encryption
    // hint: AES-256 meant encrypted, another nonempty description meant plaintext,
    // and an empty legacy description retained the historical encrypted default.
    // local-fs has only an AES execution path, independent of that old label.
    // Preserve behavior for existing tasks and mark only cloud tasks for legacy
    // descriptor parsing. Never reconstruct old run/set snapshots from mutable state.
    db.exec(`UPDATE backup_tasks SET
      encrypted=CASE
        WHEN EXISTS(SELECT 1 FROM storage_accounts a WHERE a.id=backup_tasks.target_account_id AND a.provider='local-fs') THEN 1
        WHEN package='' OR instr(lower(package),'aes-256')>0 THEN 1 ELSE encrypted END,
      encryption_legacy=CASE
        WHEN EXISTS(SELECT 1 FROM storage_accounts a WHERE a.id=backup_tasks.target_account_id AND a.provider<>'local-fs') THEN 1 ELSE 0 END`)
    db.exec('PRAGMA user_version=15')
    db.exec('COMMIT')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    throw error
  }
}

function migrateTaskDeletionModeV16(db) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const columns = db.prepare('PRAGMA table_info(resource_delete_requests)').all().map(column => column.name)
    if (!columns.includes('delete_contents')) {
      // Existing requests predate preserve-by-default and may already have
      // cloud deletion children. Keep their original destructive semantics.
      db.exec("ALTER TABLE resource_delete_requests ADD COLUMN delete_contents INTEGER NOT NULL DEFAULT 1 CHECK(delete_contents IN (0,1))")
    }
    db.exec('PRAGMA user_version=16')
    db.exec('COMMIT')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    throw error
  }
}

function migrateCloudWorkspaceV17(db) {
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE commands_v17 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE','CLOUD_AUTH','STORAGE_DOWNLOAD','BACKUP_DELETE','STORAGE_PREVIEW','SOURCE_BROWSE','STORAGE_FOLDER_CREATE','STORAGE_QUOTA','STORAGE_RECYCLE_LIST','STORAGE_DOWNLOAD_URL','STORAGE_UPLOAD_PREPARE','STORAGE_UPLOAD_COMPLETE')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_v17(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_v17 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('云工作区命令 v17 迁移外键检查失败')
    db.exec('PRAGMA user_version=17')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateOfficialDirectAccountsV18(db) {
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE storage_accounts_v18 (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id),
      name TEXT NOT NULL,
      provider TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT '未知',
      root TEXT NOT NULL,
      config_json TEXT NOT NULL DEFAULT '{}',
      credential_ciphertext TEXT,
      credential_updated_at TEXT,
      credential_version INTEGER NOT NULL DEFAULT 0,
      deleted_at TEXT,
      owner_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`)
    db.exec(`INSERT INTO storage_accounts_v18(
      id,organization_id,name,provider,status,root,config_json,credential_ciphertext,credential_updated_at,
      credential_version,deleted_at,owner_user_id,created_at,updated_at
    ) SELECT id,organization_id,name,provider,status,root,config_json,credential_ciphertext,credential_updated_at,
      credential_version,deleted_at,owner_user_id,created_at,updated_at FROM storage_accounts`)
    db.exec('DROP TABLE storage_accounts')
    db.exec('ALTER TABLE storage_accounts_v18 RENAME TO storage_accounts')
    db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS uq_storage_accounts_org_active_name
      ON storage_accounts(organization_id,name) WHERE deleted_at IS NULL`)
    for (const action of ['insert', 'update']) {
      const updateClause = action === 'update' ? ' OF name,deleted_at' : ''
      db.exec(`CREATE TRIGGER IF NOT EXISTS trg_storage_accounts_canonical_name_${action}
        BEFORE ${action.toUpperCase()}${updateClause} ON storage_accounts
        WHEN NEW.deleted_at IS NULL AND canonical_resource_name(NEW.name) IS NOT NEW.name
        BEGIN SELECT RAISE(ABORT,'RESOURCE_NAME_NOT_CANONICAL'); END`)
    }
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('官方直连存储账号 v18 迁移外键检查失败')
    db.exec('PRAGMA user_version=18')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateUserRolesV19(db) {
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    db.exec(`CREATE TABLE users_v19 (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id),
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      name TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer','user')),
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
      password_hash TEXT NOT NULL,
      totp_secret TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`)
    db.exec(`INSERT INTO users_v19(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
      SELECT id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at FROM users`)
    db.exec('DROP TABLE users')
    db.exec('ALTER TABLE users_v19 RENAME TO users')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('用户类型 v19 迁移外键检查失败')
    db.exec('PRAGMA user_version=19')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateOwnershipAndRecoveryV20(db) {
  const addColumn = (table, name, declaration) => {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all().map(column => column.name)
    if (!columns.includes(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${declaration}`)
  }
  const hasTable = table => Boolean(db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name=?").get(table))
  db.exec('PRAGMA foreign_keys=OFF')
  db.exec('BEGIN IMMEDIATE')
  try {
    addColumn('nodes', 'owner_user_id', 'TEXT REFERENCES users(id) ON DELETE SET NULL')
    addColumn('nodes', 'host_note', "TEXT NOT NULL DEFAULT ''")
    addColumn('nodes', 'metrics_json', 'TEXT')
    addColumn('nodes', 'metrics_sampled_at', 'TEXT')
    addColumn('nodes', 'metrics_received_at', 'TEXT')
    addColumn('nodes', 'download_root', 'TEXT')
    addColumn('storage_accounts', 'provider_disabled_at', 'TEXT')
    addColumn('backup_tasks', 'owner_user_id', 'TEXT REFERENCES users(id) ON DELETE SET NULL')
    addColumn('backup_sets', 'objects_json', "TEXT NOT NULL DEFAULT '[]'")
    addColumn('backup_sets', 'objects_truncated', 'INTEGER NOT NULL DEFAULT 1')
    addColumn('restore_jobs', 'operation', "TEXT NOT NULL DEFAULT 'legacy'")
    addColumn('restore_jobs', 'target_root', 'TEXT')
    addColumn('restore_jobs', 'files_json', "TEXT NOT NULL DEFAULT '[]'")
    addColumn('restore_jobs', 'result_json', 'TEXT')
    addColumn('restore_jobs', 'progress_json', "TEXT NOT NULL DEFAULT '{}'")
    addColumn('restore_jobs', 'error_json', 'TEXT')
    addColumn('restore_jobs', 'updated_at', 'TEXT')
    addColumn('resource_delete_requests', 'uninstall_agent', 'INTEGER NOT NULL DEFAULT 1 CHECK(uninstall_agent IN (0,1))')
    addColumn('resource_delete_requests', 'command_id', 'TEXT')
    addColumn('resource_delete_requests', 'steps_json', "TEXT NOT NULL DEFAULT '{}'")
    addColumn('resource_delete_requests', 'updated_at', 'TEXT')
    if (hasTable('provider_definitions')) addColumn('provider_definitions', 'invalidate_existing', 'INTEGER NOT NULL DEFAULT 0')
    if (hasTable('provider_plugin_configs')) addColumn('provider_plugin_configs', 'invalidate_existing', 'INTEGER NOT NULL DEFAULT 0')

    db.exec(`CREATE TABLE users_v20 (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id),
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      name TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','user')),
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
      password_hash TEXT NOT NULL,
      totp_secret TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`)
    db.exec(`INSERT INTO users_v20(id,organization_id,email,name,role,status,password_hash,totp_secret,created_at,updated_at)
      SELECT id,organization_id,email,name,CASE WHEN role='admin' THEN 'admin' ELSE 'user' END,status,password_hash,totp_secret,created_at,updated_at FROM users`)
    db.exec('DROP TABLE users')
    db.exec('ALTER TABLE users_v20 RENAME TO users')

    db.exec(`CREATE TABLE commands_v20 (
      id TEXT PRIMARY KEY,
      node_id TEXT NOT NULL REFERENCES nodes(id),
      run_id TEXT REFERENCES backup_runs(id),
      restore_job_id TEXT,
      type TEXT NOT NULL CHECK(type IN ('BACKUP_RUN','RESTORE','RESTORE_DOWNLOAD','UNINSTALL','PROVIDER_OPERATION_CONFIRM','SCAN_PREVIEW','RECOVERY_EVIDENCE','STORAGE_BROWSE','CLOUD_AUTH','STORAGE_DOWNLOAD','BACKUP_DELETE','STORAGE_PREVIEW','SOURCE_BROWSE','STORAGE_FOLDER_CREATE','STORAGE_QUOTA','STORAGE_RECYCLE_LIST','STORAGE_DOWNLOAD_URL','STORAGE_UPLOAD_PREPARE','STORAGE_UPLOAD_COMPLETE')),
      payload_json TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      ack_hash TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      leased_at TEXT,
      completed_at TEXT
    )`)
    db.exec(`INSERT INTO commands_v20(id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at)
      SELECT id,node_id,run_id,restore_job_id,type,payload_json,status,ack_hash,message,created_at,leased_at,completed_at FROM commands`)
    db.exec('DROP TABLE commands')
    db.exec('ALTER TABLE commands_v20 RENAME TO commands')
    db.exec('CREATE INDEX idx_commands_node ON commands(node_id, status, created_at)')
    db.exec('CREATE UNIQUE INDEX uq_command_run ON commands(run_id) WHERE run_id IS NOT NULL')
    db.exec(`CREATE TABLE IF NOT EXISTS ownership_migration_conflicts (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      candidate_user_ids_json TEXT NOT NULL DEFAULT '[]',
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE(resource_type,resource_id)
    )`)

    const timestamp = new Date().toISOString()
    const validOwner = (userId, organizationId) => userId && db.prepare('SELECT 1 AS ok FROM users WHERE id=? AND organization_id=?').get(userId, organizationId)
    const recordConflict = (organizationId, resourceType, resourceId, candidates, reason) => {
      db.prepare(`INSERT INTO ownership_migration_conflicts(id,organization_id,resource_type,resource_id,candidate_user_ids_json,reason,created_at)
        VALUES(?,?,?,?,?,?,?) ON CONFLICT(resource_type,resource_id) DO UPDATE SET candidate_user_ids_json=excluded.candidate_user_ids_json,reason=excluded.reason`)
        .run(`ownership-${resourceType}-${resourceId}`, organizationId, resourceType, resourceId, JSON.stringify(candidates), reason, timestamp)
    }
    const candidatesFor = (resourceType, resourceId, organizationId) => {
      const directTable = resourceType === 'node' ? 'user_node_grants' : 'user_account_grants'
      const idColumn = resourceType === 'node' ? 'node_id' : 'account_id'
      const groupTable = resourceType === 'node' ? 'access_group_nodes' : 'access_group_accounts'
      const direct = db.prepare(`SELECT g.user_id AS id FROM ${directTable} g JOIN users u ON u.id=g.user_id
        WHERE g.${idColumn}=? AND u.role='user' AND u.organization_id=?`).all(resourceId, organizationId)
      const inherited = db.prepare(`SELECT m.user_id AS id FROM access_group_members m JOIN ${groupTable} gr ON gr.group_id=m.group_id
        JOIN access_groups ag ON ag.id=m.group_id JOIN users u ON u.id=m.user_id
        WHERE gr.${idColumn}=? AND u.role='user' AND u.organization_id=? AND ag.organization_id=?`).all(resourceId, organizationId, organizationId)
      return [...new Set([...direct, ...inherited].map(row => row.id))].sort()
    }
    for (const [resourceType, table] of [['node', 'nodes'], ['account', 'storage_accounts']]) {
      for (const resource of db.prepare(`SELECT id,organization_id,owner_user_id FROM ${table}`).all()) {
        if (validOwner(resource.owner_user_id, resource.organization_id)) continue
        const candidates = candidatesFor(resourceType, resource.id, resource.organization_id)
        if (candidates.length === 1) {
          db.prepare(`UPDATE ${table} SET owner_user_id=? WHERE id=?`).run(candidates[0], resource.id)
          db.prepare('DELETE FROM ownership_migration_conflicts WHERE resource_type=? AND resource_id=?').run(resourceType, resource.id)
        } else {
          db.prepare(`UPDATE ${table} SET owner_user_id=NULL WHERE id=?`).run(resource.id)
          recordConflict(resource.organization_id, resourceType, resource.id, candidates,
            candidates.length > 1 ? '旧授权对应多个普通用户，未选择共享凭据或资源归属；仅管理员可处理' : '没有可唯一确定的普通用户归属；仅管理员可处理')
        }
      }
    }
    for (const task of db.prepare('SELECT id,organization_id,node_id,target_account_id,owner_user_id FROM backup_tasks').all()) {
      if (validOwner(task.owner_user_id, task.organization_id)) continue
      const nodeOwner = db.prepare('SELECT owner_user_id FROM nodes WHERE id=? AND organization_id=?').get(task.node_id, task.organization_id)?.owner_user_id || null
      const accountOwner = db.prepare('SELECT owner_user_id FROM storage_accounts WHERE id=? AND organization_id=?').get(task.target_account_id, task.organization_id)?.owner_user_id || null
      if (nodeOwner && nodeOwner === accountOwner) {
        db.prepare('UPDATE backup_tasks SET owner_user_id=? WHERE id=?').run(nodeOwner, task.id)
      } else {
        db.prepare('UPDATE backup_tasks SET owner_user_id=NULL WHERE id=?').run(task.id)
        recordConflict(task.organization_id, 'task', task.id, [...new Set([nodeOwner, accountOwner].filter(Boolean))].sort(),
          '节点与存储账号未能映射到同一明确所有者；任务仅管理员可处理，历史批次保留')
      }
    }
    db.exec('CREATE INDEX IF NOT EXISTS idx_nodes_owner ON nodes(owner_user_id,deleted_at)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_accounts_owner ON storage_accounts(owner_user_id,deleted_at)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_tasks_owner ON backup_tasks(owner_user_id,deleted_at)')
    db.exec('CREATE INDEX IF NOT EXISTS idx_restore_jobs_operation ON restore_jobs(operation,created_at DESC)')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error(`两类用户、资源归属与下载恢复 v20 迁移外键检查失败: ${JSON.stringify(violations.slice(0, 5))}`)
    db.exec('PRAGMA user_version=20')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

function migrateResourceDeletionCancellationV21(db) {
  const existing = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='resource_delete_requests'").get()
  if (!existing || existing.sql.includes("'CANCELLED'")) {
    db.exec('PRAGMA user_version=21')
    return
  }
  db.exec('PRAGMA foreign_keys=OFF')
  try {
    db.exec('BEGIN')
    db.exec(`CREATE TABLE resource_delete_requests_v21 (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      resource_type TEXT NOT NULL CHECK(resource_type IN ('task','account','node')),
      resource_id TEXT NOT NULL,
      requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCEEDED','FAILED','UNKNOWN','CANCELLED')),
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
    db.exec(`INSERT INTO resource_delete_requests_v21
      (id,organization_id,resource_type,resource_id,requester_user_id,status,delete_contents,uninstall_agent,
       command_id,steps_json,updated_at,error_json,created_at,started_at,finished_at)
      SELECT id,organization_id,resource_type,resource_id,requester_user_id,status,delete_contents,uninstall_agent,
       command_id,steps_json,updated_at,error_json,created_at,started_at,finished_at FROM resource_delete_requests`)
    db.exec('DROP TABLE resource_delete_requests')
    db.exec('ALTER TABLE resource_delete_requests_v21 RENAME TO resource_delete_requests')
    db.exec('CREATE INDEX IF NOT EXISTS idx_resource_delete_resource ON resource_delete_requests(resource_type,resource_id,created_at DESC)')
    const violations = db.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error(`删除请求取消状态 v21 迁移外键检查失败: ${JSON.stringify(violations.slice(0, 5))}`)
    db.exec('PRAGMA user_version=21')
    db.exec('COMMIT')
    db.exec('PRAGMA foreign_keys=ON')
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve original failure */ }
    db.exec('PRAGMA foreign_keys=ON')
    throw error
  }
}

export function ensureCoreCompatibilitySchema(db) {
  const addColumn = (table, name, declaration) => {
    if (!db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name=?").get(table)) return
    const columns = db.prepare(`PRAGMA table_info(${table})`).all().map(column => column.name)
    if (!columns.includes(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${declaration}`)
  }
  addColumn('provider_definitions', 'invalidate_existing', 'INTEGER NOT NULL DEFAULT 0')
  addColumn('provider_plugin_configs', 'invalidate_existing', 'INTEGER NOT NULL DEFAULT 0')
  addColumn('storage_accounts', 'provider_disabled_at', 'TEXT')
}

function ensureNodeProviderType(db) {
  const columns = db.prepare('PRAGMA table_info(nodes)').all().map(column => column.name)
  if (!columns.includes('provider_type')) {
    db.exec("ALTER TABLE nodes ADD COLUMN provider_type TEXT NOT NULL DEFAULT ''")
  }
}

export function openDatabase(dbPath) {
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 })
  const db = new DatabaseSync(dbPath)
  db.function('canonical_resource_name', { deterministic: true }, value => {
    try { return packageName(value, '资源名称') } catch { return null }
  })
  db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;')
  db.exec(SCHEMA)
  const version = db.prepare('PRAGMA user_version').get().user_version
  if (version < 1) db.exec('PRAGMA user_version = 1')
  if (version < 2) migrateCommandsForProviderConfirmation(db)
  if (version < 3) migrateAdminV3(db)
  if (version < 4) migrateRuntimeCommandsV4(db)
  if (version < 7) migrateStorageV7(db)
  if (version < 8) migrateManifestV8(db)
  if (version < 9) migrateStorageLifecycleV9(db)
  if (version < 10) migrateCloudAuthQrV10(db)
  if (version < 11) migrateBackupOperationsV11(db)
  if (version < 12) migrateIndependentResourcesV12(db)
  if (version < 13) migrateDirectCloudAuthV13(db)
  if (version < 14) migrateCanonicalResourceNamesV14(db)
  if (version < 15) migrateOptionalEncryptionV15(db)
  if (version < 16) migrateTaskDeletionModeV16(db)
  if (version < 17) migrateCloudWorkspaceV17(db)
  if (version < 18) migrateOfficialDirectAccountsV18(db)
  if (version < 19) migrateUserRolesV19(db)
  if (version < 20) migrateOwnershipAndRecoveryV20(db)
  if (version < 21) migrateResourceDeletionCancellationV21(db)
  ensureNodeProviderType(db)
  return db
}

export function transaction(db, callback) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const result = callback()
    db.exec('COMMIT')
    return result
  } catch (error) {
    try { db.exec('ROLLBACK') } catch { /* preserve the original failure */ }
    throw error
  }
}

export function nowIso(clock = Date) {
  return new clock().toISOString()
}

export function closeDatabase(db) {
  try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)') } catch { /* best effort during shutdown */ }
  db.close()
}
