/**
 * Generic trusted-gateway identity and local directory grant storage.
 *
 * The records in this module are deliberately provider-neutral: an installed
 * platform adapter supplies the authenticated identity headers and directory
 * list, while this module only owns mapping, visibility and append-only
 * revocation checks. No platform token or credential is persisted here.
 */

export function ensureGatewaySchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS gateway_identities (
      gateway TEXT NOT NULL,
      external_uid TEXT NOT NULL,
      user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      username TEXT NOT NULL DEFAULT '',
      csrf_token TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      PRIMARY KEY(gateway, external_uid)
    );
    CREATE TABLE IF NOT EXISTS gateway_directory_grants (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      gateway TEXT NOT NULL,
      external_uid TEXT NOT NULL,
      path TEXT NOT NULL,
      readable INTEGER NOT NULL DEFAULT 0 CHECK(readable IN (0,1)),
      writable INTEGER NOT NULL DEFAULT 0 CHECK(writable IN (0,1)),
      deletable INTEGER NOT NULL DEFAULT 0 CHECK(deletable IN (0,1)),
      active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      revoked_at TEXT,
      UNIQUE(user_id, path)
    );
    CREATE INDEX IF NOT EXISTS idx_gateway_grants_user ON gateway_directory_grants(user_id, active);
    CREATE TABLE IF NOT EXISTS gateway_local_storage (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL UNIQUE REFERENCES storage_accounts(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL
    );
  `)
}

export function gatewayLocalNodeId(db) {
  return db.prepare("SELECT value FROM meta WHERE key='gateway_local_node_id'").get()?.value || null
}

export function isGatewayLocalNode(db, nodeId) {
  const localNodeId = gatewayLocalNodeId(db)
  return Boolean(localNodeId && nodeId === localNodeId)
}

export function activeGatewayGrants(db, userId) {
  return db.prepare(`SELECT path,readable,writable,deletable,first_seen_at,last_seen_at
    FROM gateway_directory_grants WHERE user_id=? AND active=1 AND readable=1 ORDER BY path`).all(userId)
}

export function hasActiveGatewayGrant(db, userId) {
  return Boolean(db.prepare(`SELECT 1 AS ok FROM gateway_directory_grants
    WHERE user_id=? AND active=1 AND readable=1 LIMIT 1`).get(userId))
}

export function userCanAccessGatewayLocalNode(db, userId, nodeId) {
  return isGatewayLocalNode(db, nodeId) && hasActiveGatewayGrant(db, userId)
}

/** Effective source roots for one user; gateway local node never exposes another user's paths. */
export function effectiveSourceRoots(db, node, auth) {
  if (!isGatewayLocalNode(db, node.id)) {
    return JSON.parse(node.source_roots || '[]')
  }
  return activeGatewayGrants(db, auth.user.id).map(row => row.path)
}

export function isPathInsideGrant(pathValue, grants) {
  const normalized = pathValue
  return grants.some(root => {
    if (typeof root !== 'string' || !root) return false
    return normalized === root || normalized.startsWith(`${root}/`)
  })
}

export function taskCoveredByGrants(sourcePaths, grants) {
  if (!Array.isArray(sourcePaths) || sourcePaths.length === 0 || grants.length === 0) return false
  return sourcePaths.every(source => typeof source === 'string' && isPathInsideGrant(source, grants))
}
