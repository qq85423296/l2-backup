import { randomUUID } from 'node:crypto'
import { hashPassword, randomToken, sha256 } from './lib/crypto.js'
import { nowIso, transaction } from './db.js'

export async function bootstrap(db, config) {
  const existing = db.prepare('SELECT COUNT(*) AS count FROM users').get().count
  if (existing > 0) return null
  const setupMode = config.setupMode === true
  const gatewayMode = config.gatewayMode === true
  const password = setupMode ? `${randomToken(18)}Aa1` : (config.adminPassword || `${randomToken(18)}Aa1`)
  const enrollmentToken = config.bootstrapAgentToken || randomToken()
  const passwordHash = await hashPassword(password)
  const ids = { organization: randomUUID(), user: randomUUID(), node: config.bootstrapNodeId, account: randomUUID() }
  const timestamp = nowIso()
  transaction(db, () => {
    db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run(ids.organization, '默认组织', timestamp)
    if (gatewayMode) {
      // 商店版由声明网关提供身份；本机节点与 Agent 凭据先建立，用户与实际授权
      // 在网关身份首次到达及目录授权同步时才创建，避免预置无归属管理员。
      db.prepare(`INSERT INTO nodes(id,organization_id,name,host,source_roots,owner_user_id,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?)`).run(ids.node, ids.organization, '本机节点', 'localhost', JSON.stringify(config.sourceRoots), null, timestamp, timestamp)
      db.prepare(`INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,created_at)
        VALUES(?,?,?,?,?)`).run(randomUUID(), ids.node, sha256(enrollmentToken), new Date(Date.parse(timestamp) + 15 * 60 * 1000).toISOString(), timestamp)
      db.prepare("INSERT INTO meta(key,value) VALUES('bootstrapped_at',?)").run(timestamp)
      db.prepare("INSERT INTO meta(key,value) VALUES('internal_node_id',?)").run(ids.node)
      db.prepare("INSERT INTO meta(key,value) VALUES('gateway_local_node_id',?)").run(ids.node)
      return
    }
    db.prepare(`INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at)
      VALUES(?,?,?,?, 'admin',?,?,?,?)`).run(ids.user, ids.organization, config.adminEmail, '系统管理员', passwordHash, '', timestamp, timestamp)
    db.prepare(`INSERT INTO nodes(id,organization_id,name,host,source_roots,owner_user_id,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?)`).run(ids.node, ids.organization, '本地节点', 'localhost', JSON.stringify(config.sourceRoots), ids.user, timestamp, timestamp)
    db.prepare(`INSERT INTO enrollment_tokens(id,node_id,token_hash,expires_at,created_at)
      VALUES(?,?,?,?,?)`).run(randomUUID(), ids.node, sha256(enrollmentToken), new Date(Date.parse(timestamp) + 15 * 60 * 1000).toISOString(), timestamp)
    if (!setupMode) {
      db.prepare(`INSERT INTO storage_accounts(id,organization_id,name,provider,root,config_json,owner_user_id,created_at,updated_at)
        VALUES(?,?,?,'local-fs',?,?,?,?,?)`).run(ids.account, ids.organization, '本地文件备份', config.repositoryRoot, JSON.stringify({ type: 'local-fs', root: config.repositoryRoot }), ids.user, timestamp, timestamp)
      db.prepare('INSERT INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(ids.account, ids.node)
    }
    db.prepare("INSERT INTO meta(key,value) VALUES('bootstrapped_at',?)").run(timestamp)
    if (setupMode) {
      db.prepare("INSERT INTO meta(key,value) VALUES('internal_node_id',?)").run(ids.node)
      db.prepare("INSERT INTO meta(key,value) VALUES('setup_required','1')").run()
    }
  })
  return {
    nodeId: ids.node,
    ...(!setupMode && !gatewayMode && !config.adminPassword ? { generatedAdminPassword: password } : {}),
    ...(config.bootstrapAgentToken ? {} : { generatedEnrollmentToken: enrollmentToken }),
  }
}
