import { ApiError } from '../lib/errors.js'
import { canAccessNode, scopedAccount, scopedNode } from '../policy.js'
import { createNode, rotateEnrollmentToken } from './admin.js'
import { diagnoseNode, reauthAccount, testAccount } from './admin-pages.js'
import { requirePermission } from './access-control.js'
import { accountConfig, requireEnabledAccountProvider } from './storage-common.js'
import { getProviderDefinition } from './provider-registry.js'

// User resource operations reuse the existing node/account schema. Keep this
// initialization hook idempotent so the route composition root can call it on
// every startup without introducing a second migration owner.
export function ensureUserResourcesSchema() {}

export function scopedActiveAccount(db, auth, accountId) {
  return scopedAccount(db, auth, accountId)
}

function requireNodeSelfService(auth) {
  if (!['admin', 'user'].includes(auth.user.role)) throw new ApiError(403, 'ROLE_INVALID', '账号类型无效')
}

export function userCreateNode(db, auth, body, requestId) {
  requireNodeSelfService(auth)
  return createNode(db, auth, body, requestId)
}

export function userRotateEnrollment(db, auth, nodeId, requestId) {
  scopedNode(db, auth, nodeId)
  requireNodeSelfService(auth)
  return rotateEnrollmentToken(db, auth, nodeId, requestId)
}

export function userDiagnoseNode(db, auth, nodeId) {
  scopedNode(db, auth, nodeId)
  requirePermission(db, auth, 'run.read', { nodeId })
  return diagnoseNode(db, auth, nodeId)
}

export function userTestAccount(db, auth, accountId) {
  scopedActiveAccount(db, auth, accountId)
  requirePermission(db, auth, 'version.read', { accountId })
  return testAccount(db, auth, accountId)
}

export function userReauthAccount(db, auth, accountId, body, requestId) {
  const account = scopedActiveAccount(db, auth, accountId)
  requireEnabledAccountProvider(db, account)
  requirePermission(db, auth, 'storage.bind', { accountId })

  const config = accountConfig(account)
  if (body.ownerGroup !== undefined && body.ownerGroup !== config.ownerGroup) {
    throw new ApiError(403, 'ACCOUNT_SCOPE_CHANGE_FORBIDDEN', '用户端不能修改存储账号归属组或扩大授权范围')
  }

  const boundNodeIds = db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=? ORDER BY node_id').all(account.id).map(row => row.node_id)
  const explicitNodeIds = body.nodeIds !== undefined
  const requestedNodeIds = explicitNodeIds ? body.nodeIds : []
  if (!Array.isArray(requestedNodeIds)) throw new ApiError(400, 'NODE_GRANTS_INVALID', 'nodeIds 必须是数组')
  const nodeIds = [...new Set(requestedNodeIds)]
  for (const nodeId of nodeIds) {
    const node = scopedNode(db, auth, nodeId)
    if (!node.enabled) throw new ApiError(409, 'NODE_DISABLED', '不能绑定已禁用节点')
    requirePermission(db, auth, 'storage.bind', { nodeId })
  }
  if (account.provider !== 'local-fs') {
    const definition = getProviderDefinition(db, account.provider)
    if (['required', 'optional'].includes(definition.capabilities?.nodeBinding)
      && (boundNodeIds.length !== 1 || (explicitNodeIds && (nodeIds.length !== 1 || nodeIds[0] !== boundNodeIds[0])))) {
      throw new ApiError(409, 'PLUGIN_BINDING_IMMUTABLE', '该插件账号只能保留原节点绑定，请通过授权流程变更')
    }
    throw new ApiError(409, 'ACCOUNT_AUTH_REQUIRED', '插件账号配置变更请使用通用授权流程')
  }

  // Existing local-fs bindings are add-only. This preserves shared account
  // reach and prevents a caller from deleting bindings outside their scope.
  const finalNodeIds = [...new Set([...boundNodeIds, ...nodeIds])]
  const result = reauthAccount(db, auth, accountId, {
    rootRef: body.rootRef ?? account.root,
    nodeIds: finalNodeIds,
    ownerGroup: config.ownerGroup || '',
    authMethod: config.authMethod || '本地路径配置',
  }, requestId)

  return {
    ...result,
    account: {
      ...result.account,
      nodes: result.account.nodes.filter(nodeId => canAccessNode(db, auth, nodeId)),
    },
  }
}
