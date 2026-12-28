import http from 'node:http'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import { closeDatabase, ensureCoreCompatibilitySchema, nowIso, openDatabase } from './db.js'
import { bootstrap } from './bootstrap.js'
import { authenticate, checkRateLimit, login, logout, requireCsrf } from './auth.js'
import { ApiError } from './lib/errors.js'
import { assertSameOrigin, canUseGatewayOriginFallback, clearSessionCookie, errorResponse, pathMatch, readJson, requestIp, sessionCookie, success } from './lib/http.js'
import { sha256 } from './lib/crypto.js'
import { requireAdmin, requireWrite, scopedAccount, scopedRestore, scopedRun, scopedTask, scopedVersion } from './policy.js'
import { ensureAccessControl, requirePermission } from './services/access-control.js'
import { buildWorkspace } from './services/workspace.js'
import { createNode, createUser, deleteUser, listUsers, revokeAllUserSessions, rotateEnrollmentToken, updateNode, updateUser } from './services/admin.js'
import { applyTask, cancelRun, createRestore, createRun, createTask, listRestoreJobs, restoreDto, reviewRestore, runDto, setTaskEnabled, setVersionLock, taskDto, repairLegacyTaskActivation } from './services/control.js'
import { idempotentOriginalRestore } from './services/original-restore.js'
import { idempotent } from './services/idempotency.js'
import { ackCommand, ackConfig, authenticateAgent, enroll, heartbeat, pullCommands, pullConfig, receiveEventBatch } from './services/agent.js'
import { createProviderConfirmation, providerOperationForRun } from './services/provider-operations.js'
import { serveStatic } from './static.js'
import {
  adminAccounts, adminAudit, adminNodes, adminOverview, adminPolicies, adminProviders, adminSystem, adminTasks, adminUpgrades,
  approveNode, auditExport, auditIntegrity, cleanupPreview, createAccount, createControlBackup, createPolicy, diagnoseNode,
  publishPolicy, reauthAccount, revokeAccount, setNodeEnabled, testAccount, updateAccountOwner, updatePolicy, verifyControlBackup,
} from './services/admin-pages.js'
import { startScheduler } from './scheduler.js'
import { changeOwnPassword } from './services/user-security.js'
import {
  ensureUserAlertsSchema, getNotificationSubscriptions, listNotificationChannels, listNotificationDeliveries,
  configureNotificationVault, createNotificationChannel, deleteNotificationChannel, updateNotificationChannel,
  retryNotificationDelivery, saveNotificationSubscriptions, silenceAlert, testNotificationChannel, unsilenceAlert,
} from './services/user-alerts.js'
import { ensureUserResourcesSchema, userCreateNode, userDiagnoseNode, userReauthAccount, userRotateEnrollment, userTestAccount } from './services/user-resources.js'
import { exportRunEvents, listRunEvents, reconcileRun, updateTask } from './services/user-operations.js'
import { ensureRecoveryEvidenceSchema, listRecoveryEvidence, runRecoveryEvidence } from './services/recovery-evidence.js'
import { createScanPreview, ensureScanPreviewSchema, getScanPreview, listScanPreviews } from './services/scan-previews.js'
import { registerOfflineRun } from './services/offline-runs.js'
import { createSmtpTransport } from './services/smtp.js'
import { streamRunEvents } from './services/run-stream.js'
import { configureExternalProviderDefinitions, ensureProviderRegistrySchema, listProviderDefinitions, updateProviderDefinition } from './services/provider-registry.js'
import { initializeExternalPlugins, readExternalProviderDefinitions } from '../../agent/src/plugins/external-loader.js'
import { unbindNodeStorageAccount } from './services/storage-delete.js'
import { bindNodeStorageAccount, browseStorageAccount, updateStorageBrowseForAck, userCreateStorageAccount } from './services/storage-browser.js'
import { getBackupSetManifest } from './services/backup-content.js'
import { createStorageAuthorization, getStorageAuthorization } from './services/storage-auth.js'
import { createStorageDownload, getStorageDownload } from './services/storage-download.js'
import { requireEnabledAccountProvider } from './services/storage-common.js'
import { createRunNote, deleteRunNote, listRunNotes, updateRunNote } from './services/run-notes.js'
import { deleteBackupVersion, getBackupDeletion } from './services/backup-delete.js'
import { createStoragePreview, getStoragePreview } from './services/storage-preview.js'
import { getResourceDeletion, normalizeTaskDeletionOptions, requestResourceDeletion, requestResourceDeletionWithinTransaction, retryResourceDeletion, cancelResourceDeletion } from './services/resource-deletions.js'
import { configureStorageVault } from './services/storage-vault.js'
import { configureDirectCloudAuth, configurePluginDirectAuth } from './services/direct-storage-auth.js'
import { browseSourceDirectories } from './services/source-directories.js'
import { createStorageFolder, deleteStorageFolder, getStorageFolder } from './services/storage-folders.js'
import { createCloudDownloadUrl, getCloudQuota, getCloudWorkspace, listCloudRecycleBin } from './services/cloud-workspace.js'
import { completeStorageUpload, createStorageUploadPrepare, ensureStorageUploadSchema } from './services/storage-upload.js'
import { ensureOrganizationSettingsSchema, getOrganizationSettings, updateOrganizationSettings } from './services/organization-settings.js'
import { createSetupService } from './services/setup.js'
import { ensureInstallerSchema, listInstallationLogs, recordInstallationLog, serveInstallScript, serveInstallerArtifact, serveInstallerTrustedKeys } from './services/installer.js'
import {
  MAX_PLUGIN_INSTALL_BODY_BYTES, installPluginPackage, installedPluginSummaries, listPluginPackages,
  reloadPluginPackage, removePluginPackage, setPluginPackageEnabled,
} from './services/plugin-packages.js'
import { pluginSyncDeclaration, safeAgentNodeId, serveAgentPluginPackage } from './services/plugin-distribution.js'
import { createUpdateService } from './services/updates.js'
import { ensureGatewaySchema } from './services/gateway-access.js'
import {
  assertGatewayTransport, authenticateGateway, refreshAllGatewayUsers, refreshGatewayUserGrants,
} from './services/gateway.js'

const CAPABILITIES = {
  realAuth: true, rbac: true, localFsProvider: true, cloudProvider: false,
  physicalDelete: true, productionOverwrite: false, remoteShell: false, remoteUpgrade: false,
}

// Runtime plugin package downloads are rare (only when pluginSync declares a
// version this node lacks), so a tight per-node budget is safe.
const PLUGIN_PACKAGE_DOWNLOAD_LIMIT = 30
const PLUGIN_PACKAGE_DOWNLOAD_WINDOW_MS = 10 * 60 * 1000

function requireAvailableVersion(db, auth, versionId) {
  const version = scopedVersion(db, auth, versionId)
  if (version.deleted_at) throw new ApiError(409, 'VERSION_DELETED', '备份版本已删除')
  return version
}

function requireAdminRouteAccess(_db, auth) {
  return requireAdmin(auth)
}

export async function createControlPlane(config, { initialize = true, updateAdapters = {} } = {}) {
  const pluginDir = config.pluginDir || process.env.L2_PLUGIN_DIR
  let externalDefinitions = []
  if (pluginDir) {
    try {
      // Verification and any executable import complete before provider APIs open.
      await initializeExternalPlugins(pluginDir)
      externalDefinitions = await readExternalProviderDefinitions(pluginDir)
    } catch (error) {
      // Invalid installed code never becomes a provider and never enables a stale
      // database row. The verified private builtin registry remains available.
      const code = typeof error?.code === 'string' ? error.code : 'PLUGIN_LOAD_FAILED'
      process.stderr.write(`[external-plugins] 已停用未通过验证的外部插件 (${code})\n`)
    }
  }
  configureExternalProviderDefinitions(externalDefinitions)
  if (config.publicDir && !fs.statSync(config.publicDir).isDirectory()) throw new Error('PUBLIC_DIR 必须是目录')
  configureStorageVault(config.controlBackupKey)
  configureNotificationVault(config.controlBackupKey)
  configurePluginDirectAuth({ production: config.production === true })
  const db = openDatabase(config.dbPath)
  const bootstrapSecrets = initialize ? await bootstrap(db, config) : null
  ensureAccessControl(db)
  ensureUserAlertsSchema(db)
  ensureUserResourcesSchema(db)
  ensureRecoveryEvidenceSchema(db)
  ensureScanPreviewSchema(db)
  ensureProviderRegistrySchema(db)
  ensureCoreCompatibilitySchema(db)
  ensureGatewaySchema(db)
  ensureStorageUploadSchema(db)
  ensureOrganizationSettingsSchema(db)
  ensureInstallerSchema(db)
  repairLegacyTaskActivation(db)
  const setup = createSetupService(db, config)
  const updates = createUpdateService(config, updateAdapters)
  const notificationOptions = {
    smtp: config.smtpUrl && config.smtpFrom ? createSmtpTransport(config) : undefined,
    apprisePython: config.apprisePython || process.env.APPRISE_PYTHON || 'python3',
  }
  const timer = startScheduler(db, config.schedulerIntervalMs, { notificationOptions })
  let gatewayRefreshTimer = null
  if (config.gatewayMode) {
    gatewayRefreshTimer = setInterval(() => {
      void refreshAllGatewayUsers(db, config).catch(() => {})
    }, config.gatewayRefreshIntervalMs)
    gatewayRefreshTimer.unref?.()
  }
  const server = http.createServer(async (req, res) => {
    const requestId = `req_${randomUUID()}`
    try {
      assertGatewayTransport(req, config)
      if (config.gatewayPrefix) {
        if (req.url === config.gatewayPrefix) req.url = '/'
        else if (req.url.startsWith(`${config.gatewayPrefix}/`) || req.url.startsWith(`${config.gatewayPrefix}?`)) {
          req.url = req.url.slice(config.gatewayPrefix.length) || '/'
        }
      }
      const url = new URL(req.url, 'http://local')
      const pathname = url.pathname
      if (pathname === '/health/live') return success(res, requestId, { status: 'ok', version: updates.currentVersion(), time: nowIso() })
      if (pathname === '/health' || pathname === '/health/ready' || pathname === '/api/v1/health') {
        const check = db.prepare('PRAGMA integrity_check').get()
        return success(res, requestId, { status: check.integrity_check === 'ok' ? 'ok' : 'degraded', database: check.integrity_check, version: updates.currentVersion(), time: nowIso() })
      }
      if (pathname === '/api/v1/system/capabilities' && req.method === 'GET') return success(res, requestId, CAPABILITIES)
      if (pathname === '/api/setup/status' && req.method === 'GET') {
        assertSameOrigin(req, config.trustProxy)
        return success(res, requestId, {
          ...setup.status(),
          authMode: config.gatewayMode ? 'gateway' : 'password',
          ...(config.gatewayMode ? { needsSetup: false } : {}),
        })
      }
      if (pathname === '/api/setup/complete' && req.method === 'POST') {
        if (config.gatewayMode) throw new ApiError(403, 'GATEWAY_AUTH_ONLY', '网关版本通过统一网关识别身份，不启用本地初始化')
        assertSameOrigin(req, config.trustProxy)
        checkRateLimit(db, `setup-ip:${requestIp(req, config.trustProxy)}`, 10, 300000)
        return success(res, requestId, await setup.complete(await readJson(req)))
      }
      if (config.gatewayMode && pathname.startsWith('/api/agent-installer/')) {
        throw new ApiError(404, 'NOT_FOUND', '商店版不提供外部 Agent 安装入口')
      }
      if (pathname === '/api/agent-installer/install.sh') return serveInstallScript(req, res)
      if (pathname === '/api/agent-installer/agent.tar.gz') return await serveInstallerArtifact(req, res, db, config, 'archive')
      if (pathname === '/api/agent-installer/agent.tar.gz.sha256') return await serveInstallerArtifact(req, res, db, config, 'checksum')
      if (pathname === '/api/agent-installer/plugin-trusted-public-keys.json') return serveInstallerTrustedKeys(req, res, db, config)
      if (pathname === '/api/agent-installer/log') {
        if (req.method !== 'POST') throw new ApiError(405, 'METHOD_NOT_ALLOWED', '安装日志接口仅支持 POST')
        // curl installers do not have a browser Origin or session CSRF token.
        // Authentication is the still-valid, unused enrollment token in JSON.
        checkRateLimit(db, `installer-log-ip:${requestIp(req, config.trustProxy)}`, 60, 60000)
        return success(res, requestId, recordInstallationLog(db, await readJson(req, 16 * 1024)))
      }
      if (pathname.startsWith('/api/agent-installer/')) throw new ApiError(404, 'NOT_FOUND', '安装接口不存在')
      if (pathname.startsWith('/api/agent/v1/')) return await handleAgent(req, res, requestId, db, config, url, pathname)
      if (pathname.startsWith('/api/')) {
        const mutating = !['GET', 'HEAD'].includes(req.method)
        let deferredOriginError = null
        if (mutating) {
          try {
            assertSameOrigin(req, config.trustProxy)
          } catch (error) {
            const fallbackEligible = config.gatewayMode && config.trustProxy && Boolean(config.gatewayPrefix)
              && pathname !== '/api/v1/auth/login'
            if (!fallbackEligible || !(error instanceof ApiError) || error.code !== 'ORIGIN_MISMATCH') throw error
            deferredOriginError = error
          }
        }
        if (pathname === '/api/v1/auth/login' && req.method === 'POST') {
          if (config.gatewayMode) throw new ApiError(403, 'GATEWAY_AUTH_ONLY', '网关版本通过统一网关识别身份，不启用邮箱密码登录')
          const body = await readJson(req)
          checkRateLimit(db, `login-ip:${requestIp(req, config.trustProxy)}`, 30, 300000)
          checkRateLimit(db, `login-account:${sha256(`${requestIp(req, config.trustProxy)}:${String(body.email || '').toLowerCase()}`)}`, 10, 300000)
          const result = await login(db, body, config, req)
          return success(res, requestId, result.data, 200,
            { 'Set-Cookie': sessionCookie(result.token, config.cookieSecure, Math.floor(config.sessionTtlMs / 1000)) })
        }
        if (pathname === '/api/v1/version' && req.method === 'GET') {
          return success(res, requestId, { version: updates.currentVersion(), githubUrl: config.updateGithubUrl || 'https://github.com/qq85423296/l2-backup', giteeUrl: 'https://gitee.com/zhpjuyun/l2-backup' })
        }
        let auth
        try {
          auth = config.gatewayMode ? authenticateGateway(db, req, config) : authenticate(db, req, config)
        } catch (error) {
          if (deferredOriginError) throw deferredOriginError
          throw error
        }
        if (mutating) requireCsrf(auth, req)
        if (deferredOriginError && !canUseGatewayOriginFallback(req, config, auth)) throw deferredOriginError
        if (pathname === '/api/v1/auth/me' && req.method === 'GET') return success(res, requestId, { user: auth.user, csrfToken: auth.csrfToken })
        if (pathname === '/api/v1/auth/logout' && req.method === 'POST') {
          logout(db, auth)
          return success(res, requestId, { loggedOut: true }, 200, { 'Set-Cookie': clearSessionCookie(config.cookieSecure) })
        }
        if (pathname === '/api/v1/auth/password' && req.method === 'POST') {
          if (config.gatewayMode) throw new ApiError(403, 'GATEWAY_AUTH_ONLY', '网关版本不能设置本地密码')
          const result = await changeOwnPassword(db, auth, await readJson(req))
          return success(res, requestId, result, 200, { 'Set-Cookie': clearSessionCookie(config.cookieSecure) })
        }
        if (pathname === '/api/v1/auth/sessions' && req.method === 'GET') {
          const items = db.prepare('SELECT id,device,ip,last_active,created_at,expires_at FROM sessions WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at DESC').all(auth.user.id)
            .map(item => ({ id: item.id, device: item.device, ip: item.ip, lastActive: item.last_active, createdAt: item.created_at, expiresAt: item.expires_at, current: item.id === auth.session.id }))
          return success(res, requestId, { items, nextCursor: null, hasMore: false })
        }
        let match = pathMatch(pathname, /^\/api\/v1\/auth\/sessions\/([^/]+)$/)
        if (match && req.method === 'DELETE') {
          const id = match[0]
          if (id === auth.session.id) throw new ApiError(409, 'CURRENT_SESSION_REVOKE', '当前会话请使用 logout')
          const result = db.prepare('UPDATE sessions SET revoked_at=? WHERE id=? AND user_id=? AND revoked_at IS NULL').run(nowIso(), id, auth.user.id)
          if (!result.changes) throw new ApiError(404, 'SESSION_NOT_FOUND', '会话不存在或已撤销')
          return success(res, requestId, { revoked: true, id })
        }
        match = pathMatch(pathname, /^\/api\/v1\/alerts\/([^/]+)\/silence$/)
        if (match && req.method === 'POST') return success(res, requestId, silenceAlert(db, auth, match[0], await readJson(req), requestId))
        if (match && req.method === 'DELETE') return success(res, requestId, unsilenceAlert(db, auth, match[0], requestId))
        if (pathname === '/api/v1/notification-subscriptions' && req.method === 'GET') return success(res, requestId, getNotificationSubscriptions(db, auth))
        if (pathname === '/api/v1/notification-subscriptions' && req.method === 'PUT') return success(res, requestId, saveNotificationSubscriptions(db, auth, await readJson(req), requestId))
        if (pathname === '/api/v1/notification-channels' && req.method === 'GET') return success(res, requestId, listNotificationChannels(db, auth))
        if (pathname === '/api/v1/notification-channels' && req.method === 'POST') return success(res, requestId, createNotificationChannel(db, auth, await readJson(req), requestId), 201)
        match = pathMatch(pathname, /^\/api\/v1\/notification-channels\/([^/]+)$/)
        if (match && req.method === 'PATCH') return success(res, requestId, updateNotificationChannel(db, auth, match[0], await readJson(req), requestId))
        if (match && req.method === 'DELETE') {
          await readJson(req)
          return success(res, requestId, deleteNotificationChannel(db, auth, match[0], requestId))
        }
        match = pathMatch(pathname, /^\/api\/v1\/notification-channels\/([^/]+)\/test$/)
        if (match && req.method === 'POST') return success(res, requestId, await testNotificationChannel(db, auth, match[0], await readJson(req), requestId, notificationOptions))
        if (pathname === '/api/v1/notification-deliveries' && req.method === 'GET') return success(res, requestId, listNotificationDeliveries(db, auth, Object.fromEntries(url.searchParams)))
        match = pathMatch(pathname, /^\/api\/v1\/notification-deliveries\/([^/]+)\/retry$/)
        if (match && req.method === 'POST') return success(res, requestId, await retryNotificationDelivery(db, auth, match[0], requestId, notificationOptions))
        if (pathname === '/api/v1/gateway/directories' && (req.method === 'GET' || req.method === 'POST')) {
          if (!config.gatewayMode || !auth.gateway) throw new ApiError(404, 'NOT_FOUND', '资源不存在')
          if (req.method === 'POST') await readJson(req, 16 * 1024)
          const force = req.method === 'POST' || url.searchParams.get('refresh') === '1'
          return success(res, requestId, await refreshGatewayUserGrants(db, config, auth, { force }))
        }
        if (pathname === '/api/v1/workspace' && req.method === 'GET') return success(res, requestId, buildWorkspace(db, auth))
        if (pathname.startsWith('/api/admin/v1/access')) {
          throw new ApiError(404, 'NOT_FOUND', '角色、用户组和授权矩阵管理接口已移除')
        }
        if (pathname.startsWith('/api/admin/v1/users')) {
          requireAdmin(auth)
          if (pathname === '/api/admin/v1/users' && req.method === 'GET') return success(res, requestId, listUsers(db, auth))
          if (pathname === '/api/admin/v1/users' && req.method === 'POST') return success(res, requestId, await createUser(db, auth, await readJson(req), requestId), 201)
          match = pathMatch(pathname, /^\/api\/admin\/v1\/users\/([^/]+)\/revoke-sessions$/)
          if (match && req.method === 'POST') {
            await readJson(req)
            return success(res, requestId, revokeAllUserSessions(db, auth, match[0], requestId))
          }
          match = pathMatch(pathname, /^\/api\/admin\/v1\/users\/([^/]+)$/)
          if (match && req.method === 'PATCH') {
            return success(res, requestId, await updateUser(db, auth, match[0], await readJson(req), requestId))
          }
          if (match && req.method === 'DELETE') {
            await readJson(req)
            return success(res, requestId, deleteUser(db, auth, match[0], requestId))
          }
        }
        if (pathname.startsWith('/api/admin/v1/')) {
          requireAdminRouteAccess(db, auth, pathname, req.method)
          if (config.gatewayMode && (pathname.startsWith('/api/admin/v1/updates') || pathname.startsWith('/api/admin/v1/plugins'))) {
            throw new ApiError(403, 'STORE_MANAGED', '网关版本由应用中心管理更新，不提供独立更新或插件分发')
          }
          if (pathname === '/api/admin/v1/overview' && req.method === 'GET') return success(res, requestId, adminOverview(db))
          if (pathname === '/api/admin/v1/nodes' && req.method === 'GET') return success(res, requestId, adminNodes(db))
          match = pathMatch(pathname, /^\/api\/admin\/v1\/nodes\/([^/]+)$/)
          if (match && req.method === 'PATCH') return success(res, requestId, updateNode(db, auth, match[0], await readJson(req), requestId))
          if (match && req.method === 'DELETE') return success(res, requestId, requestResourceDeletion(db, auth, 'node', match[0], requestId, await readJson(req)), 202)
          match = pathMatch(pathname, /^\/api\/admin\/v1\/nodes\/([^/]+)\/(disable|enable|approve|diagnostics)$/)
          if (match && req.method === 'POST') {
            const [nodeId, action] = match
            if (action === 'disable') return success(res, requestId, setNodeEnabled(db, auth, nodeId, false, requestId))
            if (action === 'enable') return success(res, requestId, setNodeEnabled(db, auth, nodeId, true, requestId))
            if (action === 'approve') return success(res, requestId, approveNode(db, auth, nodeId, requestId))
            return success(res, requestId, diagnoseNode(db, auth, nodeId))
          }
          if (pathname === '/api/admin/v1/organization/settings' && req.method === 'GET') {
            return success(res, requestId, getOrganizationSettings(db, auth.user.organizationId))
          }
          if (pathname === '/api/admin/v1/organization/settings' && req.method === 'PATCH') {
            return success(res, requestId, updateOrganizationSettings(db, auth, await readJson(req), requestId))
          }
          if (pathname === '/api/admin/v1/updates' && req.method === 'GET') {
            return success(res, requestId, { ...updates.getUpdates(), giteeUrl: 'https://gitee.com/zhpjuyun/l2-backup', githubUrl: config.updateGithubUrl || 'https://github.com/qq85423296/l2-backup' })
          }
          if (pathname === '/api/admin/v1/updates/check' && req.method === 'POST') {
            checkRateLimit(db, `admin-update-check:${auth.user.id}`, 20, 300000)
            return success(res, requestId, await updates.check())
          }
          if (pathname === '/api/admin/v1/updates/apply' && req.method === 'POST') {
            return success(res, requestId, await updates.apply(await readJson(req, 16 * 1024)), 202)
          }
          if (pathname === '/api/admin/v1/updates/status' && req.method === 'GET') {
            return success(res, requestId, updates.status())
          }
          if (pathname === '/api/admin/v1/plugins' && req.method === 'GET') {
            return success(res, requestId, listPluginPackages(db, config))
          }
          if (pathname === '/api/admin/v1/plugins/install' && req.method === 'POST') {
            const body = await readJson(req, MAX_PLUGIN_INSTALL_BODY_BYTES)
            return success(res, requestId, await installPluginPackage(db, config, auth, body, requestId), 201)
          }
          match = pathMatch(pathname, /^\/api\/admin\/v1\/plugins\/([^/]+)\/remove$/)
          if (match && req.method === 'POST') {
            return success(res, requestId, await removePluginPackage(db, config, auth, match[0], await readJson(req, 16 * 1024), requestId))
          }
          match = pathMatch(pathname, /^\/api\/admin\/v1\/plugins\/([^/]+)\/reload$/)
          if (match && req.method === 'POST') {
            await readJson(req, 16 * 1024)
            return success(res, requestId, await reloadPluginPackage(db, config, auth, match[0], {}, requestId))
          }
          match = pathMatch(pathname, /^\/api\/admin\/v1\/plugins\/([^/]+)\/enable$/)
          if (match && req.method === 'POST') {
            const body = await readJson(req, 16 * 1024)
            return success(res, requestId, await setPluginPackageEnabled(db, config, auth, match[0], true, body, requestId))
          }
          if (pathname === '/api/admin/v1/providers' && req.method === 'GET') {
            const legacy = adminProviders()
            return success(res, requestId, {
              ...listProviderDefinitions(db, { admin: true }),
              capabilities: legacy.capabilities,
              releases: legacy.releases,
              evidence: legacy.evidence,
            })
          }
          match = pathMatch(pathname, /^\/api\/admin\/v1\/providers\/([^/]+)$/)
          if (match && req.method === 'PATCH') return success(res, requestId, await updateProviderDefinition(db, auth, match[0], await readJson(req), requestId, config))
          if (pathname === '/api/admin/v1/storage-accounts' && req.method === 'GET') return success(res, requestId, adminAccounts(db))
          if (pathname === '/api/admin/v1/storage-accounts' && req.method === 'POST') return success(res, requestId, createAccount(db, auth, await readJson(req), requestId), 201)
          match = pathMatch(pathname, /^\/api\/admin\/v1\/storage-accounts\/([^/]+)$/)
          if (match && req.method === 'PATCH') return success(res, requestId, updateAccountOwner(db, auth, match[0], await readJson(req), requestId))
          match = pathMatch(pathname, /^\/api\/admin\/v1\/storage-accounts\/([^/]+)\/(test|reauth|revoke)$/)
          if (match && req.method === 'POST') {
            const [accountId, action] = match
            if (action === 'test') return success(res, requestId, testAccount(db, auth, accountId))
            if (action === 'reauth') return success(res, requestId, reauthAccount(db, auth, accountId, await readJson(req), requestId))
            return success(res, requestId, revokeAccount(db, auth, accountId, await readJson(req), requestId))
          }
          if (pathname === '/api/admin/v1/tasks' && req.method === 'GET') return success(res, requestId, adminTasks(db))
          if (pathname === '/api/admin/v1/policies' && req.method === 'GET') return success(res, requestId, adminPolicies(db))
          if (pathname === '/api/admin/v1/policies' && req.method === 'POST') return success(res, requestId, createPolicy(db, auth, await readJson(req), requestId), 201)
          match = pathMatch(pathname, /^\/api\/admin\/v1\/policies\/([^/]+)\/publish$/)
          if (match && req.method === 'POST') return success(res, requestId, publishPolicy(db, auth, match[0], requestId))
          match = pathMatch(pathname, /^\/api\/admin\/v1\/policies\/([^/]+)$/)
          if (match && req.method === 'PATCH') return success(res, requestId, updatePolicy(db, auth, match[0], await readJson(req), requestId))
          if (pathname === '/api/admin/v1/cleanup/preview' && req.method === 'GET') return success(res, requestId, cleanupPreview(db))
          if (pathname === '/api/admin/v1/cleanup/preview' && req.method === 'POST') return success(res, requestId, cleanupPreview(db))
          if (pathname === '/api/admin/v1/audit' && req.method === 'GET') return success(res, requestId, adminAudit(db, Object.fromEntries(url.searchParams)))
          if (pathname === '/api/admin/v1/audit/integrity' && req.method === 'POST') return success(res, requestId, auditIntegrity(db))
          if (pathname === '/api/admin/v1/audit/export' && req.method === 'POST') return success(res, requestId, auditExport(db, auth, await readJson(req), requestId))
          if (pathname === '/api/admin/v1/system' && req.method === 'GET') return success(res, requestId, adminSystem(db))
          if (pathname === '/api/admin/v1/system/backups' && req.method === 'POST') {
            await readJson(req)
            checkRateLimit(db, `admin-backup:${auth.user.id}`, 10, 300000)
            return success(res, requestId, await createControlBackup(db, config, auth, requestId), 201)
          }
          match = pathMatch(pathname, /^\/api\/admin\/v1\/system\/backups\/([^/]+)\/verify-restore$/)
          if (match && req.method === 'POST') {
            await readJson(req)
            checkRateLimit(db, `admin-backup:${auth.user.id}`, 10, 300000)
            return success(res, requestId, await verifyControlBackup(db, config, auth, match[0], requestId))
          }
          if (pathname === '/api/admin/v1/upgrades' && req.method === 'GET') return success(res, requestId, adminUpgrades(db))
          if (pathname === '/api/admin/v1/upgrades' && req.method === 'POST') throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '没有签名制品和受信发布证据，禁止创建升级')
          match = pathMatch(pathname, /^\/api\/admin\/v1\/upgrades\/([^/]+)\/(publish|rollback)$/)
          if (match && req.method === 'POST') throw new ApiError(501, 'CAPABILITY_UNAVAILABLE', '远程升级、灰度发布和回滚均未实现')
        }
        return await handleUser(req, res, requestId, db, auth, url, pathname, config)
      }
      if (pathname === '/installers' || pathname.startsWith('/installers/')) throw new ApiError(404, 'NOT_FOUND', '资源不存在')
      if (await serveStatic(req, res, config.publicDir, req.url, config.frameAncestors, { allowSameOrigin: config.gatewayMode })) return
      throw new ApiError(404, 'NOT_FOUND', '资源不存在')
    } catch (error) {
      if (!res.headersSent) errorResponse(res, requestId, error)
      else if (!res.writableEnded) res.destroy()
    }
  })
  server.on('clientError', (_error, socket) => { if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\n\r\n') })
  return {
    server, db, config, bootstrapSecrets, updates,
    async close() {
      clearInterval(timer)
      if (gatewayRefreshTimer) clearInterval(gatewayRefreshTimer)
      if (server.listening) await new Promise(resolve => server.close(resolve))
      closeDatabase(db)
    },
  }
}

async function handleUser(req, res, requestId, db, auth, url, pathname, config) {
  let match
  if (config.gatewayMode && auth.gateway) {
    await refreshGatewayUserGrants(db, config, auth)
  }
  if (pathname === '/api/v1/nodes' && req.method === 'GET') {
    const workspace = buildWorkspace(db, auth)
    return success(res, requestId, { items: workspace.nodes, nextCursor: null, hasMore: false })
  }
  if (pathname === '/api/v1/nodes' && req.method === 'POST') {
    requirePermission(db, auth, 'node.approve')
    return success(res, requestId, userCreateNode(db, auth, await readJson(req), requestId), 201)
  }
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)\/installation-logs$/)
  if (match && req.method === 'GET') return success(res, requestId, listInstallationLogs(db, auth, match[0]))
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)\/enrollment-tokens$/)
  if (match && req.method === 'POST') return success(res, requestId, userRotateEnrollment(db, auth, match[0], requestId), 201)
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)\/storage-account$/)
  if (match && req.method === 'POST') return success(res, requestId, bindNodeStorageAccount(db, auth, match[0], await readJson(req), requestId))
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)\/storage-account\/unbind$/)
  if (match && req.method === 'POST') return success(res, requestId, unbindNodeStorageAccount(db, auth, match[0], await readJson(req), requestId))
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)\/source-directories$/)
  if (match && req.method === 'GET') return success(res, requestId, browseSourceDirectories(db, auth, match[0], Object.fromEntries(url.searchParams), requestId), url.searchParams.get('browseId') ? 200 : 202)
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)\/diagnostics$/)
  if (match && req.method === 'POST') return success(res, requestId, userDiagnoseNode(db, auth, match[0]))
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)$/)
  if (match && req.method === 'PATCH') return success(res, requestId, updateNode(db, auth, match[0], await readJson(req), requestId))
  if (match && req.method === 'DELETE') return success(res, requestId, requestResourceDeletion(db, auth, 'node', match[0], requestId, await readJson(req)), 202)
  match = pathMatch(pathname, /^\/api\/v1\/nodes\/([^/]+)$/)
  if (match && req.method === 'GET') {
    const node = buildWorkspace(db, auth).nodes.find(item => item.id === match[0])
    if (!node) throw new ApiError(404, 'NODE_NOT_FOUND', '节点不存在或不在授权范围')
    return success(res, requestId, { node })
  }
  if (pathname === '/api/v1/providers' && req.method === 'GET') {
    return success(res, requestId, listProviderDefinitions(db, { catalog: url.searchParams.get('catalog') === '1' }))
  }
  if (pathname === '/api/v1/storage-providers' && req.method === 'GET') return success(res, requestId, { items: [{ type: 'local-fs', status: 'available', strongVerification: true }], nextCursor: null, hasMore: false })
  if (pathname === '/api/v1/storage-accounts' && req.method === 'POST') return success(res, requestId, userCreateStorageAccount(db, auth, await readJson(req), requestId), 201)
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/workspace$/)
  if (match && req.method === 'GET') {
    return success(res, requestId, await getCloudWorkspace(db, auth, match[0], requestId, {
      serverConfig: config,
      // 仅 includeQuota=0 跳过上游容量；其余取值（含缺省）保持旧客户端直查兼容。
      includeQuota: url.searchParams.get('includeQuota') !== '0',
    }))
  }
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/quota$/)
  if (match && req.method === 'GET') return success(res, requestId, await getCloudQuota(db, auth, match[0], requestId, config))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/recycle-bin$/)
  if (match && req.method === 'GET') {
    return success(res, requestId, await listCloudRecycleBin(db, auth, match[0], Object.fromEntries(url.searchParams), requestId, config))
  }
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/download-url$/)
  if (match && req.method === 'POST') return success(res, requestId, await createCloudDownloadUrl(db, auth, match[0], await readJson(req), requestId))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/uploads\/prepare$/)
  if (match && req.method === 'POST') return success(res, requestId, await createStorageUploadPrepare(db, auth, match[0], await readJson(req), requestId, req.headers['idempotency-key']))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/uploads\/([^/]+)\/complete$/)
  if (match && req.method === 'POST') return success(res, requestId, await completeStorageUpload(db, auth, match[0], match[1], await readJson(req), requestId, req.headers['idempotency-key']))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/authorize$/)
  if (match && req.method === 'POST') {
    const body = await readJson(req)
    let authority
    try {
      const host = new URL(`http://${req.headers.host || 'localhost'}`)
      authority = `http://${host.hostname}:5666`
    } catch { /* no fnOS authority is inferred from a malformed Host header */ }
    return success(res, requestId, await createStorageAuthorization(db, auth, match[0], requestId, { authId: body.authId, authority }), 201)
  }
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/authorization$/)
  if (match && req.method === 'GET') return success(res, requestId, getStorageAuthorization(db, auth, match[0], url.searchParams.get('authId')))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/previews$/)
  if (match && req.method === 'POST') return success(res, requestId, createStoragePreview(db, auth, match[0], await readJson(req), requestId), 202)
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/previews\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, getStoragePreview(db, auth, match[0], match[1]))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/folders$/)
  if (match && req.method === 'POST') {
    return success(res, requestId, await createStorageFolder(db, auth, match[0], await readJson(req), requestId, {
      serverConfig: config, idempotencyKey: req.headers['idempotency-key'],
    }))
  }
  if (match && req.method === 'DELETE') {
    return success(res, requestId, await deleteStorageFolder(db, auth, match[0], await readJson(req), requestId, {
      serverConfig: config, idempotencyKey: req.headers['idempotency-key'],
    }))
  }
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/folders\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, getStorageFolder(db, auth, match[0], match[1]))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/downloads$/)
  if (match && req.method === 'POST') return success(res, requestId, createStorageDownload(db, auth, match[0], await readJson(req), requestId), 202)
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/downloads\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, getStorageDownload(db, auth, match[0], match[1]))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/browse$/)
  if (match && req.method === 'GET') return success(res, requestId, await browseStorageAccount(db, auth, match[0], { ...Object.fromEntries(url.searchParams), requestId }, config))
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)\/(test|reauth)$/)
  if (match && req.method === 'POST') {
    if (match[1] === 'test') return success(res, requestId, userTestAccount(db, auth, match[0]))
    return success(res, requestId, userReauthAccount(db, auth, match[0], await readJson(req), requestId))
  }
  match = pathMatch(pathname, /^\/api\/v1\/storage-accounts\/([^/]+)$/)
  if (match && req.method === 'DELETE') return success(res, requestId, requestResourceDeletion(db, auth, 'account', match[0], requestId), 202)
  if (pathname === '/api/v1/storage-accounts' && req.method === 'GET') return success(res, requestId, { items: buildWorkspace(db, auth).accounts, nextCursor: null, hasMore: false })
  if (pathname === '/api/v1/scan-previews' && req.method === 'POST') return success(res, requestId, createScanPreview(db, auth, await readJson(req), requestId), 202)
  if (pathname === '/api/v1/scan-previews' && req.method === 'GET') return success(res, requestId, listScanPreviews(db, auth, Object.fromEntries(url.searchParams)))
  match = pathMatch(pathname, /^\/api\/v1\/scan-previews\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, getScanPreview(db, auth, match[0]))
  if (pathname === '/api/v1/backup-tasks' && req.method === 'GET') return success(res, requestId, { items: buildWorkspace(db, auth).tasks, nextCursor: null, hasMore: false })
  if (pathname === '/api/v1/backup-tasks' && req.method === 'POST') {
    const body = await readJson(req)
    requirePermission(db, auth, 'task.manage', { nodeId: body.nodeId })
    requirePermission(db, auth, 'task.manage', { accountId: body.targetAccountId })
    requireEnabledAccountProvider(db, scopedAccount(db, auth, body.targetAccountId))
    const result = idempotent(db, auth, pathname, req.headers['idempotency-key'], body, 201, () => createTask(db, auth, body, requestId))
    return success(res, requestId, result.data, result.status, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-tasks\/([^/]+)$/)
  if (match && req.method === 'DELETE') {
    const options = normalizeTaskDeletionOptions(await readJson(req))
    const result = idempotent(db, auth, pathname, req.headers['idempotency-key'], options, 202,
      () => requestResourceDeletionWithinTransaction(db, auth, 'task', match[0], requestId, options))
    return success(res, requestId, result.data, result.status, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-tasks\/([^/]+)$/)
  if (match && req.method === 'PATCH') {
    const body = await readJson(req)
    return success(res, requestId, updateTask(db, auth, match[0], { ...body, ifMatch: body.ifMatch ?? req.headers['if-match'] }, requestId))
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-tasks\/([^/]+)\/test-runs$/)
  if (match && req.method === 'POST') {
    const task = scopedTask(db, auth, match[0])
    requireEnabledAccountProvider(db, scopedAccount(db, auth, task.target_account_id))
    requirePermission(db, auth, 'run.now', { nodeId: task.node_id })
    requirePermission(db, auth, 'run.now', { accountId: task.target_account_id })
    await readJson(req)
    const key = req.headers['idempotency-key']
    if (!key) throw new ApiError(400, 'IDEMPOTENCY_KEY_REQUIRED', '手动测试备份必须携带 Idempotency-Key')
    const result = idempotent(db, auth, pathname, key, { operation: 'manual-test' }, 202,
      () => createRun(db, auth, task.id, requestId, { trigger: 'manual-test', manualTest: true }))
    return success(res, requestId, result.data, 202, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-tasks\/([^/]+)\/(apply|enable|disable|runs)$/)
  if (match && req.method === 'POST') {
    const [id, action] = match
    const task = scopedTask(db, auth, id)
    if (action !== 'disable') requireEnabledAccountProvider(db, scopedAccount(db, auth, task.target_account_id))
    if (action === 'runs') {
      requirePermission(db, auth, 'run.now', { nodeId: task.node_id })
      requirePermission(db, auth, 'run.now', { accountId: task.target_account_id })
    } else {
      requirePermission(db, auth, 'task.manage', { nodeId: task.node_id })
      requirePermission(db, auth, 'task.manage', { accountId: task.target_account_id })
    }
    if (action === 'apply') return success(res, requestId, applyTask(db, auth, id, requestId), 202)
    if (action === 'enable' || action === 'disable') return success(res, requestId, setTaskEnabled(db, auth, id, action === 'enable', requestId))
    const body = await readJson(req)
    const result = idempotent(db, auth, pathname, req.headers['idempotency-key'], body, 202, () => createRun(db, auth, id, requestId))
    return success(res, requestId, result.data, 202, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-tasks\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, { task: taskDto(scopedTask(db, auth, match[0])) })
  if (pathname === '/api/v1/backup-runs' && req.method === 'GET') return success(res, requestId, { items: buildWorkspace(db, auth).runs, nextCursor: null, hasMore: false })
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/cancel$/)
  if (match && req.method === 'POST') {
    const run = scopedRun(db, auth, match[0])
    requirePermission(db, auth, 'run.cancel', { nodeId: run.node_id })
    requirePermission(db, auth, 'run.cancel', { accountId: run.target_account_id })
    return success(res, requestId, cancelRun(db, auth, run.id, requestId), 202)
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/provider-operation$/)
  if (match && req.method === 'GET') return success(res, requestId, providerOperationForRun(db, auth, match[0]))
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/provider-confirmation$/)
  if (match && req.method === 'POST') {
    const run = scopedRun(db, auth, match[0])
    requireEnabledAccountProvider(db, scopedAccount(db, auth, run.target_account_id))
    requirePermission(db, auth, 'run.now', { nodeId: run.node_id })
    requirePermission(db, auth, 'run.now', { accountId: run.target_account_id })
    const body = await readJson(req)
    checkRateLimit(db, `provider-confirmation:${auth.user.id}`, 10, 300000)
    const key = req.headers['idempotency-key']
    if (!key) throw new ApiError(400, 'IDEMPOTENCY_KEY_REQUIRED', '云盘确认必须携带 Idempotency-Key')
    const requestBody = {
      operationRef: body.operationRef,
      planHash: body.planHash,
      confirmation: body.confirmation,
      replanExpired: body.replanExpired,
    }
    const result = idempotent(db, auth, pathname, key, requestBody, 202,
      () => createProviderConfirmation(db, auth, match[0], requestBody, requestId))
    return success(res, requestId, result.data, result.status, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/events\/stream$/)
  if (match && req.method === 'GET') return streamRunEvents(req, res, db, auth, match[0])
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/events\/export$/)
  if (match && req.method === 'GET') return success(res, requestId, exportRunEvents(db, auth, match[0], Object.fromEntries(url.searchParams)))
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/reconcile$/)
  if (match && req.method === 'POST') return success(res, requestId, reconcileRun(db, auth, match[0]))
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/events$/)
  if (match && req.method === 'GET') return success(res, requestId, listRunEvents(db, auth, match[0], Object.fromEntries(url.searchParams)))
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)\/notes$/)
  if (match && req.method === 'GET') return success(res, requestId, listRunNotes(db, auth, match[0]))
  if (match && req.method === 'POST') return success(res, requestId, createRunNote(db, auth, match[0], await readJson(req), requestId), 201)
  match = pathMatch(pathname, /^\/api\/v1\/run-notes\/([^/]+)$/)
  if (match && req.method === 'PATCH') return success(res, requestId, updateRunNote(db, auth, match[0], await readJson(req), requestId))
  if (match && req.method === 'DELETE') return success(res, requestId, deleteRunNote(db, auth, match[0], requestId))
  match = pathMatch(pathname, /^\/api\/v1\/backup-runs\/([^/]+)$/)
  if (match && req.method === 'GET') {
    const run = scopedRun(db, auth, match[0])
    requirePermission(db, auth, 'run.read', { nodeId: run.node_id })
    requirePermission(db, auth, 'run.read', { accountId: run.target_account_id })
    return success(res, requestId, { run: runDto(run) })
  }
  if (pathname === '/api/v1/backup-sets' && req.method === 'GET') {
    let items = buildWorkspace(db, auth).versions
    const taskId = url.searchParams.get('taskId')
    if (taskId) { scopedTask(db, auth, taskId); items = items.filter(item => item.taskId === taskId) }
    return success(res, requestId, { items, nextCursor: null, hasMore: false })
  }
  match = pathMatch(pathname, /^\/api\/v1\/resource-deletions\/([^/]+)\/retry$/)
  if (match && req.method === 'POST') return success(res, requestId, retryResourceDeletion(db, auth, match[0], requestId), 202)
  match = pathMatch(pathname, /^\/api\/v1\/resource-deletions\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, getResourceDeletion(db, auth, match[0]))
  if (match && req.method === 'DELETE') return success(res, requestId, cancelResourceDeletion(db, auth, match[0], requestId), 200)
  match = pathMatch(pathname, /^\/api\/v1\/backup-deletions\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, getBackupDeletion(db, auth, match[0]))
  // §11.7 原文件恢复专用入口：与旧 restore-jobs 地址分离，旧中心遇到
  // 新请求时明确失败；必须携带幂等键，权限、归属、快照、删除互斥与
  // 严格回执校验全部在 original-restore 服务内闭环。
  match = pathMatch(pathname, /^\/api\/v1\/backup-sets\/([^/]+)\/restore-originals$/)
  if (match && req.method === 'POST') {
    const key = req.headers['idempotency-key']
    if (!key) throw new ApiError(400, 'IDEMPOTENCY_KEY_REQUIRED', '原文件恢复必须携带 Idempotency-Key')
    const body = await readJson(req, 2 * 1024 * 1024)
    const result = idempotentOriginalRestore(db, auth, pathname, match[0], key, body, requestId)
    return success(res, requestId, result.data, 202, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-sets\/([^/]+)\/manifest$/)
  if (match && req.method === 'GET') {
    requireAvailableVersion(db, auth, match[0])
    return success(res, requestId, getBackupSetManifest(db, auth, match[0]))
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-sets\/([^/]+)\/(lock|unlock|restore-jobs)$/)
  if (match && req.method === 'POST') {
    const [id, action] = match
    const version = scopedVersion(db, auth, id)
    if (action !== 'restore-jobs') {
      requirePermission(db, auth, 'task.manage', { nodeId: version.node_id })
      requirePermission(db, auth, 'task.manage', { accountId: version.target_account_id })
      return success(res, requestId, setVersionLock(db, auth, id, action === 'lock', requestId))
    }
    requirePermission(db, auth, 'restore.create', { nodeId: version.node_id })
    requirePermission(db, auth, 'restore.create', { accountId: version.target_account_id })
    requireEnabledAccountProvider(db, scopedAccount(db, auth, version.target_account_id))
    const body = await readJson(req)
    const result = idempotent(db, auth, pathname, req.headers['idempotency-key'], body, 202, () => createRestore(db, auth, id, body, requestId))
    return success(res, requestId, result.data, 202, result.replayed ? { 'Idempotent-Replay': 'true' } : {})
  }
  match = pathMatch(pathname, /^\/api\/v1\/backup-sets\/([^/]+)$/)
  if (match && req.method === 'DELETE') return success(res, requestId, deleteBackupVersion(db, auth, match[0], requestId), 202)
  match = pathMatch(pathname, /^\/api\/v1\/backup-sets\/([^/]+)$/)
  if (match && req.method === 'GET') {
    const scoped = requireAvailableVersion(db, auth, match[0])
    requirePermission(db, auth, 'version.read', { nodeId: scoped.node_id })
    requirePermission(db, auth, 'version.read', { accountId: scoped.target_account_id })
    const version = buildWorkspace(db, auth).versions.find(item => item.id === match[0])
    return success(res, requestId, { version })
  }
  if (pathname === '/api/v1/restore-jobs' && req.method === 'GET') return success(res, requestId, listRestoreJobs(db, auth, Object.fromEntries(url.searchParams)))
  match = pathMatch(pathname, /^\/api\/v1\/restore-jobs\/([^/]+)\/review$/)
  if (match && req.method === 'POST') {
    const restore = scopedRestore(db, auth, match[0])
    requirePermission(db, auth, 'restore.report', { nodeId: restore.node_id })
    requirePermission(db, auth, 'restore.report', { accountId: restore.target_account_id })
    return success(res, requestId, reviewRestore(db, auth, restore.id, await readJson(req), requestId))
  }
  match = pathMatch(pathname, /^\/api\/v1\/restore-jobs\/([^/]+)\/evidence$/)
  if (match && req.method === 'POST') return success(res, requestId, runRecoveryEvidence(db, auth, match[0], await readJson(req), requestId), 202)
  if (match && req.method === 'GET') return success(res, requestId, listRecoveryEvidence(db, auth, match[0]))
  match = pathMatch(pathname, /^\/api\/v1\/restore-jobs\/([^/]+)$/)
  if (match && req.method === 'GET') return success(res, requestId, { restoreJob: restoreDto(scopedRestore(db, auth, match[0])) })
  match = pathMatch(pathname, /^\/api\/v1\/retention\/([^/]+)$/)
  if (match && req.method === 'PATCH') {
    const task = scopedTask(db, auth, match[0])
    requirePermission(db, auth, 'task.manage', { nodeId: task.node_id })
    requirePermission(db, auth, 'task.manage', { accountId: task.target_account_id })
    const body = await readJson(req)
    const result = updateTask(db, auth, task.id, {
      name: task.name,
      nodeId: task.node_id,
      sourcePaths: JSON.parse(task.source_paths),
      targetAccountId: task.target_account_id,
      manualOnly: Boolean(task.manual_only),
      subdirectory: task.subdirectory,
      schedule: JSON.parse(task.schedule_json),
      verification: task.verification,
      package: task.package,
      timezone: task.timezone,
      filters: JSON.parse(task.filters_json || '{}'),
      retention: { keepLast: body.keepLast, minDays: body.minDays, protectLatest: body.protectLatest },
      ifMatch: body.ifMatch ?? req.headers['if-match'],
    }, requestId)
    return success(res, requestId, {
      ...result,
      keepLast: result.task.retention.keepLast,
      minDays: result.task.retention.minDays,
      protectLatest: result.task.retention.protectLatest,
    })
  }
  throw new ApiError(404, 'NOT_FOUND', 'API 路由不存在')
}

// Signature change versus the previous route wiring: handleAgent now receives
// the server config and parsed URL because the raw-binary plugin package
// download (GET, no JSON envelope) is dispatched before the generic POST+JSON
// flow while still reusing authenticateAgent with the nodeId path segment.
async function handleAgent(req, res, requestId, db, config, url, pathname) {
  // Runtime plugin package download: raw GET binary outside the JSON envelope,
  // strictly scoped to the current pointer version of plugins the control
  // plane currently declares distributable. Anonymous requests, browser
  // sessions and admin identities never pass: only a node Bearer whose nodeId
  // path segment matches the authenticated node is served.
  const packageMatch = pathMatch(pathname, /^\/api\/agent\/v1\/plugins\/([^/]+)\/([^/]+)\/([^/]+)\/package$/)
  if (packageMatch) {
    if (req.method !== 'GET') throw new ApiError(405, 'METHOD_NOT_ALLOWED', '插件包下载仅支持 GET')
    const [nodeId, pluginId, version] = packageMatch
    safeAgentNodeId(nodeId)
    const node = authenticateAgent(db, req, { nodeId })
    checkRateLimit(db, `plugin-package-download:${node.id}`, PLUGIN_PACKAGE_DOWNLOAD_LIMIT, PLUGIN_PACKAGE_DOWNLOAD_WINDOW_MS)
    return await serveAgentPluginPackage(res, requestId, config, installedPluginSummaries(config), { pluginId, version })
  }
  if (req.method !== 'POST') throw new ApiError(405, 'METHOD_NOT_ALLOWED', 'Agent API 仅支持 POST')
  const body = await readJson(req, 6 * 1024 * 1024)
  if (pathname === '/api/agent/v1/enroll') return success(res, requestId, enroll(db, body))
  const node = authenticateAgent(db, req, body)
  if (pathname === '/api/agent/v1/offline-runs:register') return success(res, requestId, registerOfflineRun(db, node, body, requestId))
  // The heartbeat service keeps its (db, node, body) signature; the route
  // composes the runtime plugin distribution declaration (pluginSync) onto the
  // response because only the route owns the server config and archive root.
  if (pathname === '/api/agent/v1/heartbeat') {
    return success(res, requestId, {
      ...heartbeat(db, node, body),
      pluginSync: pluginSyncDeclaration(config, installedPluginSummaries(config), node.id),
    })
  }
  if (pathname === '/api/agent/v1/config/pull') return success(res, requestId, pullConfig(db, node))
  if (pathname === '/api/agent/v1/config/ack') return success(res, requestId, ackConfig(db, node, body))
  if (pathname === '/api/agent/v1/commands/pull') return success(res, requestId, pullCommands(db, node))
  const match = pathMatch(pathname, /^\/api\/agent\/v1\/commands\/([^/]+)\/ack$/)
  if (match) return success(res, requestId, ackCommand(db, node, match[0], body))
  if (pathname === '/api/agent/v1/runs/events:batch') return success(res, requestId, receiveEventBatch(db, node, body))
  throw new ApiError(404, 'NOT_FOUND', 'Agent API 路由不存在')
}
