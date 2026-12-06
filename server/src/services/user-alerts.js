import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'
import dns from 'node:dns'
import net from 'node:net'
import { ApiError } from '../lib/errors.js'
import { decodeBackupKey } from '../lib/crypto.js'
import { postJsonWithValidatedAddress } from '../lib/http-request.js'
import { nowIso, transaction } from '../db.js'
import { audit, canAccessNode, requireWrite, scopedRun } from '../policy.js'
import { APPRISE_CHANNEL_TYPES, appriseChannelType, configuredOnebotAllowlist, sendViaApprise, validateOnebotTarget } from './notification-adapter.js'

// 通知渠道凭据保险库：与存储凭据共用 CONTROL_BACKUP_KEY 派生的同一密钥来源，
// 渠道 config 中含密钥字段时一律以 AES-256-GCM 密封落库，密文以 v1. 前缀标识，
// AAD 绑定渠道 ID 防止密文跨渠道拷贝复用。未配置密钥时含密钥渠道拒绝保存（失败关闭）。
let notificationVaultKey = null

export function configureNotificationVault(keyText) {
  notificationVaultKey = keyText ? decodeBackupKey(keyText) : null
}

function sealChannelConfig(channelId, config) {
  if (!notificationVaultKey) {
    throw new ApiError(503, 'NOTIFICATION_VAULT_UNAVAILABLE', '未配置控制面加密密钥 CONTROL_BACKUP_KEY，无法保存含密钥的通知渠道')
  }
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', notificationVaultKey, iv)
  cipher.setAAD(Buffer.from(`notification-channel:${channelId}`, 'utf8'))
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(config), 'utf8'), cipher.final()])
  return `v1.${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${ciphertext.toString('base64url')}`
}

function openChannelConfig(channelId, stored) {
  const text = String(stored || '{}')
  if (!text.startsWith('v1.')) {
    try {
      const parsed = JSON.parse(text)
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
    } catch {
      return {}
    }
  }
  if (!notificationVaultKey) {
    throw new ApiError(503, 'NOTIFICATION_VAULT_UNAVAILABLE', '未配置控制面加密密钥，无法读取加密的渠道凭据')
  }
  try {
    const [version, ivText, tagText, ciphertextText] = text.split('.')
    if (version !== 'v1') throw new Error('version')
    const iv = Buffer.from(ivText, 'base64url')
    const tag = Buffer.from(tagText, 'base64url')
    const ciphertext = Buffer.from(ciphertextText, 'base64url')
    const decipher = createDecipheriv('aes-256-gcm', notificationVaultKey, iv)
    decipher.setAAD(Buffer.from(`notification-channel:${channelId}`, 'utf8'))
    decipher.setAuthTag(tag)
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
    const parsed = JSON.parse(plaintext)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('shape')
    return parsed
  } catch (error) {
    if (error instanceof ApiError) throw error
    throw new ApiError(503, 'CHANNEL_CONFIG_UNREADABLE', '渠道加密凭据无法解密或已损坏')
  }
}

const CHANNEL_TYPE_LIST = ['webhook', 'email', ...Object.keys(APPRISE_CHANNEL_TYPES)]

// 投递状态在数据库中保留英文机器码（队列内部流转依赖），任何对外展示一律中文。
const DELIVERY_STATUS_LABELS = Object.freeze({
  PENDING: '待发送', SENDING: '发送中', SUCCEEDED: '已成功', FAILED: '已失败',
})

const SUBSCRIPTION_KEYS = ['success', 'failure', 'unknown', 'storage', 'recovery']
const DEFAULT_SUBSCRIPTIONS = Object.freeze({
  success: false, failure: false, unknown: false, storage: false, recovery: false,
  quietStart: '22:00', quietEnd: '08:00',
})
const DEFAULT_TIMEOUT_MS = 5000
const DEFAULT_RESPONSE_MAX_BYTES = 64 * 1024
const ALERT_SELECT = `
  SELECT r.id,r.organization_id,r.task_id,r.node_id,r.status AS run_status,r.message,
    r.created_at,r.finished_at,t.name AS task_name,
    s.status AS saved_status,s.status_before_silence,s.silenced_until,s.silence_reason
  FROM backup_runs r
  JOIN backup_tasks t ON t.id=r.task_id
  LEFT JOIN user_alert_states s ON s.run_id=r.id AND s.organization_id=r.organization_id
`

export function ensureUserAlertsSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS user_alert_states (
      alert_id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      run_id TEXT NOT NULL UNIQUE REFERENCES backup_runs(id) ON DELETE CASCADE,
      node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT '未处理',
      status_before_silence TEXT NOT NULL DEFAULT '',
      silenced_until TEXT,
      silence_reason TEXT NOT NULL DEFAULT '',
      silenced_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_user_alert_states_org_node
      ON user_alert_states(organization_id,node_id,updated_at DESC);

    CREATE TABLE IF NOT EXISTS notification_subscriptions (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      success INTEGER NOT NULL DEFAULT 0 CHECK(success IN (0,1)),
      failure INTEGER NOT NULL DEFAULT 0 CHECK(failure IN (0,1)),
      unknown INTEGER NOT NULL DEFAULT 0 CHECK(unknown IN (0,1)),
      storage INTEGER NOT NULL DEFAULT 0 CHECK(storage IN (0,1)),
      recovery INTEGER NOT NULL DEFAULT 0 CHECK(recovery IN (0,1)),
      quiet_start TEXT NOT NULL DEFAULT '22:00',
      quiet_end TEXT NOT NULL DEFAULT '08:00',
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_notification_subscriptions_org
      ON notification_subscriptions(organization_id);

    CREATE TABLE IF NOT EXISTS notification_channels (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('webhook','email','wechat_work_app','wechat_work_bot','pushplus','serverchan','onebot_qq')),
      target TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
      config_json TEXT NOT NULL DEFAULT '{}',
      deleted_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_notification_channels_org
      ON notification_channels(organization_id,name);
    CREATE INDEX IF NOT EXISTS idx_notification_channels_owner
      ON notification_channels(owner_user_id,name);

    CREATE TABLE IF NOT EXISTS notification_deliveries (
      id TEXT PRIMARY KEY,
      organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE RESTRICT,
      actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      kind TEXT NOT NULL CHECK(kind IN ('TEST','RETRY','ALERT')),
      retry_of_id TEXT REFERENCES notification_deliveries(id) ON DELETE RESTRICT,
      attempt INTEGER NOT NULL CHECK(attempt > 0),
      status TEXT NOT NULL CHECK(status IN ('PENDING','SENDING','SUCCEEDED','FAILED')),
      target_snapshot TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      response_status INTEGER,
      response_excerpt TEXT NOT NULL DEFAULT '',
      error_code TEXT NOT NULL DEFAULT '',
      error_message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      started_at TEXT,
      finished_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_notification_deliveries_org_created
      ON notification_deliveries(organization_id,created_at DESC,id DESC);
    CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel_created
      ON notification_deliveries(channel_id,created_at DESC,id DESC);
    CREATE INDEX IF NOT EXISTS idx_notification_deliveries_actor_created
      ON notification_deliveries(actor_user_id,created_at DESC,id DESC);
  `)
  const existingChannels = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='notification_channels'").get()
  if (existingChannels && (!existingChannels.sql.includes('owner_user_id')
    || !existingChannels.sql.includes("'wechat_work_app'") || !existingChannels.sql.includes('deleted_at'))) {
    db.exec('PRAGMA foreign_keys=OFF')
    db.exec('BEGIN IMMEDIATE')
    try {
      db.exec(`CREATE TABLE notification_channels_v2 (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        type TEXT NOT NULL CHECK(type IN ('webhook','email','wechat_work_app','wechat_work_bot','pushplus','serverchan','onebot_qq')),
        target TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
        config_json TEXT NOT NULL DEFAULT '{}',
        deleted_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`)
      // 既有组织级渠道先保留为管理员渠道（owner 为空），历史投递记录不迁移丢失；
      // 之后由管理员按用途迁移为明确归属的个人渠道。
      db.exec(`INSERT INTO notification_channels_v2(
          id,organization_id,owner_user_id,name,type,target,enabled,config_json,deleted_at,created_at,updated_at)
        SELECT id,organization_id,NULL,name,type,target,enabled,config_json,NULL,created_at,updated_at
        FROM notification_channels`)
      db.exec('DROP TABLE notification_channels')
      db.exec('ALTER TABLE notification_channels_v2 RENAME TO notification_channels')
      db.exec('CREATE INDEX idx_notification_channels_org ON notification_channels(organization_id,name)')
      db.exec('CREATE INDEX idx_notification_channels_owner ON notification_channels(owner_user_id,name)')
      const violations = db.prepare('PRAGMA foreign_key_check').all()
      if (violations.length) throw new Error('通知渠道迁移外键检查失败')
      db.exec('COMMIT')
      db.exec('PRAGMA foreign_keys=ON')
    } catch (error) {
      try { db.exec('ROLLBACK') } catch { /* transaction may already be closed */ }
      db.exec('PRAGMA foreign_keys=ON')
      throw error
    }
  }
  const existing = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='notification_deliveries'").get()
  if (existing && (!existing.sql.includes("'ALERT'") || !existing.sql.includes("'SENDING'"))) {
    db.exec('PRAGMA foreign_keys=OFF')
    db.exec('BEGIN IMMEDIATE')
    try {
      db.exec(`CREATE TABLE notification_deliveries_alert (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE RESTRICT,
        actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
        kind TEXT NOT NULL CHECK(kind IN ('TEST','RETRY','ALERT')),
        retry_of_id TEXT REFERENCES notification_deliveries(id) ON DELETE RESTRICT,
        attempt INTEGER NOT NULL CHECK(attempt > 0),
        status TEXT NOT NULL CHECK(status IN ('PENDING','SENDING','SUCCEEDED','FAILED')),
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
      db.exec(`INSERT INTO notification_deliveries_alert(id,organization_id,channel_id,actor_user_id,kind,retry_of_id,attempt,status,target_snapshot,payload_json,response_status,response_excerpt,error_code,error_message,created_at,started_at,finished_at)
        SELECT id,organization_id,channel_id,actor_user_id,kind,retry_of_id,attempt,status,target_snapshot,payload_json,response_status,response_excerpt,error_code,error_message,created_at,started_at,finished_at FROM notification_deliveries`)
      db.exec('DROP TABLE notification_deliveries')
      db.exec('ALTER TABLE notification_deliveries_alert RENAME TO notification_deliveries')
      db.exec('CREATE INDEX idx_notification_deliveries_org_created ON notification_deliveries(organization_id,created_at DESC,id DESC)')
      db.exec('CREATE INDEX idx_notification_deliveries_channel_created ON notification_deliveries(channel_id,created_at DESC,id DESC)')
      db.exec('CREATE INDEX idx_notification_deliveries_actor_created ON notification_deliveries(actor_user_id,created_at DESC,id DESC)')
      const violations = db.prepare('PRAGMA foreign_key_check').all()
      if (violations.length) throw new Error('通知投递迁移外键检查失败')
      if (db.prepare('PRAGMA user_version').get().user_version < 6) db.exec('PRAGMA user_version=6')
      db.exec('COMMIT')
      db.exec('PRAGMA foreign_keys=ON')
    } catch (error) {
      try { db.exec('ROLLBACK') } catch { /* transaction may already be closed */ }
      db.exec('PRAGMA foreign_keys=ON')
      throw error
    }
  } else if (db.prepare('PRAGMA user_version').get().user_version < 6) {
    db.exec('PRAGMA user_version=6')
  }
}

function timestamp(options = {}) {
  if (typeof options.now !== 'function') return nowIso()
  const value = options.now()
  return (value instanceof Date ? value : new Date(value)).toISOString()
}

function alertDto(row, now = Date.now()) {
  const activeSilence = row.saved_status === '已静默' && row.silenced_until
    && Number.isFinite(Date.parse(row.silenced_until)) && Date.parse(row.silenced_until) > now
  const status = activeSilence ? '已静默' : row.saved_status === '已静默'
    ? (row.status_before_silence || '未处理') : (row.saved_status || '未处理')
  return {
    id: `alert-${row.id}`,
    title: row.run_status === 'UNKNOWN' ? '运行结果等待对账' : '备份运行失败',
    source: row.task_name || row.task_id,
    level: row.run_status === 'UNKNOWN' ? '高' : '中',
    tone: 'danger',
    time: row.finished_at || row.created_at,
    status,
    route: '/app/runs',
    description: row.message,
    silencedUntil: activeSilence ? row.silenced_until : '',
    silenceReason: activeSilence ? (row.silence_reason || '') : '',
    statusBeforeSilence: activeSilence ? (row.status_before_silence || '未处理') : '',
    channel: '',
  }
}

function scopedAlertRow(db, auth, alertId) {
  if (typeof alertId !== 'string' || !alertId.startsWith('alert-') || alertId.length <= 6) {
    throw new ApiError(404, 'ALERT_NOT_FOUND', '告警不存在或不在授权范围')
  }
  const run = scopedRun(db, auth, alertId.slice(6))
  if (!['FAILED', 'UNKNOWN'].includes(run.status)) {
    throw new ApiError(404, 'ALERT_NOT_FOUND', '只有失败或结果未知运行具有用户告警')
  }
  return db.prepare(`${ALERT_SELECT} WHERE r.id=? AND r.organization_id=?`).get(run.id, auth.user.organizationId)
}

export function buildUserAlerts(db, auth, { limit = 100, now } = {}) {
  ensureUserAlertsSchema(db)
  const safeLimit = Math.max(1, Math.min(100, Number.isInteger(limit) ? limit : 100))
  const rows = db.prepare(`${ALERT_SELECT}
    WHERE r.organization_id=? AND r.status IN ('FAILED','UNKNOWN')
    ORDER BY r.created_at DESC,r.id DESC`).all(auth.user.organizationId)
  const nowMs = now === undefined ? Date.now() : new Date(now).getTime()
  const items = []
  for (const row of rows) {
    if (!canAccessNode(db, auth, row.node_id)) continue
    items.push(alertDto(row, nowMs))
    if (items.length >= safeLimit) break
  }
  return items
}

export function silenceAlert(db, auth, alertId, body, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  const hours = Number(body?.durationHours ?? body?.hours ?? body?.duration)
  if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
    throw new ApiError(400, 'SILENCE_DURATION_INVALID', '静默时长必须是 1 到 720 小时的整数')
  }
  const reason = typeof body?.reason === 'string' ? body.reason.trim() : ''
  if (reason.length < 6 || reason.length > 300) {
    throw new ApiError(400, 'SILENCE_REASON_INVALID', '静默原因需为 6–300 个字符')
  }
  return transaction(db, () => {
    const row = scopedAlertRow(db, auth, alertId)
    const existing = db.prepare('SELECT * FROM user_alert_states WHERE alert_id=? AND organization_id=?')
      .get(alertId, auth.user.organizationId)
    const previousStatus = existing?.status_before_silence
      || (existing?.status && existing.status !== '已静默' ? existing.status : '未处理')
    const createdAt = timestamp(options)
    const until = new Date(Date.parse(createdAt) + hours * 60 * 60 * 1000).toISOString()
    db.prepare(`INSERT INTO user_alert_states(
        alert_id,organization_id,run_id,node_id,status,status_before_silence,silenced_until,
        silence_reason,silenced_by,created_at,updated_at)
      VALUES(?,?,?,?,'已静默',?,?,?,?,?,?)
      ON CONFLICT(alert_id) DO UPDATE SET
        status='已静默',status_before_silence=excluded.status_before_silence,
        silenced_until=excluded.silenced_until,silence_reason=excluded.silence_reason,
        silenced_by=excluded.silenced_by,updated_at=excluded.updated_at`)
      .run(alertId, auth.user.organizationId, row.id, row.node_id, previousStatus, until, reason,
        auth.user.id, existing?.created_at || createdAt, createdAt)
    audit(db, auth, '静默用户告警', alertId, requestId, '成功', { until, runId: row.id, nodeId: row.node_id })
    return { alert: alertDto(scopedAlertRow(db, auth, alertId), Date.parse(createdAt)) }
  })
}

export function unsilenceAlert(db, auth, alertId, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  return transaction(db, () => {
    scopedAlertRow(db, auth, alertId)
    const existing = db.prepare('SELECT * FROM user_alert_states WHERE alert_id=? AND organization_id=?')
      .get(alertId, auth.user.organizationId)
    if (!existing || existing.status !== '已静默') {
      throw new ApiError(409, 'ALERT_NOT_SILENCED', '告警当前未设置静默')
    }
    const updatedAt = timestamp(options)
    db.prepare(`UPDATE user_alert_states SET status=?,status_before_silence='',silenced_until=NULL,
      silence_reason='',silenced_by=NULL,updated_at=? WHERE alert_id=? AND organization_id=?`)
      .run(existing.status_before_silence || '未处理', updatedAt, alertId, auth.user.organizationId)
    audit(db, auth, '解除用户告警静默', alertId, requestId, '成功', {
      restoredStatus: existing.status_before_silence || '未处理', runId: existing.run_id, nodeId: existing.node_id,
    })
    return { alert: alertDto(scopedAlertRow(db, auth, alertId), Date.parse(updatedAt)) }
  })
}

function subscriptionDto(row) {
  if (!row) return { ...DEFAULT_SUBSCRIPTIONS }
  return {
    ...Object.fromEntries(SUBSCRIPTION_KEYS.map(key => [key, Boolean(row[key])])),
    quietStart: row.quiet_start,
    quietEnd: row.quiet_end,
  }
}

export function getNotificationSubscriptions(db, auth) {
  ensureUserAlertsSchema(db)
  const row = db.prepare('SELECT * FROM notification_subscriptions WHERE user_id=? AND organization_id=?')
    .get(auth.user.id, auth.user.organizationId)
  return subscriptionDto(row)
}

function validClockTime(value) {
  return typeof value === 'string' && /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(value)
}

export function saveNotificationSubscriptions(db, auth, body, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  for (const key of SUBSCRIPTION_KEYS) {
    if (typeof body?.[key] !== 'boolean') {
      throw new ApiError(400, 'SUBSCRIPTION_INVALID', `${key} 必须是布尔值`)
    }
  }
  if (!validClockTime(body?.quietStart) || !validClockTime(body?.quietEnd) || body.quietStart === body.quietEnd) {
    throw new ApiError(400, 'QUIET_HOURS_INVALID', '免打扰开始与结束时间必须是不同的有效 HH:mm 时间')
  }
  const updatedAt = timestamp(options)
  db.prepare(`INSERT INTO notification_subscriptions(
      user_id,organization_id,success,failure,unknown,storage,recovery,quiet_start,quiet_end,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(user_id) DO UPDATE SET
      success=excluded.success,failure=excluded.failure,unknown=excluded.unknown,
      storage=excluded.storage,recovery=excluded.recovery,quiet_start=excluded.quiet_start,
      quiet_end=excluded.quiet_end,updated_at=excluded.updated_at`)
    .run(auth.user.id, auth.user.organizationId, ...SUBSCRIPTION_KEYS.map(key => body[key] ? 1 : 0),
      body.quietStart, body.quietEnd, updatedAt)
  audit(db, auth, '保存通知订阅', auth.user.id, requestId)
  return getNotificationSubscriptions(db, auth)
}

function maskedEmail(value) {
  const [local, domain] = String(value).split('@')
  return domain ? `${local.slice(0, 1)}***@${domain}` : '已配置收件人'
}

function maskedTarget(channel) {
  if (channel.type === 'email') return maskedEmail(channel.target)
  if (channel.type === 'webhook') {
    try {
      const url = new URL(channel.target)
      return `${url.protocol}//${url.host}/…`
    } catch {
      return '已配置 Webhook'
    }
  }
  const config = safeChannelConfig(channel)
  if (channel.type === 'wechat_work_app') return `企业微信应用 · ${config.corpid || '已配置企业'}/${config.agentid || '已配置应用'}`
  if (channel.type === 'wechat_work_bot') return '企业微信群机器人 · 已配置 Key'
  if (channel.type === 'pushplus') return `PushPlus · ${config.topic ? `群组 ${config.topic}` : '个人推送'}`
  if (channel.type === 'serverchan') return 'Server酱 · 已配置 SendKey'
  if (channel.type === 'onebot_qq') {
    const users = String(config.userTargets || '').split('|').filter(Boolean)
    const groups = String(config.groupTargets || '').split('|').filter(Boolean)
    const parts = [users.length && `用户 ${users.join('/')}`, groups.length && `群 ${groups.join('/')}`].filter(Boolean)
    return `OneBot · ${config.host || '已配置服务'}${parts.length ? ` · ${parts.join('、')}` : ''}`
  }
  return '已配置渠道'
}

function channelDto(row) {
  const definition = appriseChannelType(row.type)
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    typeLabel: definition ? definition.label : row.type === 'email' ? '邮件' : row.type === 'webhook' ? 'Webhook' : row.type,
    ownerUserId: row.owner_user_id || null,
    managedByAdmin: !row.owner_user_id,
    target: maskedTarget(row),
    enabled: Boolean(row.enabled),
    status: row.enabled ? '已启用' : '已停用',
    lastTest: row.last_test_at || '尚未测试',
    lastDeliveryStatus: DELIVERY_STATUS_LABELS[row.last_delivery_status] || '',
    lastDeliveryCode: row.last_delivery_status || '',
  }
}

const CHANNEL_LIST_SELECT = `SELECT c.*,
  (SELECT d.created_at FROM notification_deliveries d WHERE d.channel_id=c.id
    ORDER BY d.created_at DESC,d.id DESC LIMIT 1) AS last_test_at,
  (SELECT d.status FROM notification_deliveries d WHERE d.channel_id=c.id
    ORDER BY d.created_at DESC,d.id DESC LIMIT 1) AS last_delivery_status
  FROM notification_channels c`

/** 测试与迁移校验用：按渠道读取解密后的配置，不绕过密文保护语义。 */
export function safeChannelConfigForTest(channel) {
  return safeChannelConfig(channel)
}

function safeChannelConfig(channel, channelId = channel?.id) {
  try {
    return openChannelConfig(channelId, channel.config_json)
  } catch (error) {
    // 读取失败（密钥未配置或密文损坏）时列表与展示降级为空配置，投递校验会失败关闭。
    if (error instanceof ApiError && (error.code === 'CHANNEL_CONFIG_UNREADABLE' || error.code === 'NOTIFICATION_VAULT_UNAVAILABLE')) return {}
    throw error
  }
}

function channelDeliveryConfig(channel) {
  const config = safeChannelConfig(channel)
  if (channel.type === 'email') return { to: String(channel.target || config.to || '').trim() }
  return config
}

export function listNotificationChannels(db, auth) {
  ensureUserAlertsSchema(db)
  const ownership = auth.user.role === 'admin'
    ? ' AND c.deleted_at IS NULL'
    : ' AND c.deleted_at IS NULL AND c.owner_user_id=?'
  const parameters = auth.user.role === 'admin' ? [auth.user.organizationId] : [auth.user.organizationId, auth.user.id]
  const items = db.prepare(`${CHANNEL_LIST_SELECT} WHERE c.organization_id=?${ownership} ORDER BY c.name,c.id`)
    .all(...parameters).map(channelDto)
  return { items, nextCursor: null, hasMore: false }
}

const SECRET_FIELD_NAMES = ['corpsecret', 'key', 'token', 'sendkey', 'accessToken']
const CHANNEL_CONFIG_RULES = {
  wechat_work_app: {
    required: ['corpid', 'corpsecret', 'agentid'], optional: ['touser'],
    patterns: { corpid: /^[A-Za-z0-9_-]{1,64}$/, corpsecret: /^[A-Za-z0-9_-]{8,128}$/, agentid: /^\d{1,10}$/ },
  },
  wechat_work_bot: {
    required: ['key'], optional: [],
    patterns: { key: /^[A-Za-z0-9_-]{8,128}$/ },
  },
  pushplus: {
    required: ['token'], optional: ['topic'],
    patterns: { token: /^[A-Za-z0-9_-]{8,128}$/, topic: /^[A-Za-z0-9_-]{1,64}$/ },
  },
  serverchan: {
    required: ['sendkey'], optional: [],
    patterns: { sendkey: /^[A-Za-z0-9_-]{8,128}$/ },
  },
  onebot_qq: {
    required: ['host', 'userTargets'], optional: ['port', 'accessToken', 'groupTargets', 'secure'],
    patterns: { host: /^[A-Za-z0-9.-]{1,253}$/, accessToken: /^[A-Za-z0-9_-]{1,128}$/ },
    lists: { userTargets: /^\d{1,19}$/, groupTargets: /^\d{1,19}$/ },
  },
}

function stringConfigValue(value, max) {
  if (value === undefined || value === null) return { missing: true }
  if (typeof value !== 'string') return { invalid: true }
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > max) return { invalid: true }
  return { value: trimmed }
}

function listConfigValue(value, pattern) {
  if (value === undefined || value === null) return { missing: true }
  if (typeof value !== 'string') return { invalid: true }
  const parts = value.split('|').map(part => part.trim()).filter(Boolean)
  if (!parts.length || parts.some(part => !pattern.test(part))) return { invalid: true }
  return { value: parts }
}

function validateChannelConfig(type, config) {
  const rules = CHANNEL_CONFIG_RULES[type]
  const listFields = rules.lists ? Object.keys(rules.lists) : []
  const processRequired = field => {
    const isList = listFields.includes(field)
    const value = isList ? listConfigValue(config?.[field], rules.lists[field]) : stringConfigValue(config?.[field], 128)
    if (value.missing || value.invalid) {
      throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', `渠道配置缺少有效的 ${field} 字段`)
    }
    if (!isList && rules.patterns?.[field] && !rules.patterns[field].test(value.value)) {
      throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', `渠道配置字段 ${field} 的格式无效`)
    }
    result[field] = isList ? value.value.join('|') : value.value
  }
  const result = {}
  for (const field of rules.required) processRequired(field)
  for (const field of rules.optional) {
    if (field === 'secure') {
      if (config?.secure !== undefined && typeof config.secure !== 'boolean') {
        throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', '渠道配置字段 secure 必须是布尔值')
      }
      if (config?.secure !== undefined) result.secure = config.secure === true
      continue
    }
    if (field === 'port') {
      if (config?.port !== undefined && config?.port !== null && config?.port !== '') {
        const port = Number(config.port)
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', '渠道配置字段 port 必须是 1–65535 的端口')
        }
        result.port = port
      }
      continue
    }
    const isList = listFields.includes(field)
    const value = isList ? listConfigValue(config?.[field], rules.lists[field]) : stringConfigValue(config?.[field], 128)
    if (value.invalid) throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', `渠道配置字段 ${field} 的格式无效`)
    if (value.missing) continue
    if (!isList && rules.patterns?.[field] && !rules.patterns[field].test(value.value)) {
      throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', `渠道配置字段 ${field} 的格式无效`)
    }
    result[field] = isList ? value.value.join('|') : value.value
  }
  for (const key of Object.keys(config || {})) {
    if (!rules.required.includes(key) && !rules.optional.includes(key)) {
      throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', `渠道配置包含不支持的字段 ${key}`)
    }
  }
  return result
}

function assertOnebotTargetAllowed(config, options) {
  const verdict = validateOnebotTarget(config, configuredOnebotAllowlist(options))
  if (verdict.allowed) return
  throw new ApiError(verdict.code === 'APPRISE_ONEBOT_ALLOWLIST_REQUIRED' ? 503 : 403, verdict.code, verdict.message)
}

function validateChannelBody(body, existing = null, options = {}) {
  if (!body || typeof body !== 'object') throw new ApiError(400, 'CHANNEL_BODY_INVALID', '请求体必须是 JSON 对象')
  const type = existing ? existing.type : body.type
  if (!existing && !CHANNEL_TYPE_LIST.includes(type)) {
    throw new ApiError(400, 'CHANNEL_TYPE_INVALID', `通知渠道类型必须是 ${CHANNEL_TYPE_LIST.join('、')} 之一`)
  }
  if (existing && body.type !== undefined && body.type !== existing.type) {
    throw new ApiError(400, 'CHANNEL_TYPE_IMMUTABLE', '已创建渠道的类型不能变更；请删除后新建')
  }
  let name
  if (body.name !== undefined || !existing) {
    name = typeof body.name === 'string' ? body.name.trim() : ''
    if (!name || name.length > 60) throw new ApiError(400, 'CHANNEL_NAME_INVALID', '渠道名称需为 1–60 个字符')
  } else name = existing.name
  let enabled = existing ? Boolean(existing.enabled) : true
  if (body.enabled !== undefined) {
    if (typeof body.enabled !== 'boolean') throw new ApiError(400, 'CHANNEL_ENABLED_INVALID', 'enabled 必须是布尔值')
    enabled = body.enabled
  }
  let target = existing ? existing.target : ''
  // 编辑时密钥类字段缺省表示保持原值，其余字段同样支持增量更新。
  const existingConfig = existing ? safeChannelConfig(existing) : {}
  let config = existingConfig
  if (type === 'webhook') {
    if (body.target !== undefined || !existing) {
      const raw = String(body.target ?? '').trim()
      let url
      try { url = new URL(raw) } catch { throw new ApiError(400, 'CHANNEL_TARGET_INVALID', 'Webhook 目标必须是有效 URL') }
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || !url.hostname) {
        throw new ApiError(400, 'CHANNEL_TARGET_INVALID', 'Webhook 目标必须是 http/https URL 且不能携带凭据')
      }
      target = raw
    }
    if (body.config !== undefined && Object.keys(body.config || {}).length) {
      throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', 'Webhook 渠道不需要 config 字段')
    }
    config = {}
  } else if (type === 'email') {
    const configKeys = body.config !== undefined && body.config !== null ? Object.keys(body.config) : []
    if (configKeys.some(key => key !== 'to')) {
      throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', '邮件渠道复用控制面 SMTP，只需要收件人地址')
    }
    const to = body.config?.to !== undefined ? body.config.to : body.target
    if (to !== undefined || !existing) {
      const raw = String(to ?? '').trim()
      if (!/^[^\s@]{1,64}@[^\s@.]+\.[^\s@]{2,}$/.test(raw)) {
        throw new ApiError(400, 'CHANNEL_TARGET_INVALID', '邮件收件人必须是有效邮箱地址')
      }
      target = raw
    }
    config = {}
  } else {
    const provided = body.config && typeof body.config === 'object' && !Array.isArray(body.config) ? body.config : null
    if (!provided && !existing) throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', '该渠道类型必须提供 config 对象')
    // 增量更新：密钥类字段留空表示保持原值，其余字段以提交内容覆盖。
    const merged = { ...config }
    if (provided) {
      for (const [key, value] of Object.entries(provided)) {
        if (value === undefined) continue
        if (SECRET_FIELD_NAMES.includes(key) && (value === null || value === '')) continue
        merged[key] = value
      }
    }
    config = validateChannelConfig(type, merged)
    // OneBot 目标由用户填写，保存前即校验管理员精确许可，防止配置时先落地后投递外发。
    if (type === 'onebot_qq') assertOnebotTargetAllowed(config, options)
    target = ''
  }
  return { name, type, enabled, target, config }
}

function deliveryDto(row) {
  return {
    id: row.id,
    channelId: row.channel_id,
    channelName: row.channel_name,
    kind: row.kind,
    retryOfId: row.retry_of_id || null,
    attempt: row.attempt,
    status: DELIVERY_STATUS_LABELS[row.status] || row.status,
    statusCode: row.status,
    responseStatus: row.response_status,
    responseExcerpt: row.response_excerpt || '',
    errorCode: row.error_code || '',
    errorMessage: row.error_message || '',
    createdAt: row.created_at,
    startedAt: row.started_at,
    finishedAt: row.finished_at,
  }
}

const DELIVERY_SELECT = `SELECT d.*,c.name AS channel_name FROM notification_deliveries d
  JOIN notification_channels c ON c.id=d.channel_id`

function scopedDelivery(db, auth, id) {
  const row = db.prepare(`${DELIVERY_SELECT} WHERE d.id=? AND d.organization_id=?`).get(id, auth.user.organizationId)
  if (!row || (auth.user.role !== 'admin' && row.actor_user_id !== auth.user.id)) {
    throw new ApiError(404, 'DELIVERY_NOT_FOUND', '投递记录不存在或不在授权范围')
  }
  return row
}

export function listNotificationDeliveries(db, auth, { limit = 100 } = {}) {
  ensureUserAlertsSchema(db)
  const safeLimit = Math.max(1, Math.min(200, Number.isInteger(limit) ? limit : 100))
  const actorFilter = auth.user.role === 'admin' ? '' : ' AND d.actor_user_id=?'
  const parameters = actorFilter ? [auth.user.organizationId, auth.user.id, safeLimit] : [auth.user.organizationId, safeLimit]
  const items = db.prepare(`${DELIVERY_SELECT} WHERE d.organization_id=?${actorFilter}
    ORDER BY d.created_at DESC,d.id DESC LIMIT ?`).all(...parameters).map(deliveryDto)
  return { items, nextCursor: null, hasMore: false }
}

function configuredAllowlist(options) {
  if (options.webhookAllowlist !== undefined) return options.webhookAllowlist
  if (options.allowlist !== undefined) return options.allowlist
  return String(process.env.CONTROL_WEBHOOK_ALLOWLIST || '').split(',').map(value => value.trim()).filter(Boolean)
}

function normalizedHostname(value) {
  return String(value).replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase()
}

function effectivePort(url) {
  return url.port || (url.protocol === 'https:' ? '443' : url.protocol === 'http:' ? '80' : '')
}

function hostAllowed(url, allowlist) {
  if (!Array.isArray(allowlist) || !allowlist.length) return false
  const hostname = normalizedHostname(url.hostname)
  return allowlist.some(entry => {
    const raw = String(entry).trim()
    if (!raw || raw.includes('*') || raw.includes('/') && !raw.includes('://')) return false
    try {
      if (raw.includes('://')) {
        const allowed = new URL(raw)
        return allowed.protocol === url.protocol && normalizedHostname(allowed.hostname) === hostname
          && effectivePort(allowed) === effectivePort(url)
      }
      if (raw.startsWith('[') || raw.split(':').length === 2) {
        const allowed = new URL(`https://${raw}`)
        return normalizedHostname(allowed.hostname) === hostname
          && (!allowed.port || allowed.port === effectivePort(url))
      }
      return normalizedHostname(raw) === hostname
    } catch {
      return false
    }
  })
}

function ipv4Number(address) {
  const parts = address.split('.')
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const number = Number(part)
    if (number > 255) return null
    value = value * 256 + number
  }
  return value >>> 0
}

function inIpv4Range(number, base, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return (number & mask) === (base & mask)
}

function ipv6Number(address) {
  let value = address
  if (value.includes('.')) {
    const separator = value.lastIndexOf(':')
    const ipv4 = ipv4Number(value.slice(separator + 1))
    if (ipv4 === null) return null
    value = `${value.slice(0, separator)}:${(ipv4 >>> 16).toString(16)}:${(ipv4 & 0xffff).toString(16)}`
  }
  const halves = value.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves[1] ? halves[1].split(':') : []
  const groups = halves.length === 2
    ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
    : left
  if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/i.test(group))) return null
  return groups.reduce((result, group) => (result << 16n) | BigInt(`0x${group}`), 0n)
}

function ipv6InRange(value, base, prefix) {
  const shift = 128n - BigInt(prefix)
  return (value >> shift) === (base >> shift)
}

function loopbackAddress(address) {
  if (net.isIP(address) === 4) {
    const value = ipv4Number(address)
    return value !== null && inIpv4Range(value, ipv4Number('127.0.0.0'), 8)
  }
  return net.isIP(address) === 6 && ipv6Number(address) === 1n
}

function publicAddress(address) {
  const family = net.isIP(address)
  if (family === 4) {
    const value = ipv4Number(address)
    if (value === null) return false
    const blocked = [
      ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
      ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
      ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
      ['224.0.0.0', 4], ['240.0.0.0', 4],
    ]
    return !blocked.some(([base, prefix]) => inIpv4Range(value, ipv4Number(base), prefix))
  }
  if (family !== 6 || address.includes('.')) return false
  const value = ipv6Number(address)
  if (value === null) return false
  const globalUnicast = ipv6InRange(value, ipv6Number('2000::'), 3)
  if (!globalUnicast) return false
  const blocked = [
    ['2001::', 32], ['2001:2::', 48], ['2001:10::', 28], ['2001:db8::', 32], ['2002::', 16],
  ]
  return !blocked.some(([base, prefix]) => ipv6InRange(value, ipv6Number(base), prefix))
}

function ssrfBlocked(message = 'Webhook 目的地被 SSRF 出站策略拒绝') {
  return new ApiError(403, 'WEBHOOK_SSRF_BLOCKED', message)
}

async function validatedWebhookUrl(target, options) {
  const allowlist = configuredAllowlist(options)
  if (!Array.isArray(allowlist) || !allowlist.length) {
    throw new ApiError(503, 'WEBHOOK_ALLOWLIST_REQUIRED', '未配置明确的 CONTROL_WEBHOOK_ALLOWLIST，拒绝 Webhook 投递')
  }
  let url
  try { url = new URL(target) } catch { throw ssrfBlocked('Webhook URL 无效') }
  const hostname = normalizedHostname(url.hostname)
  const localHostname = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1'
  const localHttp = options.allowLocalHttp === true && localHostname && url.protocol === 'http:'
  if ((url.protocol !== 'https:' && !localHttp) || url.username || url.password || !hostname) {
    throw ssrfBlocked('Webhook 仅允许 HTTPS；仅测试选项可显式允许本机回环 HTTP，且禁止 URL 凭据')
  }
  if (['metadata', 'metadata.google.internal'].includes(hostname) || !hostAllowed(url, allowlist)) {
    throw ssrfBlocked('Webhook 主机不在明确 allowlist 中或属于云元数据服务')
  }
  let addresses
  try {
    addresses = net.isIP(hostname)
      ? [{ address: hostname, family: net.isIP(hostname) }]
      : await (options.lookup || dns.promises.lookup)(hostname, { all: true, verbatim: true })
  } catch {
    throw new ApiError(502, 'WEBHOOK_DNS_FAILED', 'Webhook 主机 DNS 解析失败')
  }
  if (!Array.isArray(addresses) || !addresses.length) {
    throw new ApiError(502, 'WEBHOOK_DNS_FAILED', 'Webhook 主机没有可用 DNS 地址')
  }
  const loopbackOnly = options.allowLocalHttp === true && localHostname
  if (addresses.some(item => loopbackOnly
    ? !loopbackAddress(String(item.address)) : !publicAddress(String(item.address)))) {
    throw ssrfBlocked(loopbackOnly
      ? '显式本机 HTTP 测试只允许回环 DNS 地址'
      : 'Webhook DNS 结果包含私网、回环、链路本地、元数据或其他非公开地址')
  }
  return { url, addresses }
}

async function limitedResponseText(response, maxBytes) {
  const declared = Number(response.headers.get('content-length') || 0)
  if (declared > maxBytes) {
    await response.body?.cancel().catch(() => {})
    throw new ApiError(502, 'WEBHOOK_RESPONSE_TOO_LARGE', `Webhook 响应超过 ${maxBytes} 字节限制`)
  }
  if (!response.body) return ''
  const reader = response.body.getReader()
  const chunks = []
  let size = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > maxBytes) {
        await reader.cancel().catch(() => {})
        throw new ApiError(502, 'WEBHOOK_RESPONSE_TOO_LARGE', `Webhook 响应超过 ${maxBytes} 字节限制`)
      }
      chunks.push(Buffer.from(value))
    }
  } finally {
    reader.releaseLock()
  }
  return Buffer.concat(chunks).toString('utf8')
}

async function deliverWebhook(target, payload, options) {
  const { url, addresses } = await validatedWebhookUrl(target, options)
  const requestedTimeout = Number(options.timeoutMs ?? DEFAULT_TIMEOUT_MS)
  const timeoutMs = Number.isFinite(requestedTimeout) ? Math.max(1, Math.min(30000, requestedTimeout)) : DEFAULT_TIMEOUT_MS
  const requestedLimit = Number(options.responseMaxBytes ?? DEFAULT_RESPONSE_MAX_BYTES)
  const responseMaxBytes = Number.isFinite(requestedLimit)
    ? Math.max(1, Math.min(256 * 1024, Math.floor(requestedLimit))) : DEFAULT_RESPONSE_MAX_BYTES
  return postJsonWithValidatedAddress({ url, addresses, payload, timeoutMs, responseMaxBytes })
}

async function deliverEmail(target, payload, options) {
  const smtp = options.smtp
  if (!smtp || typeof smtp.sendMail !== 'function' || typeof smtp.from !== 'string' || !smtp.from) {
    throw new ApiError(503, 'CHANNEL_UNAVAILABLE', '未配置真实 SMTP 传输器，邮件渠道不可用；未发送邮件')
  }
  let result
  try {
    result = await smtp.sendMail({
      from: smtp.from,
      to: target,
      subject: payload.subject,
      text: payload.text,
    })
  } catch {
    throw new ApiError(502, 'EMAIL_DELIVERY_FAILED', 'SMTP 邮件投递失败')
  }
  const accepted = Array.isArray(result?.accepted) ? result.accepted : []
  const rejected = Array.isArray(result?.rejected) ? result.rejected : []
  if (!accepted.includes(target) || rejected.includes(target)) {
    throw new ApiError(502, 'EMAIL_NOT_ACCEPTED', 'SMTP 服务器未接受该收件人，邮件未投递')
  }
  return {
    responseStatus: null,
    responseExcerpt: JSON.stringify({ messageId: result.messageId || '', acceptedCount: accepted.length, rejectedCount: rejected.length }).slice(0, 4096),
  }
}

function insertDelivery(db, auth, channel, kind, retryOfId, attempt, target, payload, createdAt, existingId = null) {
  const id = existingId || randomUUID()
  if (existingId) {
    db.prepare("UPDATE notification_deliveries SET started_at=? WHERE id=? AND status='SENDING'").run(createdAt, id)
    return id
  }
  db.prepare(`INSERT INTO notification_deliveries(
      id,organization_id,channel_id,actor_user_id,kind,retry_of_id,attempt,status,
      target_snapshot,payload_json,created_at,started_at)
    VALUES(?,?,?,?,?,?,?,'PENDING',?,?,?,?)`)
    .run(id, auth.user.organizationId, channel.id, auth.user.id, kind, retryOfId, attempt,
      target, JSON.stringify(payload), createdAt, createdAt)
  return id
}

async function deliverApprise(channel, payload, options) {
  const definition = appriseChannelType(channel.type)
  if (!definition) throw new ApiError(400, 'CHANNEL_TYPE_INVALID', '通知渠道类型无效')
  const config = channelDeliveryConfig(channel)
  // 发送前复核 OneBot 目标许可：清单在保存后变更（含收紧）时旧渠道立即失败关闭。
  if (channel.type === 'onebot_qq') assertOnebotTargetAllowed(config, options)
  let url
  try { url = definition.url(config) } catch {
    throw new ApiError(400, 'CHANNEL_CONFIG_INVALID', '通知渠道配置无效，未执行投递')
  }
  const nodeTimeoutMs = options.appriseTimeoutMs ?? 30_000
  const notifyType = payload.status === 'FAILED' || payload.status === 'UNKNOWN' ? 'failure'
    : payload.status === 'SUCCEEDED' ? 'success' : 'info'
  return sendViaApprise({
    urls: [url],
    title: payload.subject,
    body: payload.text,
    type: notifyType,
    timeoutSeconds: Math.max(5, Math.floor(nodeTimeoutMs / 1000) - 2),
  }, options)
}

async function runDelivery(db, auth, channel, { kind, retryOfId = null, attempt = 1, target, payload, existingId = null }, requestId, options) {
  const createdAt = timestamp(options)
  const id = insertDelivery(db, auth, channel, kind, retryOfId, attempt, target, payload, createdAt, existingId)
  let result = { responseStatus: null, responseExcerpt: '' }
  try {
    if (!channel.enabled) throw new ApiError(409, 'CHANNEL_DISABLED', '通知渠道已停用，未执行投递')
    if (channel.type === 'webhook') result = await deliverWebhook(target, payload, options)
    else if (channel.type === 'email') result = await deliverEmail(target, payload, options)
    else if (appriseChannelType(channel.type)) result = await deliverApprise(channel, payload, options)
    else throw new ApiError(400, 'CHANNEL_TYPE_INVALID', '通知渠道类型无效')
    const finishedAt = timestamp(options)
    db.prepare(`UPDATE notification_deliveries SET status='SUCCEEDED',response_status=?,
      response_excerpt=?,error_code='',error_message='',finished_at=? WHERE id=?`)
      .run(result.responseStatus, result.responseExcerpt, finishedAt, id)
    audit(db, auth, kind === 'RETRY' ? '重试通知投递' : kind === 'ALERT' ? '告警通知投递' : '测试通知渠道', id, requestId, '成功', {
      channelId: channel.id, retryOfId,
    })
  } catch (caught) {
    const error = caught instanceof ApiError ? caught : new ApiError(502, 'DELIVERY_FAILED', '通知投递失败')
    result = {
      responseStatus: error.details?.responseStatus ?? null,
      responseExcerpt: String(error.details?.responseExcerpt || '').slice(0, 4096),
    }
    db.prepare(`UPDATE notification_deliveries SET status='FAILED',response_status=?,response_excerpt=?,
      error_code=?,error_message=?,finished_at=? WHERE id=?`)
      .run(result.responseStatus, result.responseExcerpt, error.code, error.message, timestamp(options), id)
    audit(db, auth, kind === 'RETRY' ? '重试通知投递' : kind === 'ALERT' ? '告警通知投递' : '测试通知渠道', id, requestId, '失败', {
      channelId: channel.id, retryOfId, errorCode: error.code,
    })
    const delivery = deliveryDto(scopedDelivery(db, auth, id))
    error.details = { ...(error.details && typeof error.details === 'object' ? error.details : {}), delivery }
    throw error
  }
  return { delivery: deliveryDto(scopedDelivery(db, auth, id)) }
}

function quietNow(subscription, date, timeZone = 'Asia/Shanghai') {
  const parts = new Intl.DateTimeFormat('en-GB', { timeZone, hour: '2-digit', minute: '2-digit', hour12: false }).formatToParts(date)
  const hour = Number(parts.find(part => part.type === 'hour')?.value || 0)
  const minute = Number(parts.find(part => part.type === 'minute')?.value || 0)
  const current = hour * 60 + minute
  const [startHour, startMinute] = subscription.quiet_start.split(':').map(Number)
  const [endHour, endMinute] = subscription.quiet_end.split(':').map(Number)
  const start = startHour * 60 + startMinute
  const end = endHour * 60 + endMinute
  return start < end ? current >= start && current < end : current >= start || current < end
}

function channelSnapshotTarget(channel) {
  return appriseChannelType(channel.type) ? maskedTarget(channel) : channel.target
}

export function queueRunAlertDeliveries(db, runId, options = {}) {
  const run = db.prepare(`SELECT r.*,t.name AS task_name FROM backup_runs r JOIN backup_tasks t ON t.id=r.task_id WHERE r.id=?`).get(runId)
  if (!run || !['FAILED', 'UNKNOWN', 'SUCCEEDED'].includes(run.status)) return { queued: 0 }
  const subscriptions = db.prepare(`SELECT s.*,u.role,u.organization_id AS user_organization_id,u.status AS user_status
    FROM notification_subscriptions s JOIN users u ON u.id=s.user_id
    WHERE s.organization_id=? AND u.status='active' AND (s.failure=1 OR s.unknown=1 OR s.success=1)`).all(run.organization_id)
  if (!subscriptions.length) return { queued: 0 }
  const channels = db.prepare(`SELECT * FROM notification_channels WHERE organization_id=? AND enabled=1 AND deleted_at IS NULL`)
    .all(run.organization_id)
  if (!channels.length) return { queued: 0 }
  const now = options.now ? new Date(options.now()) : new Date()
  const timestamp = now.toISOString()
  let queued = 0
  for (const subscription of subscriptions) {
    const subscribed = run.status === 'FAILED' ? subscription.failure : run.status === 'UNKNOWN' ? subscription.unknown : subscription.success
    if (!subscribed || quietNow(subscription, now, options.timeZone)) continue
    const auth = { user: { id: subscription.user_id, role: subscription.role, organizationId: subscription.user_organization_id } }
    if (!canAccessNode(db, auth, run.node_id)) continue
    const ownedChannels = channels.filter(channel => channelOwnedBy(channel, { id: subscription.user_id, role: subscription.role }))
    for (const channel of ownedChannels) {
      const id = `alert-${run.id}-${subscription.user_id}-${channel.id}`
      const payload = {
        event: 'backup.run.alert', runId: run.id, taskId: run.task_id, taskName: run.task_name,
        status: run.status, subject: `备份运行${run.status === 'UNKNOWN' ? '结果未知' : run.status === 'FAILED' ? '失败' : '成功'}：${run.task_name}`,
        text: `任务 ${run.task_name} 的运行 ${run.id} 状态为 ${run.status}。${run.message || ''}`,
      }
      const inserted = db.prepare(`INSERT OR IGNORE INTO notification_deliveries(
        id,organization_id,channel_id,actor_user_id,kind,retry_of_id,attempt,status,target_snapshot,payload_json,created_at)
        VALUES(?,?,?,?,'ALERT',NULL,1,'PENDING',?,?,?)`)
        .run(id, run.organization_id, channel.id, subscription.user_id, channelSnapshotTarget(channel), JSON.stringify(payload), timestamp)
      queued += inserted.changes
    }
  }
  return { queued }
}

function queueScopedEvent(db, { organizationId, nodeIds, subscriptionField, resourceId, event, dedupePrefix, subject, text, options = {} }) {
  const subscriptions = db.prepare(`SELECT s.*,u.role,u.organization_id AS user_organization_id,u.status AS user_status
    FROM notification_subscriptions s JOIN users u ON u.id=s.user_id
    WHERE s.organization_id=? AND u.status='active' AND s.${subscriptionField}=1`).all(organizationId)
  if (!subscriptions.length) return { queued: 0 }
  const channels = db.prepare(`SELECT * FROM notification_channels WHERE organization_id=? AND enabled=1 AND deleted_at IS NULL`)
    .all(organizationId)
  if (!channels.length) return { queued: 0 }
  const now = options.now ? new Date(options.now()) : new Date()
  const timestamp = now.toISOString()
  let queued = 0
  for (const subscription of subscriptions) {
    if (quietNow(subscription, now, options.timeZone)) continue
    const auth = { user: { id: subscription.user_id, role: subscription.role, organizationId: subscription.user_organization_id } }
    const allowed = auth.user.role === 'admin' || nodeIds.some(nodeId => canAccessNode(db, auth, nodeId))
    if (!allowed) continue
    const ownedChannels = channels.filter(channel => channelOwnedBy(channel, { id: subscription.user_id, role: subscription.role }))
    for (const channel of ownedChannels) {
      const id = `${dedupePrefix}-${subscription.user_id}-${channel.id}`
      const inserted = db.prepare(`INSERT OR IGNORE INTO notification_deliveries(
        id,organization_id,channel_id,actor_user_id,kind,retry_of_id,attempt,status,target_snapshot,payload_json,created_at)
        VALUES(?,?,?,?,'ALERT',NULL,1,'PENDING',?,?,?)`)
        .run(id, organizationId, channel.id, subscription.user_id, channelSnapshotTarget(channel), JSON.stringify({ event, subject, text, resourceType: subscriptionField, resourceId }), timestamp)
      queued += inserted.changes
    }
  }
  return { queued }
}

export function queueRecoveryAlertDeliveries(db, restoreId, options = {}) {
  const restore = db.prepare('SELECT r.*,t.name AS task_name FROM restore_jobs r JOIN backup_tasks t ON t.id=r.task_id WHERE r.id=?').get(restoreId)
  if (!restore) return { queued: 0 }
  return queueScopedEvent(db, {
    organizationId: restore.organization_id, nodeIds: [restore.node_id], subscriptionField: 'recovery',
    event: 'recovery.restore.alert', resourceId: restore.id, dedupePrefix: `recovery-alert-${restore.id}`,
    subject: `恢复状态：${restore.task_name} · ${restore.status}`,
    text: `恢复 ${restore.id} 当前状态为 ${restore.status}。独立暂存，不覆盖生产目录。`, options,
  })
}

export function queueStorageAlertDeliveries(db, accountId, { status, message, options = {} } = {}) {
  const account = db.prepare('SELECT * FROM storage_accounts WHERE id=?').get(accountId)
  if (!account) return { queued: 0 }
  const nodeIds = db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=?').all(account.id).map(row => row.node_id)
  return queueScopedEvent(db, {
    organizationId: account.organization_id, nodeIds, subscriptionField: 'storage',
    event: 'storage.account.alert', resourceId: account.id, dedupePrefix: `storage-alert-${account.id}-${status}`,
    subject: `存储账号状态：${account.name} · ${status}`,
    text: message || `存储账号 ${account.name} 当前状态为 ${status}。`, options,
  })
}

export async function processNotificationOutbox(db, options = {}) {
  const cutoff = new Date(Date.parse(timestamp(options)) - 60_000).toISOString()
  db.prepare(`UPDATE notification_deliveries SET status='FAILED',error_code='DELIVERY_UNKNOWN',
    error_message='投递执行中断，外部结果未知，需人工核查后重试',finished_at=?
    WHERE kind='ALERT' AND status='SENDING' AND started_at<?`).run(nowIso(), cutoff)
  const rows = db.prepare("SELECT * FROM notification_deliveries WHERE kind='ALERT' AND status='PENDING' ORDER BY created_at LIMIT 20").all()
  const results = []
  for (const row of rows) {
    const user = db.prepare('SELECT id,role,organization_id AS organizationId FROM users WHERE id=? AND status=\'active\'').get(row.actor_user_id)
    if (!user) {
      db.prepare("UPDATE notification_deliveries SET status='FAILED',error_code='DELIVERY_OWNER_NOT_FOUND',error_message='订阅用户不存在或已停用',finished_at=? WHERE id=?")
        .run(nowIso(), row.id)
      results.push({ id: row.id, status: 'FAILED', code: 'DELIVERY_OWNER_NOT_FOUND' })
      continue
    }
    const channel = db.prepare('SELECT * FROM notification_channels WHERE id=? AND organization_id=?').get(row.channel_id, row.organization_id)
    if (!channel || channel.deleted_at) {
      db.prepare("UPDATE notification_deliveries SET status='FAILED',error_code='CHANNEL_NOT_FOUND',error_message='通知渠道不存在或已删除',finished_at=? WHERE id=?")
        .run(nowIso(), row.id)
      results.push({ id: row.id, status: 'FAILED', code: 'CHANNEL_NOT_FOUND' })
      continue
    }
    if (!channelOwnedBy(channel, user)) {
      db.prepare("UPDATE notification_deliveries SET status='FAILED',error_code='CHANNEL_OWNER_REVOKED',error_message='渠道归属已变更，发送中止',finished_at=? WHERE id=?")
        .run(nowIso(), row.id)
      results.push({ id: row.id, status: 'FAILED', code: 'CHANNEL_OWNER_REVOKED' })
      continue
    }
    const leaseAt = timestamp(options)
    const staleAt = new Date(Date.parse(leaseAt) - 60_000).toISOString()
    const claimed = db.prepare(`UPDATE notification_deliveries SET status='SENDING',started_at=?
      WHERE id=? AND status='PENDING' AND (started_at IS NULL OR started_at=created_at OR started_at<?)`)
      .run(leaseAt, row.id, staleAt)
    if (!claimed.changes) continue
    const payload = JSON.parse(row.payload_json)
    const resource = payload.runId ? db.prepare('SELECT node_id,status FROM backup_runs WHERE id=?').get(payload.runId) : null
    const subscription = db.prepare('SELECT * FROM notification_subscriptions WHERE user_id=?').get(user.id)
    let scopeAllowed = true
    let statusAllowed = true
    if (payload.runId) {
      scopeAllowed = Boolean(resource && canAccessNode(db, { user }, resource.node_id))
      statusAllowed = resource.status === 'FAILED' ? subscription?.failure : resource.status === 'UNKNOWN' ? subscription?.unknown : subscription?.success
    } else if (payload.resourceType === 'recovery') {
      const restore = db.prepare('SELECT node_id FROM restore_jobs WHERE id=?').get(payload.resourceId)
      scopeAllowed = Boolean(restore && canAccessNode(db, { user }, restore.node_id))
      statusAllowed = Boolean(subscription?.recovery)
    } else if (payload.resourceType === 'storage') {
      const nodeIds = db.prepare('SELECT node_id FROM storage_account_nodes WHERE account_id=?').all(payload.resourceId).map(item => item.node_id)
      scopeAllowed = user.role === 'admin' || nodeIds.some(nodeId => canAccessNode(db, { user }, nodeId))
      statusAllowed = Boolean(subscription?.storage)
    }
    if (!scopeAllowed) {
      db.prepare("UPDATE notification_deliveries SET status='FAILED',error_code='DELIVERY_SCOPE_REVOKED',error_message='发送前节点授权已失效',finished_at=? WHERE id=?")
        .run(nowIso(), row.id)
      results.push({ id: row.id, status: 'FAILED', code: 'DELIVERY_SCOPE_REVOKED' })
      continue
    }
    if (!subscription || !statusAllowed || quietNow(subscription, new Date(timestamp(options)), options.timeZone)) {
      db.prepare("UPDATE notification_deliveries SET status='FAILED',error_code='DELIVERY_SUPPRESSED',error_message='发送前订阅已关闭或处于免打扰时段',finished_at=? WHERE id=?")
        .run(nowIso(), row.id)
      results.push({ id: row.id, status: 'FAILED', code: 'DELIVERY_SUPPRESSED' })
      continue
    }
    try {
      const result = await runDelivery(db, { user }, channel, {
        kind: 'ALERT', attempt: row.attempt, target: channel.target, payload, existingId: row.id,
      }, `alert-${row.id}`, options)
      results.push({ id: row.id, ...result })
    } catch (error) {
      results.push({ id: row.id, status: 'FAILED', code: error.code || 'DELIVERY_FAILED' })
    }
  }
  return { processed: results.length, results }
}

function scopedChannel(db, auth, id) {
  const channel = db.prepare('SELECT * FROM notification_channels WHERE id=? AND organization_id=? AND deleted_at IS NULL')
    .get(id, auth.user.organizationId)
  if (!channel) throw new ApiError(404, 'CHANNEL_NOT_FOUND', '通知渠道不存在或不在授权范围')
  // 普通用户只能维护自己的渠道；管理员渠道（无归属）与组织内全部渠道仅管理员可维护。
  if (auth.user.role !== 'admin' && channel.owner_user_id !== auth.user.id) {
    throw new ApiError(404, 'CHANNEL_NOT_FOUND', '通知渠道不存在或不在授权范围')
  }
  return channel
}

function channelOwnedBy(channel, user) {
  if (channel.owner_user_id === user.id) return true
  return channel.owner_user_id === null && user.role === 'admin'
}

function persistedChannelConfig(channelId, type, config) {
  // webhook/email 渠道不含密钥，保持明文 JSON 以便迁移前旧数据可读；
  // 其余渠道的 config 必含密钥字段，一律 AES-256-GCM 密封后落库。
  if (type === 'webhook' || type === 'email') return JSON.stringify(config)
  return sealChannelConfig(channelId, config)
}

export function createNotificationChannel(db, auth, body, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  const input = validateChannelBody(body, null, options)
  const id = randomUUID()
  const createdAt = timestamp(options)
  // 普通用户创建个人渠道；管理员创建组织级管理员渠道（无归属），两者都受组织隔离。
  const ownerUserId = auth.user.role === 'admin' ? null : auth.user.id
  return transaction(db, () => {
    db.prepare(`INSERT INTO notification_channels(
        id,organization_id,owner_user_id,name,type,target,enabled,config_json,deleted_at,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,NULL,?,?)`)
      .run(id, auth.user.organizationId, ownerUserId, input.name, input.type, input.target,
        input.enabled ? 1 : 0, persistedChannelConfig(id, input.type, input.config), createdAt, createdAt)
    audit(db, auth, '创建通知渠道', id, requestId, '成功', { type: input.type, name: input.name, managedByAdmin: ownerUserId === null })
    return { channel: channelDto(scopedChannel(db, auth, id)) }
  })
}

export function updateNotificationChannel(db, auth, channelId, body, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  return transaction(db, () => {
    const existing = scopedChannel(db, auth, channelId)
    const input = validateChannelBody(body, existing, options)
    const updatedAt = timestamp(options)
    db.prepare(`UPDATE notification_channels SET name=?,type=?,target=?,enabled=?,config_json=?,updated_at=?
      WHERE id=? AND organization_id=? AND deleted_at IS NULL`)
      .run(input.name, input.type, input.target, input.enabled ? 1 : 0,
        persistedChannelConfig(channelId, input.type, input.config), updatedAt, channelId, auth.user.organizationId)
    audit(db, auth, '更新通知渠道', channelId, requestId, '成功', { type: input.type, name: input.name })
    return { channel: channelDto(scopedChannel(db, auth, channelId)) }
  })
}

export function deleteNotificationChannel(db, auth, channelId, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  return transaction(db, () => {
    scopedChannel(db, auth, channelId)
    const updatedAt = timestamp(options)
    // 软删除保留历史投递记录；渠道立即从列表与投递队列消失。
    db.prepare(`UPDATE notification_channels SET deleted_at=?,enabled=0,updated_at=?
      WHERE id=? AND organization_id=? AND deleted_at IS NULL`)
      .run(updatedAt, updatedAt, channelId, auth.user.organizationId)
    audit(db, auth, '删除通知渠道', channelId, requestId, '成功')
    return { deleted: true, id: channelId }
  })
}

export async function testNotificationChannel(db, auth, channelId, body, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  const channel = scopedChannel(db, auth, channelId)
  const payload = {
    event: 'notification.channel.test',
    subject: 'L2 云备份渠道测试',
    text: typeof body?.message === 'string' && body.message.trim()
      ? body.message.trim().slice(0, 1000) : '这是一次真实通知渠道测试。',
    channelId: channel.id,
    requestedBy: auth.user.id,
    requestedAt: timestamp(options),
  }
  return runDelivery(db, auth, channel, { kind: 'TEST', target: channelSnapshotTarget(channel), payload }, requestId, options)
}

export async function retryNotificationDelivery(db, auth, deliveryId, requestId, options = {}) {
  ensureUserAlertsSchema(db)
  requireWrite(auth)
  const original = scopedDelivery(db, auth, deliveryId)
  if (original.status !== 'FAILED') {
    throw new ApiError(409, 'DELIVERY_NOT_RETRYABLE', '只有已失败的投递可以重试')
  }
  const channel = scopedChannel(db, auth, original.channel_id)
  return runDelivery(db, auth, channel, {
    kind: 'RETRY', retryOfId: original.id, attempt: original.attempt + 1,
    target: original.target_snapshot, payload: JSON.parse(original.payload_json),
  }, requestId, options)
}
