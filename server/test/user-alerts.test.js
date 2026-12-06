import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { once } from 'node:events'
import { openDatabase, closeDatabase } from '../src/db.js'
import { safeChannelConfigForTest } from '../src/services/user-alerts.js'
import {
  buildUserAlerts,
  configureNotificationVault,
  createNotificationChannel,
  deleteNotificationChannel,
  ensureUserAlertsSchema,
  getNotificationSubscriptions,
  listNotificationChannels,
  listNotificationDeliveries,
  processNotificationOutbox,
  queueRunAlertDeliveries,
  queueRecoveryAlertDeliveries,
  queueStorageAlertDeliveries,
  retryNotificationDelivery,
  saveNotificationSubscriptions,
  silenceAlert,
  testNotificationChannel,
  unsilenceAlert,
  updateNotificationChannel,
} from '../src/services/user-alerts.js'

const NOW = '2026-01-02T03:04:05.000Z'
const clock = { now: () => NOW }

function auth(id, organizationId, role = 'user') {
  return { user: { id, organizationId, role, name: id, email: `${id}@example.test` } }
}

function fixture() {
  const db = openDatabase(':memory:')
  ensureUserAlertsSchema(db)
  ensureUserAlertsSchema(db)
  configureNotificationVault('a'.repeat(64))
  for (const id of ['org-a', 'org-b']) {
    db.prepare('INSERT INTO organizations(id,name,created_at) VALUES(?,?,?)').run(id, id, NOW)
  }
  for (const [id, organizationId, role] of [
    ['admin-a', 'org-a', 'admin'], ['user-a', 'org-a', 'user'],
    ['other-a', 'org-a', 'user'], ['disabled-a', 'org-a', 'user'],
    ['admin-b', 'org-b', 'admin'],
  ]) {
    db.prepare(`INSERT INTO users(id,organization_id,email,name,role,password_hash,totp_secret,created_at,updated_at)
      VALUES(?,?,?,?,?,'unused','unused',?,?)`).run(id, organizationId, `${id}@example.test`, id, role, NOW, NOW)
  }
  db.prepare("UPDATE users SET status='disabled' WHERE id='disabled-a'").run()
  for (const [id, organizationId, ownerId] of [
    ['node-a1', 'org-a', 'user-a'], ['node-a2', 'org-a', 'other-a'], ['node-b1', 'org-b', 'admin-b'],
  ]) {
    db.prepare('INSERT INTO nodes(id,organization_id,name,source_roots,owner_user_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)')
      .run(id, organizationId, id, '[]', ownerId, NOW, NOW)
    db.prepare("INSERT INTO storage_accounts(id,organization_id,name,provider,root,owner_user_id,created_at,updated_at) VALUES(?,?,?,'local-fs',?,?,?,?)")
      .run(`account-${id}`, organizationId, id, '/unused', ownerId, NOW, NOW)
    db.prepare(`INSERT INTO backup_tasks(id,organization_id,node_id,name,source_paths,target_account_id,schedule_json,
      verification,package,retention_json,owner_user_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'强核验','目录打包','{}',?,?,?)`)
      .run(`task-${id}`, organizationId, id, `Task ${id}`, '[]', `account-${id}`, '{}', ownerId, NOW, NOW)
    db.prepare('INSERT OR IGNORE INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run(`account-${id}`, id)
    db.prepare(`INSERT INTO backup_runs(id,organization_id,task_id,node_id,occurrence_key,trigger_type,status,stage,
      config_version,message,created_at,finished_at,target_account_id,provider,account_snapshot_json,initiator_user_id,manual_only)
      VALUES(?,?,?,?,?,'manual',?,'终态',1,?,?,?,?,?,?,?,0)`)
      .run(`run-${id}`, organizationId, `task-${id}`, id, `occurrence-${id}`,
        id === 'node-b1' ? 'UNKNOWN' : 'FAILED', `Failure ${id}`, NOW, NOW, `account-${id}`, 'local-fs',
        JSON.stringify({ profile: null, rootRef: '/unused', authGeneration: 0 }), null)
  }
  return {
    db,
    admin: auth('admin-a', 'org-a', 'admin'),
    user: auth('user-a', 'org-a'),
    other: auth('other-a', 'org-a'),
    outsider: auth('admin-b', 'org-b', 'admin'),
    close() { closeDatabase(db) },
  }
}

function addChannel(db, id, organizationId, type, target, enabled = 1, ownerUserId = null, configJson = '{}') {
  db.prepare(`INSERT INTO notification_channels(id,organization_id,owner_user_id,name,type,target,enabled,config_json,deleted_at,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,NULL,?,?)`).run(id, organizationId, ownerUserId, id, type, target, enabled, configJson, NOW, NOW)
}

async function rejection(promise) {
  try {
    await promise
  } catch (error) {
    return error
  }
  assert.fail('预期 Promise 被拒绝')
}

test('告警按组织与资源归属授权，静默持久化且解除恢复原状态', () => {
  const context = fixture()
  const { db, user, other, admin, outsider } = context
  try {
    assert.deepEqual(buildUserAlerts(db, user).map(item => item.id), ['alert-run-node-a1'])
    assert.deepEqual(buildUserAlerts(db, other).map(item => item.id), ['alert-run-node-a2'])
    assert.equal(buildUserAlerts(db, admin).length, 2, '管理员可见组织内全部失败/未知运行')
    assert.throws(() => silenceAlert(db, user, 'alert-run-node-a2', { durationHours: 1, reason: '越权节点测试' }, 'req-denied', clock),
      error => error.code === 'RUN_NOT_FOUND')
    assert.throws(() => silenceAlert(db, outsider, 'alert-run-node-a1', { durationHours: 1, reason: '跨组织越权测试' }, 'req-org', clock),
      error => error.code === 'RUN_NOT_FOUND')

    const silenced = silenceAlert(db, user, 'alert-run-node-a1',
      { durationHours: 4, reason: '计划维护窗口，由值班人员跟进' }, 'req-silence', clock).alert
    assert.equal(silenced.status, '已静默')
    assert.equal(silenced.statusBeforeSilence, '未处理')
    assert.equal(silenced.silencedUntil, '2026-01-02T07:04:05.000Z')
    const stored = db.prepare('SELECT * FROM user_alert_states WHERE alert_id=?').get('alert-run-node-a1')
    assert.equal(stored.run_id, 'run-node-a1')
    assert.equal(stored.silenced_by, 'user-a')
    assert.equal(stored.silence_reason, '计划维护窗口，由值班人员跟进')
    assert.equal(buildUserAlerts(db, admin, { now: NOW }).find(item => item.id === silenced.id)?.status, '已静默')
    assert.equal(buildUserAlerts(db, admin, { now: '2026-01-02T08:00:00.000Z' }).find(item => item.id === silenced.id)?.status, '未处理')

    const restored = unsilenceAlert(db, user, 'alert-run-node-a1', 'req-restore', {
      now: () => '2026-01-02T04:00:00.000Z',
    }).alert
    assert.equal(restored.status, '未处理')
    assert.equal(restored.silencedUntil, '')
    assert.equal(restored.silenceReason, '')

    db.prepare("UPDATE user_alert_states SET status='跟进中' WHERE alert_id='alert-run-node-a1'").run()
    silenceAlert(db, user, 'alert-run-node-a1',
      { durationHours: 1, reason: '再次静默以验证原状态恢复' }, 'req-silence-2', clock)
    const restoredOriginal = unsilenceAlert(db, user, 'alert-run-node-a1', 'req-restore-2', {
      now: () => '2026-01-02T03:30:00.000Z',
    }).alert
    assert.equal(restoredOriginal.status, '跟进中')
  } finally {
    context.close()
  }
})

test('订阅与免打扰按用户真实保存，组织与其他用户互不影响', () => {
  const context = fixture()
  const { db, user, other, outsider, admin } = context
  try {
    const saved = saveNotificationSubscriptions(db, user, {
      success: true, failure: true, unknown: false, storage: true, recovery: false,
      quietStart: '23:30', quietEnd: '06:30',
    }, 'req-subscription', clock)
    assert.deepEqual(saved, {
      success: true, failure: true, unknown: false, storage: true, recovery: false,
      quietStart: '23:30', quietEnd: '06:30',
    })
    assert.deepEqual(getNotificationSubscriptions(db, user), saved)
    assert.equal(getNotificationSubscriptions(db, other).success, false)
    assert.equal(getNotificationSubscriptions(db, outsider).quietStart, '22:00')
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM notification_subscriptions').get().count, 1)
    assert.throws(() => saveNotificationSubscriptions(db, user, {
      ...saved, quietEnd: '23:30',
    }, 'req-invalid-quiet', clock), error => error.code === 'QUIET_HOURS_INVALID')
    // 管理员与普通用户都可以保存自己的订阅；两类账号之外的角色不存在。
    assert.equal(saveNotificationSubscriptions(db, admin, {
      success: false, failure: false, unknown: false, storage: false, recovery: false,
      quietStart: '22:00', quietEnd: '08:00',
    }, 'req-admin-subscription', clock).failure, false)
  } finally {
    context.close()
  }
})

test('渠道 CRUD 个人归属生效：普通用户只见自己的渠道，管理员渠道不进入普通用户投递', () => {
  const context = fixture()
  const { db, user, other, admin } = context
  try {
    // user-a 创建自己的 OneBot 渠道。
    const created = createNotificationChannel(db, user, {
      name: '我的 QQ', type: 'onebot_qq',
      config: { host: '127.0.0.1', port: '3000', userTargets: '10001', groupTargets: '424242', accessToken: 'tok' },
    }, 'req-create', { ...clock, onebotAllowlist: ['onebot://127.0.0.1:3000', 'onebot://127.0.0.1:5700'] }).channel
    assert.equal(created.type, 'onebot_qq')
    assert.equal(created.typeLabel, 'OneBot QQ')
    assert.equal(created.ownerUserId, 'user-a')
    assert.equal(created.managedByAdmin, false)
    assert.ok(created.target.includes('127.0.0.1'), '列表目标显示主机而不是密钥')
    assert.ok(!created.target.includes('tok'), '令牌不得出现在列表目标里')
    assert.ok(!JSON.stringify(created).includes('accessToken'), '配置密钥不回传')
    // 管理员创建企业微信应用渠道（无归属）。
    const adminChannel = createNotificationChannel(db, admin, {
      name: '值班企业微信', type: 'wechat_work_app',
      config: { corpid: 'ww1234567890abcdef', corpsecret: 'corp-secret-value-123456', agentid: '1000002', touser: 'ops|backup' },
    }, 'req-create-admin', clock).channel
    assert.equal(adminChannel.managedByAdmin, true)
    assert.equal(adminChannel.ownerUserId, null)

    // 普通用户列表只见自己渠道；管理员可见全部。
    const userList = listNotificationChannels(db, user).items
    assert.deepEqual(userList.map(item => item.id), [created.id])
    const adminList = listNotificationChannels(db, admin).items
    assert.equal(adminList.length, 2)
    // 越权访问与修改一律 404。
    assert.throws(() => updateNotificationChannel(db, other, created.id, { name: '抢占' }, 'req-hijack', clock),
      error => error.code === 'CHANNEL_NOT_FOUND')
    assert.throws(() => deleteNotificationChannel(db, other, created.id, 'req-hijack-del', clock),
      error => error.code === 'CHANNEL_NOT_FOUND')
    assert.throws(() => updateNotificationChannel(db, user, adminChannel.id, { name: '抢占管理员渠道' }, 'req-hijack-2', clock),
      error => error.code === 'CHANNEL_NOT_FOUND')

    // 编辑：改名、启停、密钥留空保持原值。
    const updated = updateNotificationChannel(db, user, created.id, {
      name: '我的 QQ 改', enabled: false, config: { host: '127.0.0.1', port: 5700, userTargets: '10001|20002', accessToken: '' },
    }, 'req-update', { ...clock, onebotAllowlist: ['onebot://127.0.0.1:3000', 'onebot://127.0.0.1:5700'] }).channel
    assert.equal(updated.name, '我的 QQ 改')
    assert.equal(updated.enabled, false)
    const storedRaw = db.prepare('SELECT config_json FROM notification_channels WHERE id=?').get(created.id).config_json
    assert.ok(storedRaw.startsWith('v1.'), '含密钥渠道配置落库为 AES-256-GCM 密文')
    assert.ok(!storedRaw.includes('tok'), '密文不含原始密钥明文')
    // 透过服务层读取：密钥留空保持原值，其余字段已更新。
    const storedChannel = db.prepare('SELECT * FROM notification_channels WHERE id=?').get(created.id)
    const storedConfig = safeChannelConfigForTest(storedChannel)
    assert.equal(storedConfig.accessToken, 'tok', '编辑时密钥留空表示保持原值')
    assert.equal(storedConfig.port, 5700)
    assert.equal(storedConfig.userTargets, '10001|20002')

    // 类型不可变；非法类型/字段被拒绝。
    assert.throws(() => updateNotificationChannel(db, user, created.id, { type: 'email' }, 'req-type', clock),
      error => error.code === 'CHANNEL_TYPE_IMMUTABLE')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'wechat', config: {} }, 'req-bad-type', clock),
      error => error.code === 'CHANNEL_TYPE_INVALID')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'pushplus', config: { token: 't', extra: 1 } }, 'req-extra', clock),
      error => error.code === 'CHANNEL_CONFIG_INVALID')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'onebot_qq', config: { host: 'h', userTargets: '10001' }, enabled: 'yes' }, 'req-bad-enabled', clock),
      error => error.code === 'CHANNEL_ENABLED_INVALID')
    // webhook 与 email 校验。
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'webhook', target: 'ftp://example.test/hook' }, 'req-bad-webhook', clock),
      error => error.code === 'CHANNEL_TARGET_INVALID')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'webhook', target: 'https://user:pass@example.test/hook' }, 'req-cred-webhook', clock),
      error => error.code === 'CHANNEL_TARGET_INVALID')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'email', target: 'not-an-email' }, 'req-bad-email', clock),
      error => error.code === 'CHANNEL_TARGET_INVALID')

    // 软删除：列表立即消失，重复删除 404。
    const deleted = deleteNotificationChannel(db, user, created.id, 'req-delete', clock)
    assert.equal(deleted.deleted, true)
    assert.equal(listNotificationChannels(db, user).items.length, 0)
    assert.throws(() => deleteNotificationChannel(db, user, created.id, 'req-delete-2', clock),
      error => error.code === 'CHANNEL_NOT_FOUND')
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM notification_channels WHERE id=?').get(created.id).count, 1, '软删除保留行以维系历史投递记录')
    assert.equal(listNotificationChannels(db, admin).items.some(item => item.id === created.id), false)
  } finally {
    context.close()
  }
})

test('邮件渠道创建复用控制面 SMTP 且不回传收件人以外凭据', () => {
  const context = fixture()
  const { db, user } = context
  try {
    const mail = createNotificationChannel(db, user, { name: '我的邮箱', type: 'email', target: 'alerts@example.test' }, 'req-mail', clock).channel
    assert.equal(mail.typeLabel, '邮件')
    assert.equal(mail.target, 'a***@example.test')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'email', config: { to: 'a@example.test', password: 'x' } }, 'req-mail-extra', clock),
      error => error.code === 'CHANNEL_CONFIG_INVALID')
    assert.throws(() => createNotificationChannel(db, user, { name: 'x', type: 'email' }, 'req-mail-missing', clock),
      error => error.code === 'CHANNEL_TARGET_INVALID')
  } finally {
    context.close()
  }
})

test('Webhook 通过本地 HTTP 服务器真实投递，失败重试产生独立持久记录', async () => {
  const context = fixture()
  const requests = []
  let flakyRequests = 0
  const receiver = http.createServer((req, res) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      requests.push({ url: req.url, body, headers: req.headers })
      if (req.url === '/flaky') {
        flakyRequests += 1
        res.writeHead(flakyRequests === 1 ? 503 : 200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ attempt: flakyRequests }))
      } else if (req.url === '/redirect') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data' })
        res.end('redirect')
      } else if (req.url === '/large') {
        res.writeHead(200, { 'content-length': '2048' })
        res.end('x'.repeat(2048))
      } else if (req.url === '/slow') {
        setTimeout(() => { res.writeHead(200); res.end('late') }, 100)
      } else {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{"received":true}')
      }
    })
  })
  receiver.listen(0, '127.0.0.1')
  await once(receiver, 'listening')
  const port = receiver.address().port
  const base = `http://127.0.0.1:${port}`
  const options = {
    ...clock, allowLocalHttp: true, webhookAllowlist: [base], timeoutMs: 1000, responseMaxBytes: 1024,
  }
  try {
    const { db, user, other } = context
    for (const [id, path] of [['hook-ok', '/ok'], ['hook-flaky', '/flaky'], ['hook-redirect', '/redirect'],
      ['hook-large', '/large'], ['hook-slow', '/slow']]) addChannel(db, id, 'org-a', 'webhook', `${base}${path}`, 1, 'user-a')
    addChannel(db, 'hook-admin', 'org-a', 'webhook', `${base}/ok`, 1, null)
    addChannel(db, 'hook-org-b', 'org-b', 'webhook', `${base}/ok`, 1, 'admin-b')

    const success = await testNotificationChannel(db, user, 'hook-ok', {}, 'req-hook-ok', options)
    assert.equal(success.delivery.status, '已成功')
    assert.equal(success.delivery.statusCode, 'SUCCEEDED')
    assert.equal(success.delivery.responseStatus, 200)
    assert.equal(success.delivery.responseExcerpt, '{"received":true}')
    assert.equal(requests.length, 1)
    assert.equal(JSON.parse(requests[0].body).event, 'notification.channel.test')
    assert.equal(JSON.parse(requests[0].body).requestedBy, 'user-a')
    assert.equal(requests[0].headers['content-type'], 'application/json')
    assert.equal(db.prepare("SELECT status FROM notification_deliveries WHERE id=?").get(success.delivery.id).status, 'SUCCEEDED')

    const failed = await rejection(testNotificationChannel(db, user, 'hook-flaky', {}, 'req-hook-flaky', options))
    assert.equal(failed.code, 'WEBHOOK_HTTP_ERROR')
    assert.equal(failed.details.delivery.status, '已失败')
    assert.equal(failed.details.delivery.responseStatus, 503)
    const retried = await retryNotificationDelivery(db, user, failed.details.delivery.id, 'req-hook-retry', options)
    assert.equal(retried.delivery.status, '已成功')
    assert.equal(retried.delivery.kind, 'RETRY')
    assert.equal(retried.delivery.attempt, 2)
    assert.equal(retried.delivery.retryOfId, failed.details.delivery.id)
    assert.equal(flakyRequests, 2)
    assert.equal(db.prepare("SELECT status FROM notification_deliveries WHERE id=?").get(failed.details.delivery.id).status, 'FAILED')
    await assert.rejects(retryNotificationDelivery(db, other, failed.details.delivery.id, 'req-other-retry', options),
      error => error.code === 'DELIVERY_NOT_FOUND')
    await assert.rejects(retryNotificationDelivery(db, user, success.delivery.id, 'req-success-retry', options),
      error => error.code === 'DELIVERY_NOT_RETRYABLE')

    const redirected = await rejection(testNotificationChannel(db, user, 'hook-redirect', {}, 'req-redirect', options))
    assert.equal(redirected.code, 'WEBHOOK_REDIRECT_BLOCKED')
    const oversized = await rejection(testNotificationChannel(db, user, 'hook-large', {}, 'req-large', options))
    assert.equal(oversized.code, 'WEBHOOK_RESPONSE_TOO_LARGE')
    const timedOut = await rejection(testNotificationChannel(db, user, 'hook-slow', {}, 'req-slow', { ...options, timeoutMs: 20 }))
    assert.equal(timedOut.code, 'WEBHOOK_TIMEOUT')

    const channels = listNotificationChannels(db, user)
    assert.equal(channels.items.some(item => item.id === 'hook-org-b'), false)
    assert.equal(channels.items.some(item => item.id === 'hook-admin'), false, '管理员渠道不出现在普通用户列表')
    assert.equal(channels.items.find(item => item.id === 'hook-ok').target, `http://127.0.0.1:${port}/…`)
    assert.equal(channels.items.find(item => item.id === 'hook-ok').lastDeliveryStatus, '已成功')
    const ownDeliveries = listNotificationDeliveries(db, user).items
    assert.equal(ownDeliveries.length, 6)
    assert.equal(ownDeliveries.some(item => item.statusCode === 'PENDING'), false)
    assert.equal('target_snapshot' in ownDeliveries[0], false)
    assert.equal('payload_json' in ownDeliveries[0], false)
    await assert.rejects(testNotificationChannel(db, user, 'hook-org-b', {}, 'req-cross-channel', options),
      error => error.code === 'CHANNEL_NOT_FOUND')
    await assert.rejects(testNotificationChannel(db, user, 'hook-admin', {}, 'req-admin-channel', options),
      error => error.code === 'CHANNEL_NOT_FOUND', '普通用户不能测试管理员渠道')
  } finally {
    await new Promise(resolve => receiver.close(resolve))
    context.close()
  }
})

test('订阅事件真实投递、去重、免打扰和资源归属均生效', async () => {
  const context = fixture()
  const requests = []
  const receiver = http.createServer((req, res) => {
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
      requests.push(Buffer.concat(chunks).toString('utf8'))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"accepted":true}')
    })
  })
  receiver.listen(0, '127.0.0.1')
  await once(receiver, 'listening')
  const base = `http://127.0.0.1:${receiver.address().port}`
  try {
    const { db, user, other, admin } = context
    addChannel(db, 'hook-user', 'org-a', 'webhook', `${base}/alert`, 1, 'user-a')
    addChannel(db, 'hook-admin', 'org-a', 'webhook', `${base}/admin-alert`, 1, null)
    saveNotificationSubscriptions(db, user, {
      success: false, failure: true, unknown: true, storage: false, recovery: false,
      quietStart: '22:00', quietEnd: '08:00',
    }, 'req-alert-sub', clock)
    saveNotificationSubscriptions(db, admin, {
      success: false, failure: true, unknown: true, storage: false, recovery: false,
      quietStart: '22:00', quietEnd: '08:00',
    }, 'req-alert-admin', clock)
    const options = { ...clock, allowLocalHttp: true, webhookAllowlist: [base], timeoutMs: 1000 }
    // user-a 只投给自己的渠道；admin 订阅也只投给管理员渠道，互不串扰。
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', options).queued, 2)
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', options).queued, 0, '同一运行/用户/渠道不得重复入队')
    const result = await processNotificationOutbox(db, options)
    assert.equal(result.processed, 2)
    assert.ok(result.results.every(item => item.delivery.status === '已成功'))
    assert.ok(result.results.every(item => item.delivery.kind === 'ALERT'))
    assert.equal(requests.length, 2)
    const payloads = requests.map(entry => JSON.parse(entry))
    assert.ok(payloads.every(payload => payload.event === 'backup.run.alert'))
    assert.ok(payloads.some(payload => payload.runId === 'run-node-a1'))
    const deliveries = listNotificationDeliveries(db, user).items
    assert.equal(deliveries.length, 1)
    assert.equal(deliveries[0].status, '已成功')
    // other-a 的订阅不会给任何渠道入队（无个人渠道，管理员渠道不属于他）；
    // 管理员渠道仍按 admin 订阅对管理员可见节点投递，这是管理员渠道的语义。
    saveNotificationSubscriptions(db, other, {
      success: false, failure: true, unknown: true, storage: false, recovery: false,
      quietStart: '22:00', quietEnd: '08:00',
    }, 'req-alert-other', clock)
    const beforeAdminRequests = requests.length
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a2', options).queued, 1, '仅管理员渠道为 admin 订阅入队；other-a 无归属渠道')
    const adminResult = await processNotificationOutbox(db, options)
    assert.equal(adminResult.processed, 1)
    const adminDeliveries = listNotificationDeliveries(db, admin).items
    assert.ok(adminDeliveries.some(item => item.status === '已成功'), '管理员渠道完成投递')
    const otherDeliveries = listNotificationDeliveries(db, other).items
    assert.equal(otherDeliveries.length, 0, 'other-a 无渠道，订阅不产生任何投递记录')
    assert.equal(requests.length - beforeAdminRequests, 1, 'other-a 不触发任何外发')

    saveNotificationSubscriptions(db, user, {
      success: false, failure: true, unknown: true, storage: false, recovery: false,
      quietStart: '00:00', quietEnd: '23:59',
    }, 'req-alert-quiet', clock)
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', options).queued, 0, '免打扰窗口不得创建新投递')
    assert.equal(requests.length, 3, '免打扰后外发总数保持处理完毕的三次投递')
    // 删除渠道后新告警不入队该渠道。
    deleteNotificationChannel(db, user, 'hook-user', 'req-del-queue', clock)
    saveNotificationSubscriptions(db, user, {
      success: false, failure: true, unknown: true, storage: false, recovery: false,
      quietStart: '22:00', quietEnd: '08:00',
    }, 'req-alert-resub', clock)
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', options).queued, 0, '已删除渠道不入队')
  } finally {
    receiver.close()
    context.close()
  }
})

test('订阅按run.status精确匹配，成功正文不误报失败', () => {
  const context = fixture()
  try {
    const { db, user } = context
    addChannel(db, 'hook-success', 'org-a', 'webhook', 'https://example.test/hook', 1, 'user-a')
    saveNotificationSubscriptions(db, user, { success: false, failure: false, unknown: true, storage: false, recovery: false, quietStart: '22:00', quietEnd: '08:00' }, 'req-cross-1', clock)
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', clock).queued, 0, 'unknown-only 不应收到 FAILED')
    saveNotificationSubscriptions(db, user, { success: false, failure: true, unknown: false, storage: false, recovery: false, quietStart: '22:00', quietEnd: '08:00' }, 'req-cross-2', clock)
    assert.equal(queueRunAlertDeliveries(db, 'run-node-b1', clock).queued, 0, 'failure-only 不应收到 UNKNOWN（跨组织）')
    saveNotificationSubscriptions(db, user, { success: true, failure: false, unknown: false, storage: false, recovery: false, quietStart: '22:00', quietEnd: '08:00' }, 'req-cross-3', clock)
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', clock).queued, 0, 'success-only 不应收到 FAILED')
    db.prepare("UPDATE backup_runs SET status='SUCCEEDED' WHERE id='run-node-a1'").run()
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', clock).queued, 1)
    const payload = db.prepare("SELECT payload_json FROM notification_deliveries WHERE id LIKE 'alert-run-node-a1-%'").get().payload_json
    assert.ok(payload.includes('成功'))
    assert.ok(!payload.includes('失败'))
  } finally { context.close() }
})

test('入队后撤权和崩溃SENDING均不自动外发', async () => {
  const context = fixture()
  const requests = []
  const receiver = http.createServer((req, res) => { requests.push(1); res.end('ok') })
  receiver.listen(0, '127.0.0.1')
  await once(receiver, 'listening')
  const base = `http://127.0.0.1:${receiver.address().port}`
  try {
    const { db, user } = context
    addChannel(db, 'hook-scope', 'org-a', 'webhook', `${base}/scope`, 1, 'user-a')
    saveNotificationSubscriptions(db, user, { success: false, failure: true, unknown: true, storage: false, recovery: false, quietStart: '22:00', quietEnd: '08:00' }, 'req-revoke', clock)
    const options = { ...clock, allowLocalHttp: true, webhookAllowlist: [base] }
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', options).queued, 1)
    db.prepare("UPDATE nodes SET owner_user_id='other-a' WHERE id='node-a1'").run()
    const revoked = await processNotificationOutbox(db, options)
    assert.equal(revoked.results[0].code, 'DELIVERY_SCOPE_REVOKED')
    assert.equal(requests.length, 0)

    db.prepare("UPDATE nodes SET owner_user_id='user-a' WHERE id='node-a1'").run()
    assert.equal(queueRunAlertDeliveries(db, 'run-node-a1', options).queued, 0)
    db.prepare("UPDATE notification_deliveries SET status='SENDING',started_at='2020-01-01T00:00:00.000Z' WHERE kind='ALERT'").run()
    const stale = await processNotificationOutbox(db, options)
    assert.equal(stale.processed, 0)
    assert.equal(requests.length, 0)
    assert.equal(db.prepare("SELECT error_code FROM notification_deliveries WHERE kind='ALERT'").get().error_code, 'DELIVERY_UNKNOWN')
  } finally {
    receiver.close()
    context.close()
  }
})

test('恢复与存储事件入队后撤权均不发送', async () => {
  const context = fixture()
  const requests = []
  const receiver = http.createServer((req, res) => { requests.push(1); res.end('ok') })
  receiver.listen(0, '127.0.0.1')
  await once(receiver, 'listening')
  const base = `http://127.0.0.1:${receiver.address().port}`
  try {
    const { db, user } = context
    addChannel(db, 'hook-resource', 'org-a', 'webhook', `${base}/resource`, 1, 'user-a')
    db.prepare(`INSERT INTO backup_sets(id,run_id,task_id,node_id,created_at,size_bytes,file_count,verification,manifest_digest,summary,target_account_id,provider,account_snapshot_json)
      VALUES('run-node-a1','run-node-a1','task-node-a1','node-a1',?,1,1,'强核验','sha256:abc','fixture','account-node-a1','local-fs',?)`).run(NOW, JSON.stringify({ profile: null, rootRef: '/unused', authGeneration: 0 }))
    db.prepare(`INSERT INTO restore_jobs(id,organization_id,version_id,task_id,node_id,target_path,operator_user_id,status,reviewed,created_at)
      VALUES('restore-a1','org-a','run-node-a1','task-node-a1','node-a1','restore/a1','user-a','待人工复核',0,?)`).run(NOW)
    saveNotificationSubscriptions(db, user, { success: false, failure: false, unknown: false, storage: true, recovery: true, quietStart: '22:00', quietEnd: '08:00' }, 'req-resource-scope', clock)
    db.prepare('INSERT OR IGNORE INTO storage_account_nodes(account_id,node_id) VALUES(?,?)').run('account-node-a1', 'node-a1')
    const recoveryQueue = queueRecoveryAlertDeliveries(db, 'restore-a1', clock)
    const storageQueue = queueStorageAlertDeliveries(db, 'account-node-a1', { status: '检查失败', options: clock })
    assert.equal(recoveryQueue.queued, 1)
    assert.equal(storageQueue.queued, 1)
    db.prepare("UPDATE nodes SET owner_user_id='other-a' WHERE id='node-a1'").run()
    const options = { ...clock, allowLocalHttp: true, webhookAllowlist: [base] }
    const result = await processNotificationOutbox(db, options)
    assert.equal(result.results.length, 2)
    assert.ok(result.results.every(item => item.code === 'DELIVERY_SCOPE_REVOKED'))
    assert.equal(requests.length, 0)
  } finally {
    receiver.close()
    context.close()
  }
})

test('SSRF、allowlist、SMTP 缺失均失败关闭且留下投递证据', async () => {
  const context = fixture()
  const { db, user } = context
  try {
    addChannel(db, 'dns-private', 'org-a', 'webhook', 'https://allowed.example/hook', 1, 'user-a')
    addChannel(db, 'direct-private', 'org-a', 'webhook', 'https://10.0.0.8/hook', 1, 'user-a')
    addChannel(db, 'metadata', 'org-a', 'webhook', 'http://169.254.169.254/latest/meta-data', 1, 'user-a')
    addChannel(db, 'local-dns-public', 'org-a', 'webhook', 'http://localhost/hook', 1, 'user-a')
    addChannel(db, 'local-no-opt', 'org-a', 'webhook', 'http://127.0.0.1/hook', 1, 'user-a')
    addChannel(db, 'mail', 'org-a', 'email', 'alerts@example.test', 1, 'user-a')
    addChannel(db, 'disabled', 'org-a', 'webhook', 'https://allowed.example/hook', 0, 'user-a')
    let fetchCalls = 0
    const options = {
      ...clock,
      webhookAllowlist: ['allowed.example', '10.0.0.8', '169.254.169.254'],
      allowLocalHttp: true,
      lookup: async () => [{ address: '10.0.0.8', family: 4 }],
      fetchImpl: async () => { fetchCalls += 1; throw new Error('不得发出请求') },
    }
    const dnsFailure = await rejection(testNotificationChannel(db, user, 'dns-private', {}, 'req-dns-private', options))
    assert.equal(dnsFailure.code, 'WEBHOOK_SSRF_BLOCKED')
    const directFailure = await rejection(testNotificationChannel(db, user, 'direct-private', {}, 'req-direct-private', options))
    assert.equal(directFailure.code, 'WEBHOOK_SSRF_BLOCKED')
    const metadataFailure = await rejection(testNotificationChannel(db, user, 'metadata', {}, 'req-metadata', options))
    assert.equal(metadataFailure.code, 'WEBHOOK_SSRF_BLOCKED')
    const publicLocalhost = await rejection(testNotificationChannel(db, user, 'local-dns-public', {}, 'req-local-public', {
      ...options, webhookAllowlist: ['localhost'], lookup: async () => [{ address: '8.8.8.8', family: 4 }],
    }))
    assert.equal(publicLocalhost.code, 'WEBHOOK_SSRF_BLOCKED')
    const httpWithoutOptIn = await rejection(testNotificationChannel(db, user, 'local-no-opt', {}, 'req-no-local-opt', {
      ...options, webhookAllowlist: ['127.0.0.1'], allowLocalHttp: false,
    }))
    assert.equal(httpWithoutOptIn.code, 'WEBHOOK_SSRF_BLOCKED')
    assert.equal(fetchCalls, 0)

    const noAllowlist = await rejection(testNotificationChannel(db, user, 'dns-private', {}, 'req-no-allowlist', {
      ...clock, webhookAllowlist: [],
    }))
    assert.equal(noAllowlist.code, 'WEBHOOK_ALLOWLIST_REQUIRED')
    const mailFailure = await rejection(testNotificationChannel(db, user, 'mail', {}, 'req-mail', clock))
    assert.equal(mailFailure.status, 503)
    assert.equal(mailFailure.code, 'CHANNEL_UNAVAILABLE')
    assert.match(mailFailure.message, /未发送邮件/)
    const disabled = await rejection(testNotificationChannel(db, user, 'disabled', {}, 'req-disabled', options))
    assert.equal(disabled.code, 'CHANNEL_DISABLED')

    const rows = db.prepare('SELECT kind,status,error_code FROM notification_deliveries ORDER BY created_at,id').all()
    assert.equal(rows.length, 8)
    assert.equal(rows.every(row => row.kind === 'TEST' && row.status === 'FAILED'), true)
    assert.deepEqual(rows.map(row => row.error_code).sort(), [
      'CHANNEL_DISABLED', 'CHANNEL_UNAVAILABLE', 'WEBHOOK_ALLOWLIST_REQUIRED',
      ...Array(5).fill('WEBHOOK_SSRF_BLOCKED'),
    ])
  } finally {
    context.close()
  }
})
