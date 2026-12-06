import { apiFetch } from './api'

/** 渠道类型：邮件、微信（企业微信/PushPlus/Server酱）、QQ（OneBot）。 */
export type ChannelType = 'email' | 'webhook' | 'wechat_work_app' | 'wechat_work_bot' | 'pushplus' | 'serverchan' | 'onebot_qq'

export interface NotificationChannel {
  id: string
  name: string
  type: ChannelType
  typeLabel?: string
  ownerUserId: string | null
  managedByAdmin: boolean
  target: string
  enabled: boolean
  status: string
  lastTest: string
  lastDeliveryStatus?: string
  lastDeliveryCode?: string
}

export interface NotificationDelivery {
  id: string
  channelId: string
  channelName: string
  kind: string
  retryOfId: string | null
  attempt: number
  /** 中文状态：待发送/发送中/已成功/已失败。 */
  status: string
  /** 机器码：PENDING/SENDING/SUCCEEDED/FAILED，仅用于分支判断。 */
  statusCode?: string
  responseStatus: number | null
  responseExcerpt: string
  errorCode: string
  /** 中文错误说明，可直接展示。 */
  errorMessage: string
  createdAt: string
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

/** 服务端渠道类型到中文标签。 */
export const channelTypeLabels: Record<string, string> = {
  email: '邮件',
  webhook: 'Webhook',
  wechat_work_app: '企业微信应用',
  wechat_work_bot: '企业微信群机器人',
  pushplus: '微信 · PushPlus',
  serverchan: '微信 · Server酱',
  onebot_qq: 'QQ · OneBot',
}

export function channelTypeLabel(type: string): string {
  return channelTypeLabels[type] || '其他渠道'
}

/** 每种渠道类型在表单中需要展示的配置字段（与后端 config 键一致）。 */
export interface ChannelFieldSpec {
  key: string
  label: string
  placeholder: string
  required: boolean
  secret?: boolean
}

export const channelTypeFields: Record<string, ChannelFieldSpec[]> = {
  email: [
    { key: 'to', label: '收件邮箱', placeholder: 'ops@example.cn', required: true },
  ],
  webhook: [],
  wechat_work_app: [
    { key: 'corpid', label: '企业 ID', placeholder: 'ww…', required: true },
    { key: 'agentid', label: '应用 AgentId', placeholder: '1000002', required: true },
    { key: 'corpsecret', label: '应用 Secret', placeholder: '仅保存到服务端，留空保持原值', required: true, secret: true },
    { key: 'touser', label: '接收人（可选）', placeholder: '留空发全员；多人用 | 分隔', required: false },
  ],
  wechat_work_bot: [
    { key: 'key', label: '群机器人 Webhook Key', placeholder: '仅保存到服务端，留空保持原值', required: true, secret: true },
  ],
  pushplus: [
    { key: 'token', label: 'PushPlus Token', placeholder: '仅保存到服务端，留空保持原值', required: true, secret: true },
    { key: 'topic', label: '群组编码（可选）', placeholder: '留空发送到个人微信', required: false },
  ],
  serverchan: [
    { key: 'sendkey', label: 'Server酱 SendKey', placeholder: 'SCT…（留空保持原值）', required: true, secret: true },
  ],
  onebot_qq: [
    { key: 'host', label: 'OneBot 服务地址', placeholder: 'http://127.0.0.1:3000', required: true },
    { key: 'port', label: '端口（可选）', placeholder: '留空使用默认', required: false },
    { key: 'accessToken', label: 'Access Token（可选）', placeholder: '仅保存到服务端，留空保持原值', required: false, secret: true },
    { key: 'userTargets', label: '接收 QQ 号', placeholder: '多个用 | 分隔', required: true },
    { key: 'groupTargets', label: '接收群号（可选）', placeholder: '多个用 | 分隔；留空不发群', required: false },
  ],
}

export function parseChannel(value: unknown): NotificationChannel {
  if (!isRecord(value) || typeof value.id !== 'string' || typeof value.name !== 'string') {
    throw new Error('通知渠道响应缺少 id 或 name。')
  }
  return {
    id: value.id,
    name: value.name,
    type: text(value.type, 'webhook') as ChannelType,
    typeLabel: text(value.typeLabel) || undefined,
    ownerUserId: text(value.ownerUserId) || null,
    managedByAdmin: value.managedByAdmin === true,
    target: text(value.target, '（已脱敏）'),
    enabled: value.enabled !== false,
    status: text(value.status, value.enabled === false ? '已停用' : '已启用'),
    lastTest: text(value.lastTest, '尚未测试'),
    lastDeliveryStatus: text(value.lastDeliveryStatus) || undefined,
    lastDeliveryCode: text(value.lastDeliveryCode) || undefined,
  }
}

export async function listChannels(): Promise<NotificationChannel[]> {
  const data = await apiFetch<{ items: unknown[] }>('/api/v1/notification-channels')
  if (!Array.isArray(data.items)) throw new Error('通知渠道响应缺少 items 数组。')
  return data.items.map(parseChannel)
}

export interface ChannelSaveBody {
  name: string
  type: string
  target?: string
  config?: Record<string, unknown>
  enabled?: boolean
}

/** Webhook 渠道只有顶层 target；其余类型把表单字段放进 config。 */
export function buildChannelBody(name: string, type: string, config: Record<string, string>): ChannelSaveBody {
  const body: ChannelSaveBody = { name, type }
  if (type === 'webhook') {
    body.target = config.url || ''
  } else {
    const clean: Record<string, unknown> = {}
    for (const [key, value] of Object.entries(config)) {
      if (value.trim()) clean[key] = value.trim()
    }
    if (Object.keys(clean).length) body.config = clean
  }
  return body
}

export async function createChannel(body: ChannelSaveBody): Promise<NotificationChannel> {
  const data = await apiFetch<{ channel?: unknown } | Record<string, unknown>>('/api/v1/notification-channels', {
    method: 'POST',
    json: body,
  })
  const container = isRecord(data) && isRecord(data.channel) ? data.channel : data
  return parseChannel(container)
}

export async function updateChannel(id: string, body: { name?: string; type?: string; target?: string; config?: Record<string, unknown>; enabled?: boolean }): Promise<NotificationChannel> {
  const data = await apiFetch<{ channel?: unknown } | Record<string, unknown>>(`/api/v1/notification-channels/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    json: body,
  })
  const container = isRecord(data) && isRecord(data.channel) ? data.channel : data
  return parseChannel(container)
}

export async function deleteChannel(id: string): Promise<void> {
  await apiFetch<unknown>(`/api/v1/notification-channels/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export async function testChannel(id: string): Promise<NotificationDelivery> {
  const data = await apiFetch<{ delivery?: unknown } | Record<string, unknown>>(`/api/v1/notification-channels/${encodeURIComponent(id)}/test`, {
    method: 'POST',
    json: {},
  })
  const container: Record<string, unknown> = isRecord(data) && isRecord(data.delivery) ? data.delivery : data as Record<string, unknown>
  if (typeof container.id !== 'string') throw new Error('渠道测试响应缺少投递记录。')
  const delivery = container as unknown as NotificationDelivery
  const rawCode = container.statusCode ?? container.status
  delivery.statusCode = typeof rawCode === 'string' ? rawCode : ''
  return delivery
}
