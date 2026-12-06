import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { ApiError } from '../lib/errors.js'

/**
 * Apprise 适配服务：把通知渠道配置转换为 Apprise 渠道 URL，再通过本仓
 * 锁定的 Python 桥（apprise-bridge.py）用结构化输入真实发送。
 *
 * 设计约束（与 docs/开发方案.md 5 保持一致）：
 * - 密钥只通过标准输入的结构化输入传给桥进程，绝不进入命令行参数、
 *   环境变量或日志；
 * - 桥返回的内容已经过 Python 侧脱敏，Node 侧再叠加统一脱敏兜底；
 * - Apprise 运行时缺失时失败关闭（不静默降级为“已发送”）。
 */

const BRIDGE_PATH = fileURLToPath(new URL('./apprise-bridge.py', import.meta.url))
const MAX_BRIDGE_OUTPUT_BYTES = 64 * 1024

/** 桥进程环境：仅保留出站代理约束与最小 PATH，其余环境变量一概不透传。 */
function bridgeEnvironment() {
  const env = { PATH: process.env.PATH }
  for (const name of ['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'ALL_PROXY']) {
    if (process.env[name] !== undefined) env[name] = process.env[name]
  }
  return env
}

const SCHEME_RE = /[A-Za-z][A-Za-z0-9+.-]{1,20}:\/\/[^\s"'<>]+/g
const ASSIGNMENT_RE = new RegExp(
  '\\b(?:key|token|secret|password|passwd|access[_-]?token|send[_-]?key|corp[_-]?secret|authorization|bearer)' +
  '\\b(\\s*[=:]\\s*)[^\\s,;\'"]+', 'gi')
const OPAQUE_RE = /\b[A-Za-z0-9_-]{20,}\b/g

export function maskNotificationText(text) {
  const value = String(text ?? '').replace(SCHEME_RE, '<地址已脱敏>')
  const masked = value.replace(ASSIGNMENT_RE, (match, separator) => {
    const name = match.slice(0, match.indexOf(separator))
    return `${name}${separator}<已脱敏>`
  })
  return masked.replace(OPAQUE_RE, '<已脱敏>')
}

export const APPRISE_CHANNEL_TYPES = Object.freeze({
  wechat_work_app: {
    label: '企业微信应用',
    group: 'wechat',
    fields: { corpid: '企业 ID', corpsecret: '应用 Secret', agentid: '应用 AgentId', touser: '接收人（可选，多个用 | 分隔，空为 @all）' },
    url(config) {
      const targets = (config.touser ?? '').trim()
        ? config.touser.trim().split('|').map(user => `@${user.replace(/^@/, '')}`).join('/')
        : '@all'
      return `wechat://${encodeURIComponent(config.corpid)}:${encodeURIComponent(config.corpsecret)}@${encodeURIComponent(String(config.agentid))}/${targets}?redirect=no`
    },
  },
  wechat_work_bot: {
    label: '企业微信群机器人',
    group: 'wechat',
    fields: { key: '机器人 Webhook Key' },
    url: config => `wecombot://${config.key.trim()}?redirect=no`,
  },
  pushplus: {
    label: 'PushPlus 微信推送',
    group: 'wechat',
    fields: { token: 'Token', topic: '群组编码（可选）' },
    url(config) {
      const topic = (config.topic ?? '').trim()
      return topic ? `pushplus://${config.token.trim()}/${encodeURIComponent(topic)}?redirect=no` : `pushplus://${config.token.trim()}?redirect=no`
    },
  },
  serverchan: {
    label: 'Server酱 微信推送',
    group: 'wechat',
    fields: { sendkey: 'SendKey' },
    url: config => `schan://${config.sendkey.trim()}?redirect=no`,
  },
  onebot_qq: {
    label: 'OneBot QQ',
    group: 'qq',
    fields: {
      host: 'OneBot 服务地址', port: '端口', accessToken: '访问令牌（可选）', secure: '使用 HTTPS（可选）',
      userTargets: '接收人（QQ 号，多个用 | 分隔）', groupTargets: '接收群（QQ 群号，多个用 | 分隔，可选）',
    },
    url(config) {
      const scheme = config.secure === true ? 'onebots' : 'onebot'
      const credentials = (config.accessToken ?? '').trim() ? `${encodeURIComponent(config.accessToken.trim())}@` : ''
      const host = String(config.host).trim()
      const port = Number(config.port)
      const portText = Number.isInteger(port) && port > 0 && port < 65536 ? `:${port}` : ''
      const targets = [
        ...String(config.userTargets ?? '').split('|').map(target => target.trim()).filter(Boolean).map(target => `@${target.replace(/^@/, '')}`),
        ...String(config.groupTargets ?? '').split('|').map(target => target.trim()).filter(Boolean).map(target => `#${target.replace(/^#/, '')}`),
      ]
      // redirect=no 关闭 Apprise 的重定向跟随，防止已批准目标把通知转投到未批准地址。
      return `${scheme}://${credentials}${host}${portText}/${targets.join('/')}?redirect=no`
    },
  },
})

export function appriseChannelType(type) {
  return Object.prototype.hasOwnProperty.call(APPRISE_CHANNEL_TYPES, type) ? APPRISE_CHANNEL_TYPES[type] : null
}

/**
 * OneBot 目标精确许可：普通用户可填任意 host/port，若不加限制，通知发送会
 * 变成以控制面为起点的任意内网请求通道。因此 OneBot 渠道（含 scheme/host/
 * port 的三元组）必须命中管理员配置的专用清单，缺省端口按 onebot=80、
 * onebots=443 归一。企业微信/PushPlus/Server酱 的目标是厂商固定 API 域名，
 * 不在本清单管控范围。
 */
export function configuredOnebotAllowlist(options = {}) {
  if (Array.isArray(options.onebotAllowlist)) return options.onebotAllowlist
  const raw = options.onebotAllowlist !== undefined ? options.onebotAllowlist
    : process.env.APPRISE_ONEBOT_ALLOWLIST ?? process.env.CONTROL_APPRISE_ONEBOT_ALLOWLIST ?? ''
  return String(raw).split(',').map(item => item.trim()).filter(Boolean)
}

function normalizedHostValue(value) {
  return String(value).replace(/^\[|\]$/g, '').toLowerCase()
}

function defaultOnebotPort(scheme) {
  return scheme === 'onebots' ? 443 : 80
}

export function validateOnebotTarget(config, allowlist) {
  const entries = configuredOnebotAllowlist({ onebotAllowlist: allowlist })
  if (!entries.length) {
    return {
      allowed: false,
      code: 'APPRISE_ONEBOT_ALLOWLIST_REQUIRED',
      message: '管理员尚未配置许可的 OneBot 服务清单（APPRISE_ONEBOT_ALLOWLIST），不能保存或发送该渠道',
    }
  }
  const scheme = config.secure === true ? 'onebots' : 'onebot'
  const host = normalizedHostValue(config.host)
  const rawPort = Number(config.port)
  const port = Number.isInteger(rawPort) && rawPort > 0 ? rawPort : defaultOnebotPort(scheme)
  const matched = entries.some(entry => {
    let parsed
    try { parsed = new URL(entry) } catch { return false }
    const entryScheme = parsed.protocol.replace(/:$/, '')
    if (!['onebot', 'onebots'].includes(entryScheme)) return false
    const entryPort = Number(parsed.port) > 0 ? Number(parsed.port) : defaultOnebotPort(entryScheme)
    return entryScheme === scheme && normalizedHostValue(parsed.hostname) === host && entryPort === port
  })
  if (!matched) {
    return {
      allowed: false,
      code: 'APPRISE_TARGET_NOT_ALLOWED',
      message: 'OneBot 目标不在管理员许可的精确清单内；请让管理员将其加入 APPRISE_ONEBOT_ALLOWLIST',
    }
  }
  return { allowed: true }
}

// Apprise 运行时状态码到中文展示摘要的映射；原始机器码仅保留在内部字段。
const APPRISE_STATUS_LABELS = Object.freeze({
  SUCCESS: '平台已接受通知',
  FAILURE: '平台返回发送失败',
  NOMATCH: '没有可用的通知服务',
  PARTIAL: '部分通知服务发送失败',
  TIMEOUT: '发送超时',
  ADD_FAILED: '渠道配置无法被通知运行时解析',
  ERROR: '发送过程发生异常',
})

export function appriseStatusLabel(status) {
  return APPRISE_STATUS_LABELS[status] || `通知发送未完成（${status || '未知'}）`
}

function bridgeConfiguration(options) {
  if (options.appriseCommand === null) return null
  if (Array.isArray(options.appriseCommand) && options.appriseCommand.length >= 2
    && options.appriseCommand.every(part => typeof part === 'string' && part)) return options.appriseCommand
  if (options.appriseCommand !== undefined) throw new ApiError(503, 'APPRISE_BRIDGE_INVALID', 'Apprise 桥配置无效')
  const python = options.apprisePython || process.env.APPRISE_PYTHON || 'python3'
  return [python, BRIDGE_PATH]
}

function extractLogs(payload, fallback) {
  const logs = Array.isArray(payload?.logs) ? payload.logs : []
  const merged = [...logs.map(log => String(log)), ...fallback].filter(Boolean)
  return merged.slice(0, 12).map(log => maskNotificationText(log).slice(0, 400))
}

export async function sendViaApprise({ urls, title, body, type = 'info', timeoutSeconds = 15 }, options = {}) {
  if (!Array.isArray(urls) || !urls.length || urls.some(url => typeof url !== 'string' || !url)) {
    throw new ApiError(400, 'APPRISE_URLS_INVALID', 'Apprise 渠道 URL 无效')
  }
  const command = bridgeConfiguration(options)
  if (!command) throw new ApiError(503, 'APPRISE_UNAVAILABLE', '未配置 Apprise 运行方式，渠道投递不可用；未发送')

  const request = JSON.stringify({ urls, title, body, type, timeout: timeoutSeconds })
  let child
  try {
    child = Array.isArray(command)
      ? spawn(command[0], command.slice(1), { stdio: ['pipe', 'pipe', 'pipe'], env: bridgeEnvironment() })
      : null
  } catch {
    child = null
  }
  if (!child) throw new ApiError(502, 'APPRISE_BRIDGE_START_FAILED', '无法启动 Apprise 桥进程；未发送')

  return await new Promise((resolve, reject) => {
    let stdout = ''
    let stderr = ''
    let settled = false
    const finish = (error, payload) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (error) { reject(error); return }
      resolve(payload)
    }
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL') } catch { /* already exited */ }
      finish(new ApiError(504, 'APPRISE_TIMEOUT', `Apprise 投递超过 ${(options.appriseTimeoutMs ?? 30_000) / 1000} 秒超时限制`))
    }, options.appriseTimeoutMs ?? 30_000)

    child.on('error', error => {
      finish(new ApiError(502, 'APPRISE_BRIDGE_START_FAILED', `无法启动 Apprise 桥进程：${error.code === 'ENOENT' ? '找不到 Python 解释器' : '进程启动失败'}；未发送`))
    })
    child.stdout.on('data', chunk => {
      stdout = (stdout + chunk.toString('utf8')).slice(0, MAX_BRIDGE_OUTPUT_BYTES)
    })
    child.stderr.on('data', chunk => {
      stderr = (stderr + chunk.toString('utf8')).slice(0, MAX_BRIDGE_OUTPUT_BYTES)
    })
    child.on('close', code => {
      if (code !== 0) {
        return finish(new ApiError(502, 'APPRISE_BRIDGE_PROTOCOL', `Apprise 桥进程异常退出（${code ?? '信号'}）`, { logs: extractLogs(null, [stderr]) }))
      }
      let payload
      try { payload = JSON.parse(stdout) } catch {
        return finish(new ApiError(502, 'APPRISE_BRIDGE_PROTOCOL', 'Apprise 桥返回了无法解析的结果', { logs: extractLogs(null, [stderr]) }))
      }
      if (payload.status === 'RUNTIME_MISSING') {
        return finish(new ApiError(503, 'APPRISE_UNAVAILABLE', 'Python 运行时缺少 apprise 包，请按部署文档安装锁定版本；未发送'))
      }
      if (!payload.ok) {
        const status = typeof payload.status === 'string' ? payload.status : 'ERROR'
        return finish(new ApiError(502, 'APPRISE_SEND_FAILED', appriseStatusLabel(status), {
          appriseStatus: status, appriseVersion: payload.version,
          responseExcerpt: extractLogs(payload, []).join('；').slice(0, 4096) || '平台未返回具体错误',
        }))
      }
      finish(null, {
        responseStatus: null,
        responseExcerpt: JSON.stringify({
          summary: appriseStatusLabel(payload.status), appriseStatus: payload.status,
          appriseVersion: payload.version || '',
          total: payload.total ?? 0, notified: payload.notified ?? 0,
          logs: extractLogs(payload, []),
        }).slice(0, 4096),
      })
    })
    child.stdin.on('error', () => { /* EPIPE 意味着桥已退出，close 事件统一收尾 */ })
    child.stdin.end(request)
  })
}
