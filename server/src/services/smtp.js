import net from 'node:net'
import tls from 'node:tls'
import { randomUUID } from 'node:crypto'
import { ApiError } from '../lib/errors.js'

function assertHeader(value, name) {
  if (typeof value !== 'string' || !value.trim() || /[\r\n]/.test(value)) throw new ApiError(400, 'SMTP_HEADER_INVALID', `${name} 不能包含换行或为空`)
  return value.trim()
}

function readResponse(socket, buffer) {
  return new Promise((resolve, reject) => {
    const onData = chunk => {
      buffer.text += chunk.toString('utf8')
      const lines = buffer.text.split(/\r?\n/)
      buffer.text = lines.pop() || ''
      for (const line of lines) buffer.lines.push(line)
      const final = buffer.lines[buffer.lines.length - 1]
      if (final && /^\d{3} /.test(final)) {
        cleanup()
        const code = Number(final.slice(0, 3))
        resolve({ code, lines: buffer.lines.slice() })
      }
    }
    const onError = error => { cleanup(); reject(error) }
    const cleanup = () => {
      socket.off('data', onData)
      socket.off('error', onError)
      socket.off('timeout', onError)
    }
    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('timeout', onError)
  })
}

function dotStuff(text) {
  return String(text).replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n')
  .map(line => line.startsWith('.') ? `.${line}` : line).join('\r\n')
}

async function smtpConversation(socket, url, mail, buffer) {
  const send = async (command, expected) => {
    const pending = readResponse(socket, buffer)
    if (command !== null) socket.write(`${command}\r\n`)
    const response = await pending
    if (!expected.includes(response.code)) throw new ApiError(502, 'SMTP_REJECTED', `SMTP 返回 ${response.code}`)
    return response
  }
  await send(null, [220])
  const hostname = url.hostname || 'localhost'
  await send(`EHLO backup-center-${randomUUID()}`, [250])
  if (url.protocol === 'smtp+starttls:') {
    await send('STARTTLS', [220])
    const secured = tls.connect({ socket, servername: hostname, rejectUnauthorized: url.tlsRejectUnauthorized })
    await new Promise((resolve, reject) => {
      secured.once('secureConnect', resolve)
      secured.once('error', reject)
    })
    return secured
  }
  return socket
}

export async function sendSmtpMail({ url: rawUrl, from, to, subject, text, timeoutMs = 10000, allowPlaintext = false, tlsRejectUnauthorized = true }) {
  const url = new URL(rawUrl)
  if (!['smtps:', 'smtp:', 'smtp+starttls:'].includes(url.protocol)) throw new ApiError(400, 'SMTP_URL_INVALID', '仅支持 smtps/smtp+starttls；明文 smtp 仅用于显式测试')
  if (url.protocol === 'smtp:' && !allowPlaintext) throw new ApiError(503, 'SMTP_TLS_REQUIRED', '生产 SMTP 必须使用 smtps 或 smtp+starttls')
  const sender = assertHeader(from, 'SMTP 发件人')
  const recipient = assertHeader(to, 'SMTP 收件人')
  const safeSubject = assertHeader(subject || '备份中心通知', '邮件主题')
  const port = Number(url.port || (url.protocol === 'smtps:' ? 465 : 25))
  url.tlsRejectUnauthorized = tlsRejectUnauthorized
  const buffer = { text: '', lines: [] }
  let socket = url.protocol === 'smtps:'
    ? tls.connect({ host: url.hostname, port, servername: url.hostname, rejectUnauthorized: tlsRejectUnauthorized })
    : net.connect({ host: url.hostname, port })
  socket.setTimeout(timeoutMs)
  try {
    await new Promise((resolve, reject) => {
      socket.once(url.protocol === 'smtps:' ? 'secureConnect' : 'connect', resolve)
      socket.once('error', reject)
      socket.once('timeout', reject)
    })
    socket = await smtpConversation(socket, url, { from: sender, to: recipient }, buffer)
    const send = async (command, expected) => {
      const pending = readResponse(socket, buffer)
      socket.write(`${command}\r\n`)
      const response = await pending
      if (!expected.includes(response.code)) throw new ApiError(502, 'SMTP_REJECTED', `SMTP 返回 ${response.code}`)
    }
    await send(`EHLO backup-center-${randomUUID()}`, [250])
    if (url.username) {
      const credentials = Buffer.from(`\0${decodeURIComponent(url.username)}\0${decodeURIComponent(url.password)}`).toString('base64')
      await send(`AUTH PLAIN ${credentials}`, [235])
    }
    await send(`MAIL FROM:<${sender}>`, [250])
    await send(`RCPT TO:<${recipient}>`, [250, 251])
    await send('DATA', [354])
    const headers = [
      `From: ${sender}`, `To: ${recipient}`, `Subject: =?UTF-8?B?${Buffer.from(safeSubject).toString('base64')}?=`,
      `Message-ID: <${randomUUID()}@backup-center.local>`, `Date: ${new Date().toUTCString()}`,
      'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: 8bit',
    ]
    const pending = readResponse(socket, buffer)
    socket.write(`${headers.join('\r\n')}\r\n\r\n${dotStuff(text)}\r\n.\r\n`)
    const result = await pending
    if (result.code !== 250) throw new ApiError(502, 'SMTP_REJECTED', `SMTP DATA 返回 ${result.code}`)
    await send('QUIT', [221])
    return { accepted: [recipient], rejected: [], messageId: headers.find(line => line.startsWith('Message-ID:')).slice('Message-ID:'.length).trim(), response: result.lines.at(-1) }
  } finally {
    socket.end()
    socket.destroy()
  }
}

export function createSmtpTransport(config) {
  return {
    from: config.smtpFrom,
    sendMail: mail => sendSmtpMail({
      url: config.smtpUrl,
      from: mail.from,
      to: mail.to,
      subject: mail.subject,
      text: mail.text,
      allowPlaintext: config.smtpAllowPlaintext,
      tlsRejectUnauthorized: config.smtpTlsRejectUnauthorized,
      timeoutMs: config.smtpTimeoutMs,
    }),
  }
}
