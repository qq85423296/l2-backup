import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import { once } from 'node:events'
import { sendSmtpMail } from '../src/services/smtp.js'

test('真实SMTP会话完成AUTH/MAIL/RCPT/DATA并正确处理UTF-8和点转义', async () => {
  const received = []
  const server = net.createServer(socket => {
    let buffer = ''
    let dataMode = false
    socket.write('220 localhost ESMTP test\r\n')
    socket.on('data', chunk => {
      buffer += chunk.toString()
      while (true) {
        if (dataMode) {
          const end = buffer.indexOf('\r\n.\r\n')
          if (end === -1) return
          received.push(buffer.slice(0, end + 5))
          buffer = buffer.slice(end + 5)
          dataMode = false
          socket.write('250 queued\r\n')
        }
        const lineEnd = buffer.indexOf('\r\n')
        if (lineEnd === -1) return
        const line = buffer.slice(0, lineEnd)
        buffer = buffer.slice(lineEnd + 2)
        received.push(line)
        if (line.startsWith('EHLO')) socket.write('250-localhost\r\n250 AUTH PLAIN\r\n')
        else if (line.startsWith('AUTH PLAIN')) socket.write('235 accepted\r\n')
        else if (line.startsWith('MAIL FROM')) socket.write('250 sender ok\r\n')
        else if (line.startsWith('RCPT TO')) socket.write('250 recipient ok\r\n')
        else if (line === 'DATA') { dataMode = true; socket.write('354 send data\r\n') }
        else if (line === 'QUIT') socket.write('221 bye\r\n')
      }
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  try {
    const result = await sendSmtpMail({
      url: `smtp://user:pass@127.0.0.1:${server.address().port}`,
      from: 'backup@example.test', to: 'operator@example.test', subject: '备份告警',
      text: '第一行\r\n.dot-stuff\r\n中文正文', allowPlaintext: true, timeoutMs: 2000,
    })
    assert.deepEqual(result.accepted, ['operator@example.test'])
    assert.deepEqual(result.rejected, [])
    assert.ok(received.some(line => line.startsWith('AUTH PLAIN')))
    assert.ok(received.includes('MAIL FROM:<backup@example.test>'))
    assert.ok(received.includes('RCPT TO:<operator@example.test>'))
    assert.ok(received.some(line => line.includes('..dot-stuff')))
    assert.ok(received.some(line => line.includes('Subject: =?UTF-8?B?')))
  } finally {
    server.close()
  }
})

test('生产默认拒绝明文SMTP与头部注入', async () => {
  await assert.rejects(sendSmtpMail({ url: 'smtp://127.0.0.1:25', from: 'a@example.test', to: 'b@example.test', subject: 'x', text: 'x' }), { code: 'SMTP_TLS_REQUIRED' })
  await assert.rejects(sendSmtpMail({ url: 'smtps://127.0.0.1:465', from: 'a@example.test', to: 'b@example.test\r\nRCPT TO:<c@example.test>', subject: 'x', text: 'x' }), { code: 'SMTP_HEADER_INVALID' })
})
