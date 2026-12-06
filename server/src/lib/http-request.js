import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import { ApiError } from './errors.js'

/** POST JSON using pre-validated addresses without a second DNS resolution. */
export async function postJsonWithValidatedAddress({ url, addresses, payload, timeoutMs, responseMaxBytes }) {
  const address = addresses[0]?.address
  if (!net.isIP(address)) throw new ApiError(403, 'WEBHOOK_SSRF_BLOCKED', 'Webhook 没有已验证的 IP 地址')
  return new Promise((resolve, reject) => {
    let settled = false
    const fail = error => {
      if (settled) return
      settled = true
      reject(error)
    }
    const client = url.protocol === 'https:' ? https : http
    const request = client.request(url, {
      method: 'POST',
      lookup: (_hostname, _options, callback) => callback(null, address, net.isIP(address)),
      headers: {
        'content-type': 'application/json',
        'user-agent': 'l2-backup-control-plane/0.1',
        'content-length': Buffer.byteLength(JSON.stringify(payload)),
      },
      timeout: timeoutMs,
    }, response => {
      if (response.statusCode >= 300 && response.statusCode < 400) {
        response.resume()
        return fail(new ApiError(502, 'WEBHOOK_REDIRECT_BLOCKED', 'Webhook 返回重定向；未跟随'))
      }
      const chunks = []
      let size = 0
      response.on('data', chunk => {
        size += chunk.length
        if (size > responseMaxBytes) {
          response.destroy()
          return fail(new ApiError(502, 'WEBHOOK_RESPONSE_TOO_LARGE', `Webhook 响应超过 ${responseMaxBytes} 字节限制`))
        }
        chunks.push(chunk)
      })
      response.on('end', () => {
        if (settled) return
        const excerpt = Buffer.concat(chunks).toString('utf8')
        if (response.statusCode < 200 || response.statusCode >= 300) {
          return fail(new ApiError(502, 'WEBHOOK_HTTP_ERROR', `Webhook 返回非成功状态 HTTP ${response.statusCode}`, {
            responseStatus: response.statusCode, responseExcerpt: excerpt,
          }))
        }
        settled = true
        resolve({ responseStatus: response.statusCode, responseExcerpt: excerpt })
      })
      response.on('error', fail)
    })
    request.on('timeout', () => {
      request.destroy()
      fail(new ApiError(504, 'WEBHOOK_TIMEOUT', `Webhook 请求超过 ${timeoutMs}ms 超时限制`))
    })
    request.on('error', () => {
      if (!settled) fail(new ApiError(502, 'WEBHOOK_REQUEST_FAILED', 'Webhook 网络请求失败'))
    })
    request.end(JSON.stringify(payload))
  })
}
