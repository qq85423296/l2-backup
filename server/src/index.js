import { lstat, unlink } from 'node:fs/promises'
import { loadConfig } from './config.js'
import { createControlPlane } from './app.js'

const config = loadConfig(process.env)
const requiredSecrets = config.setupMode
  ? []
  : config.gatewayMode
    ? ['BOOTSTRAP_AGENT_TOKEN']
    : ['ADMIN_PASSWORD', 'BOOTSTRAP_AGENT_TOKEN']
const missing = requiredSecrets.filter(name => !process.env[name])
if (missing.length) {
  process.stderr.write(`缺少环境变量: ${missing.join(', ')}；请先运行 node server/src/cli.js bootstrap 生成并安全注入环境变量\n`)
  process.exit(1)
}
const app = await createControlPlane(config)

if (app.bootstrapSecrets) process.stderr.write(`BOOTSTRAP_NODE_ID=${app.bootstrapSecrets.nodeId}\n`)

if (config.gatewayMode) {
  const info = await lstat(config.gatewaySocket).catch(error => {
    if (error?.code === 'ENOENT') return null
    throw error
  })
  if (info && !info.isSocket()) throw new Error('L2_GATEWAY_SOCKET 目标已存在且不是 Unix 套接字')
  if (info) await unlink(config.gatewaySocket)
  await new Promise((resolve, reject) => {
    app.server.once('error', reject)
    app.server.listen(config.gatewaySocket, resolve)
  })
  process.stderr.write(`控制面已监听网关套接字 ${config.gatewaySocket}\n`)
} else {
  await new Promise((resolve, reject) => {
    app.server.once('error', reject)
    app.server.listen(config.port, config.host, resolve)
  })
  process.stderr.write(`控制面已监听 http://${config.host}:${app.server.address().port}\n`)
}

async function shutdown() {
  await app.close()
  if (config.gatewayMode) {
    const info = await lstat(config.gatewaySocket).catch(() => null)
    if (info?.isSocket()) await unlink(config.gatewaySocket).catch(() => {})
  }
  process.exitCode = 0
}
process.once('SIGTERM', shutdown)
process.once('SIGINT', shutdown)
