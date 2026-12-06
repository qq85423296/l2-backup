import { loadConfig } from './config.js'
import { createControlPlane } from './app.js'

const config = loadConfig(process.env)
const requiredSecrets = config.setupMode
  ? []
  : ['ADMIN_PASSWORD', 'BOOTSTRAP_AGENT_TOKEN']
const missing = requiredSecrets.filter(name => !process.env[name])
if (missing.length) {
  process.stderr.write(`缺少环境变量: ${missing.join(', ')}；请先运行 node server/src/cli.js bootstrap 生成并安全注入环境变量\n`)
  process.exit(1)
}
const app = await createControlPlane(config)

if (app.bootstrapSecrets) process.stderr.write(`BOOTSTRAP_NODE_ID=${app.bootstrapSecrets.nodeId}\n`)

await new Promise((resolve, reject) => {
  app.server.once('error', reject)
  app.server.listen(config.port, config.host, resolve)
})
process.stderr.write(`控制面已监听 http://${config.host}:${app.server.address().port}\n`)

async function shutdown() {
  await app.close()
  process.exitCode = 0
}
process.once('SIGTERM', shutdown)
process.once('SIGINT', shutdown)
