import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { loadConfig } from '../src/config.js'
import { createControlPlane } from '../src/app.js'

export const ADMIN_PASSWORD = 'test-only-admin-password-987654'
export const AGENT_TOKEN = 'test-bootstrap-enrollment-token-123456789'

export async function startTestServer(options = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'control-test-'))
  const source = path.join(directory, 'source')
  const repository = path.join(directory, 'repository')
  fs.mkdirSync(source)
  fs.mkdirSync(repository)
  let publicDir = ''
  if (options.withPublic) {
    publicDir = path.join(directory, 'public')
    fs.mkdirSync(path.join(publicDir, 'assets'), { recursive: true })
    fs.writeFileSync(path.join(publicDir, 'index.html'), '<!doctype html><title>Real control plane</title>')
    fs.writeFileSync(path.join(publicDir, 'assets', 'app.js'), 'console.log("real-static")')
    fs.writeFileSync(path.join(directory, 'secret.txt'), 'must-not-be-served')
    fs.symlinkSync(path.join(directory, 'secret.txt'), path.join(publicDir, 'escape.txt'))
  }
  const config = loadConfig({
    CONTROL_DB_PATH: options.dbPath || path.join(directory, 'control.db'),
    HOST: '127.0.0.1', PORT: '0',
    ADMIN_EMAIL: 'admin@example.test', ADMIN_PASSWORD,
    BOOTSTRAP_AGENT_TOKEN: AGENT_TOKEN,
    BOOTSTRAP_SOURCE_ROOTS: source,
    BOOTSTRAP_REPOSITORY_ROOT: repository,
    BOOTSTRAP_NODE_ID: 'mvp-agent',
    SCHEDULER_INTERVAL_MS: '3600000',
    COOKIE_SECURE: 'false',
    CONTROL_BACKUP_KEY: '11'.repeat(32),
    L2_PLUGIN_DIR: path.join(directory, 'plugins'),
    ...(publicDir ? { PUBLIC_DIR: publicDir } : {}),
    ...options.env,
  })
  const app = await createControlPlane(config, { updateAdapters: options.updateAdapters || {} })
  let listeningPort = null
  try {
    for (let port = 37000; port <= 37999; port += 1) {
      const listened = await new Promise((resolve, reject) => {
        const onError = error => {
          app.server.off('listening', onListening)
          if (error.code === 'EADDRINUSE') resolve(false)
          else reject(error)
        }
        const onListening = () => {
          app.server.off('error', onError)
          resolve(true)
        }
        app.server.once('error', onError)
        app.server.once('listening', onListening)
        app.server.listen(port, '127.0.0.1')
      })
      if (listened) { listeningPort = port; break }
    }
    if (listeningPort === null) throw new Error('37000–37999 没有可用测试端口')
  } catch (error) {
    await app.close()
    throw error
  }
  const baseUrl = `http://127.0.0.1:${listeningPort}`
  return {
    ...app, directory, source, repository, baseUrl,
    async cleanup() {
      await app.close()
      fs.rmSync(directory, { recursive: true, force: true })
    },
  }
}

export async function request(server, method, route, { body, cookie, csrf, token, headers = {}, key } = {}) {
  const merged = { ...headers }
  if (body !== undefined) merged['content-type'] = 'application/json'
  if (cookie) merged.cookie = cookie
  if (csrf) merged['x-csrf-token'] = csrf
  if (token) merged.authorization = `Bearer ${token}`
  if (key) merged['idempotency-key'] = key
  const response = await fetch(`${server.baseUrl}${route}`, {
    method, headers: merged, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual',
  })
  const text = await response.text()
  let data
  try { data = JSON.parse(text) } catch { data = text }
  return { status: response.status, body: data, headers: response.headers, text }
}

export function cookieFrom(response) {
  return response.headers.get('set-cookie')?.split(';')[0] || ''
}

// Login is exactly one step: email + password issue the session directly.
// There is no ticket, TOTP, MFA or recovery-code stage anywhere in the system.
export async function login(server, { email = 'admin@example.test', password = ADMIN_PASSWORD, origin } = {}) {
  const headers = origin ? { origin } : {}
  const response = await request(server, 'POST', '/api/v1/auth/login', { body: { email, password }, headers })
  if (response.status !== 200) return { ...response, cookie: '', csrf: '' }
  return { ...response, cookie: cookieFrom(response), csrf: response.body.data?.csrfToken || '' }
}

export async function createUser(server, admin, { email, name, role = 'user', nodeIds = ['mvp-agent'], password = 'test-user-password-123456', accountIds = [] }) {
  // Old fixtures used operator/viewer and grant arrays. They now deliberately
  // create the sole normal-user type and assign explicit resource ownership.
  // Strict rejection of legacy role/group API fields is covered separately.
  const normalizedRole = role === 'admin' ? 'admin' : 'user'
  const response = await request(server, 'POST', '/api/admin/v1/users', {
    cookie: admin.cookie, csrf: admin.csrf,
    body: { email, name, password, role: normalizedRole },
  })
  if (response.status !== 201) throw new Error(`createUser failed: ${response.text}`)
  const user = response.body.data.user
  for (const nodeId of new Set(nodeIds)) server.db.prepare('UPDATE nodes SET owner_user_id=? WHERE id=?').run(user.id, nodeId)
  for (const accountId of new Set(accountIds)) server.db.prepare('UPDATE storage_accounts SET owner_user_id=? WHERE id=?').run(user.id, accountId)
  return { ...user, password }
}

export async function enrollAgent(server, nodeId = 'mvp-agent', enrollmentToken = AGENT_TOKEN) {
  const response = await request(server, 'POST', '/api/agent/v1/enroll', {
    body: { nodeId, enrollmentToken, protocolVersion: '1.0' },
  })
  if (response.status !== 200) throw new Error(`enroll failed: ${response.text}`)
  const agentToken = response.body.data.agentToken
  // Enrolling only proves the token; a real agent becomes online through its
  // first authenticated heartbeat. Keep that contract in every fixture.
  const beat = await request(server, 'POST', '/api/agent/v1/heartbeat', {
    token: agentToken,
    body: {
      nodeId, protocolVersion: '1.0', agentVersion: 'test-agent',
      provider: { type: 'local-fs', status: '可用' },
    },
  })
  if (beat.status !== 200) throw new Error(`agent heartbeat failed: ${beat.text}`)
  return agentToken
}

export const validTask = (server, overrides = {}) => ({
  name: '真实测试任务', nodeId: 'mvp-agent', sourcePaths: [path.join(server.source, 'data')],
  targetAccountId: '', subdirectory: 'daily', schedule: { frequency: 'daily', time: '02:30' },
  verification: '强核验', package: '目录打包 · AES-256-GCM',
  retention: { keepLast: 3, minDays: 7, protectLatest: true }, ...overrides,
})

export async function bootstrapAccountId(server) {
  return server.db.prepare('SELECT id FROM storage_accounts').get().id
}
