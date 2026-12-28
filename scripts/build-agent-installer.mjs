#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, lstatSync, readFileSync, writeFileSync, renameSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const coreRoot = root
function outputArgument(argv) {
  if (argv.length === 0) return path.join(root, 'server', 'assets', 'installers')
  if (argv.length === 2 && argv[0] === '--output' && argv[1]) return path.resolve(argv[1])
  throw new Error('用法: build-agent-installer.mjs [--output DIRECTORY]')
}
const output = outputArgument(process.argv.slice(2))
const rootVersion = JSON.parse(readFileSync(path.join(coreRoot, 'package.json'), 'utf8')).version
const agentVersion = JSON.parse(readFileSync(path.join(coreRoot, 'agent', 'package.json'), 'utf8')).version
if (!rootVersion || rootVersion !== agentVersion) throw new Error('根工程与 Agent 版本不一致，禁止生成安装包')
const required = [
  'package.json',
  'agent/src/index.js',
  'agent/src/metrics.js',
  'agent/src/self-uninstall.js',
  'agent/src/plugins/external-loader.js',
  'agent/src/plugins/plugin-sync.js',
  'server/src/services/plugin-packages.js',
  'server/src/services/plugin-write-lock.js',
  // plugin-packages.js statically imports both modules below, and the Agent's
  // plugin-sync reuses the same shared verification contract, so an installer
  // archive without them fails the runtime import preflight on the target node.
  'server/src/services/plugin-compatibility.js',
  'server/src/services/plugin-distribution.js',
  'server/src/services/resource-names.js',
  'server/src/services/audit-chain.js',
  'server/src/services/gateway-access.js',
  'server/src/policy.js',
  'server/src/db.js',
  'server/src/lib/json.js',
  'server/src/lib/errors.js',
]
for (const relative of required) {
  const stat = lstatSync(path.join(coreRoot, relative))
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`安装包依赖缺失或不是普通文件: ${relative}`)
}
mkdirSync(output, { recursive: true })
const outputStat = lstatSync(output)
if (!outputStat.isDirectory() || outputStat.isSymbolicLink()) throw new Error('安装包输出目录不是安全普通目录')
const archive = path.join(output, 'agent.tar.gz')
const pendingArchive = path.join(output, `agent-${randomUUID()}.tar.gz.pending`)
execFileSync('tar', [
  '-czf', pendingArchive, '-C', coreRoot,
  'package.json', 'agent/package.json', 'agent/src',
  'server/src/services/plugin-packages.js',
  'server/src/services/plugin-write-lock.js',
  'server/src/services/plugin-compatibility.js',
  'server/src/services/plugin-distribution.js',
  'server/src/services/resource-names.js',
  'server/src/services/audit-chain.js',
  'server/src/services/gateway-access.js',
  'server/src/policy.js', 'server/src/db.js', 'server/src/lib',
], { stdio: 'inherit' })
renameSync(pendingArchive, archive)
const hash = createHash('sha256').update(readFileSync(archive)).digest('hex')
const checksum = path.join(output, 'agent.tar.gz.sha256')
const pendingChecksum = path.join(output, `agent-${randomUUID()}.sha256.pending`)
writeFileSync(pendingChecksum, `${hash}  agent.tar.gz\n`, { mode: 0o600 })
renameSync(pendingChecksum, checksum)
console.log(`AGENT_INSTALLER_BUILT version=${agentVersion} bytes=${lstatSync(archive).size} dependencies=${required.length}`)
