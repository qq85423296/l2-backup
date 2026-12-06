#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, lstatSync, readFileSync, writeFileSync, renameSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const coreRoot = root
const output = path.join(root, 'server', 'assets', 'installers')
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
  'server/src/policy.js', 'server/src/db.js', 'server/src/lib',
], { stdio: 'inherit' })
renameSync(pendingArchive, archive)
const hash = createHash('sha256').update(readFileSync(archive)).digest('hex')
writeFileSync(path.join(output, 'agent.tar.gz.sha256'), `${hash}  agent.tar.gz\n`)
console.log(`AGENT_INSTALLER_BUILT bytes=${lstatSync(archive).size} dependencies=${required.length}`)
