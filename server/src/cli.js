#!/usr/bin/env node
import { loadConfig } from './config.js'
import { backupDatabase, restoreDatabase } from './lib/backup.js'
import { randomToken } from './lib/crypto.js'

function argument(name) {
  const index = process.argv.indexOf(name)
  return index >= 0 ? process.argv[index + 1] : ''
}

async function main() {
  const [command] = process.argv.slice(2)
  if (command === 'bootstrap') {
    process.stdout.write([
      `ADMIN_PASSWORD=${randomToken(18)}Aa1`,
      `BOOTSTRAP_AGENT_TOKEN=${randomToken(48)}`,
    ].join('\n') + '\n')
    return
  }
  const config = loadConfig(process.env)
  if (command === 'backup') {
    const output = argument('--output')
    if (!output) throw new Error('用法: node server/src/cli.js backup --output /path/backup.enc')
    const result = await backupDatabase({ dbPath: config.dbPath, output, keyText: process.env.CONTROL_BACKUP_KEY })
    process.stdout.write(`备份完成: ${result.output} (${result.bytes} bytes, integrity_check=ok)\n`)
    return
  }
  if (command === 'restore') {
    const input = argument('--input')
    const target = argument('--target')
    if (!input || !target) throw new Error('用法: node server/src/cli.js restore --input /path/backup.enc --target /path/EMPTY_DIR')
    const result = await restoreDatabase({ input, target, keyText: process.env.CONTROL_BACKUP_KEY, runningDbPath: config.dbPath })
    process.stdout.write(`离线恢复完成: ${result.database} (integrity_check=ok)\n`)
    return
  }
  throw new Error('命令必须是 bootstrap、backup 或 restore')
}

main().catch(error => {
  process.stderr.write(`${error.message}\n`)
  process.exitCode = 1
})
