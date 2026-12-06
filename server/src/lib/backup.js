import fs from 'node:fs'
import path from 'node:path'
import { randomBytes, randomUUID, createCipheriv, createDecipheriv } from 'node:crypto'
import { pipeline } from 'node:stream/promises'
import { DatabaseSync } from 'node:sqlite'
import { decodeBackupKey } from './crypto.js'

const MAGIC = Buffer.from('YDYCDBK1')
const NONCE_BYTES = 12
const TAG_BYTES = 16
const PREFIX_BYTES = MAGIC.length + NONCE_BYTES

function assertIntegrity(db) {
  const rows = db.prepare('PRAGMA integrity_check').all()
  if (!rows.length || rows.some(row => row.integrity_check !== 'ok')) throw new Error(`SQLite integrity_check 失败: ${rows.map(row => row.integrity_check).join('; ')}`)
}

function publishWithoutOverwrite(temp, destination) {
  fs.linkSync(temp, destination)
  fs.unlinkSync(temp)
}

export async function backupDatabase({ dbPath, output, keyText }) {
  const key = decodeBackupKey(keyText)
  const sourcePath = path.resolve(dbPath)
  const destination = path.resolve(output)
  if (sourcePath === destination || destination === `${sourcePath}-wal` || destination === `${sourcePath}-shm`) throw new Error('备份输出不能覆盖运行数据库或其 WAL 文件')
  if (fs.existsSync(destination)) throw new Error('备份输出已存在，拒绝覆盖')
  fs.mkdirSync(path.dirname(destination), { recursive: true, mode: 0o700 })
  const suffix = `${process.pid}-${randomUUID()}`
  const staging = path.join(path.dirname(destination), `.backup-staging-${suffix}`)
  const plainTemp = path.join(staging, 'control-plaintext.db')
  const encryptedTemp = path.join(path.dirname(destination), `.encrypted-${suffix}.tmp`)
  fs.mkdirSync(staging, { recursive: true, mode: 0o700 })
  let db
  try {
    db = new DatabaseSync(sourcePath, { readOnly: true })
    assertIntegrity(db)
    db.prepare('VACUUM INTO ?').run(plainTemp)
    db.close()
    db = null
    const nonce = randomBytes(NONCE_BYTES)
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(MAGIC)
    const outputStream = fs.createWriteStream(encryptedTemp, { flags: 'wx', mode: 0o600 })
    outputStream.write(MAGIC)
    outputStream.write(nonce)
    await pipeline(fs.createReadStream(plainTemp), cipher, outputStream)
    fs.appendFileSync(encryptedTemp, cipher.getAuthTag())
    const fd = fs.openSync(encryptedTemp, 'r')
    try { fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
    publishWithoutOverwrite(encryptedTemp, destination)
    return { output: destination, bytes: fs.statSync(destination).size, integrityCheck: 'ok' }
  } finally {
    if (db) db.close()
    for (const temp of [plainTemp, encryptedTemp]) {
      try { fs.unlinkSync(temp) } catch { /* already cleaned */ }
    }
    try { fs.rmSync(staging, { recursive: true, force: true }) } catch { /* best-effort private staging cleanup */ }
  }
}

export async function restoreDatabase({ input, target, keyText, runningDbPath = '' }) {
  const key = decodeBackupKey(keyText)
  const source = path.resolve(input)
  const destinationDir = path.resolve(target)
  const destination = path.join(destinationDir, 'control.db')
  if (runningDbPath && path.resolve(runningDbPath) === destination) throw new Error('恢复目标不能是当前 CONTROL_DB_PATH')
  if (source === destination) throw new Error('恢复输入与输出不能相同')
  if (fs.existsSync(destinationDir)) {
    if (!fs.statSync(destinationDir).isDirectory() || fs.readdirSync(destinationDir).length !== 0) throw new Error('restore --target 必须是全新或空目录')
  } else fs.mkdirSync(destinationDir, { recursive: true, mode: 0o700 })
  if (fs.existsSync(destination)) throw new Error('control.db 已存在，拒绝覆盖')
  const stat = fs.statSync(source)
  if (stat.size < PREFIX_BYTES + TAG_BYTES + 1) throw new Error('加密备份文件无效')
  const temp = path.join(destinationDir, `.restore-${process.pid}-${randomUUID()}.tmp`)
  const handle = fs.openSync(source, 'r')
  try {
    const prefix = Buffer.alloc(PREFIX_BYTES)
    fs.readSync(handle, prefix, 0, PREFIX_BYTES, 0)
    if (!prefix.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('加密备份格式或版本无效')
    const nonce = prefix.subarray(MAGIC.length)
    const tag = Buffer.alloc(TAG_BYTES)
    fs.readSync(handle, tag, 0, TAG_BYTES, stat.size - TAG_BYTES)
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(MAGIC)
    decipher.setAuthTag(tag)
    await pipeline(
      fs.createReadStream(source, { start: PREFIX_BYTES, end: stat.size - TAG_BYTES - 1 }),
      decipher,
      fs.createWriteStream(temp, { flags: 'wx', mode: 0o600 }),
    )
  } catch (error) {
    try { fs.unlinkSync(temp) } catch { /* no partial output or already removed */ }
    throw error
  } finally {
    fs.closeSync(handle)
  }
  let db
  try {
    db = new DatabaseSync(temp, { readOnly: true })
    assertIntegrity(db)
    db.close()
    db = null
    publishWithoutOverwrite(temp, destination)
    return { database: destination, integrityCheck: 'ok' }
  } finally {
    if (db) db.close()
    try { fs.unlinkSync(temp) } catch { /* already published or absent */ }
  }
}
