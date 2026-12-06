import {
  createHash,
  createHmac,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from 'node:crypto'
import { promisify } from 'node:util'

const scrypt = promisify(scryptCallback)
const SCRYPT_N = 32768
const SCRYPT_R = 8
const SCRYPT_P = 1
const KEY_LENGTH = 64
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url')
}

export function sha256(value) {
  return createHash('sha256').update(value).digest('hex')
}

export function safeEqual(left, right) {
  const a = Buffer.from(String(left))
  const b = Buffer.from(String(right))
  return a.length === b.length && timingSafeEqual(a, b)
}

export async function hashPassword(password) {
  validatePassword(password)
  const salt = randomBytes(16)
  const derived = await scrypt(password, salt, KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 128 * 1024 * 1024,
  })
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${Buffer.from(derived).toString('base64url')}`
}

export async function verifyPassword(password, encoded) {
  try {
    const [algorithm, n, r, p, saltText, hashText] = String(encoded).split('$')
    if (algorithm !== 'scrypt') return false
    const expected = Buffer.from(hashText, 'base64url')
    const derived = Buffer.from(await scrypt(String(password), Buffer.from(saltText, 'base64url'), expected.length, {
      N: Number(n), r: Number(r), p: Number(p), maxmem: 128 * 1024 * 1024,
    }))
    return expected.length === derived.length && timingSafeEqual(expected, derived)
  } catch {
    return false
  }
}

export function validatePassword(password) {
  if (typeof password !== 'string' || password.length < 6 || password.length > 1024) {
    const error = new Error('密码长度必须为 6 到 1024 个字符')
    error.code = 'WEAK_PASSWORD'
    throw error
  }
}

export function generateTotpSecret() {
  return base32Encode(randomBytes(20))
}

export function base32Encode(buffer) {
  let bits = ''
  for (const byte of buffer) bits += byte.toString(2).padStart(8, '0')
  let output = ''
  for (let offset = 0; offset < bits.length; offset += 5) {
    output += BASE32_ALPHABET[Number.parseInt(bits.slice(offset, offset + 5).padEnd(5, '0'), 2)]
  }
  return output
}

export function base32Decode(text) {
  const normalized = String(text).toUpperCase().replace(/[\s=-]/g, '')
  if (!normalized || !/^[A-Z2-7]+$/.test(normalized)) throw new Error('Invalid base32 secret')
  let bits = ''
  for (const character of normalized) {
    const index = BASE32_ALPHABET.indexOf(character)
    if (index < 0) throw new Error('Invalid base32 secret')
    bits += index.toString(2).padStart(5, '0')
  }
  const bytes = []
  for (let offset = 0; offset + 8 <= bits.length; offset += 8) {
    bytes.push(Number.parseInt(bits.slice(offset, offset + 8), 2))
  }
  return Buffer.from(bytes)
}

export function totp(secret, timestamp = Date.now(), { step = 30, digits = 6, window = 0 } = {}) {
  const counter = Math.floor(timestamp / 1000 / step)
  return totpAtCounter(secret, counter, digits)
}

export function verifyTotp(secret, code, timestamp = Date.now(), { step = 30, digits = 6, window = 1 } = {}) {
  if (!/^\d{6}$/.test(String(code))) return false
  const counter = Math.floor(timestamp / 1000 / step)
  for (let offset = -window; offset <= window; offset += 1) {
    if (safeEqual(totpAtCounter(secret, counter + offset, digits), String(code))) return true
  }
  return false
}

function totpAtCounter(secret, counter, digits) {
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(BigInt(counter))
  const digest = createHmac('sha1', base32Decode(secret)).update(message).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = ((digest[offset] & 0x7f) << 24)
    | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8)
    | (digest[offset + 3] & 0xff)
  return String(binary % (10 ** digits)).padStart(digits, '0')
}

export function decodeBackupKey(text) {
  const value = String(text || '').trim()
  let key
  if (/^[a-fA-F0-9]{64}$/.test(value)) key = Buffer.from(value, 'hex')
  else {
    const normalized = value.startsWith('base64:') ? value.slice(7) : value
    key = Buffer.from(normalized, 'base64')
  }
  if (key.length !== 32) throw new Error('CONTROL_BACKUP_KEY 必须是 32 字节密钥的 hex 或 base64 编码')
  return key
}
