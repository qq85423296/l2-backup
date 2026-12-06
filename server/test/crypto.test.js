import test from 'node:test'
import assert from 'node:assert/strict'
import { base32Encode, decodeBackupKey, generateTotpSecret, hashPassword, totp, validatePassword, verifyPassword, verifyTotp } from '../src/lib/crypto.js'
import { nextScheduledRun } from '../src/lib/time.js'

test('scrypt 随机盐、6 字符密码正确校验与错误密码拒绝', async () => {
  const password = '246810'
  const first = await hashPassword(password)
  const second = await hashPassword(password)
  assert.match(first, /^scrypt\$32768\$8\$1\$/)
  assert.notEqual(first, second)
  assert.equal(await verifyPassword(password, first), true)
  assert.equal(await verifyPassword('246811', first), false)
  assert.equal(await verifyPassword(password, 'broken'), false)
  await assert.rejects(() => hashPassword('12345'), {
    code: 'WEAK_PASSWORD', message: '密码长度必须为 6 到 1024 个字符',
  })
})

test('全局密码边界为 6 到 1024 个字符', () => {
  assert.doesNotThrow(() => validatePassword('123456'))
  assert.doesNotThrow(() => validatePassword('a'.repeat(1024)))
  for (const password of ['12345', 'a'.repeat(1025), undefined, null, 123456]) {
    assert.throws(() => validatePassword(password), {
      code: 'WEAK_PASSWORD', message: '密码长度必须为 6 到 1024 个字符',
    })
  }
})

test('RFC6238 SHA-1 官方测试向量与相邻时间窗', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'))
  const vectors = [
    [59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'],
    [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130'],
  ]
  for (const [seconds, expected] of vectors) assert.equal(totp(secret, seconds * 1000, { digits: 8 }), expected)
  const code = totp(secret, 59000)
  assert.equal(verifyTotp(secret, code, 59000), true)
  assert.equal(verifyTotp(secret, code, 89000), true)
  assert.equal(verifyTotp(secret, code, 120000), false)
  assert.equal(verifyTotp(secret, 'abcdef', 59000), false)
  assert.equal(generateTotpSecret().length, 32)
})

test('daily/weekly/every6h nextRun 使用机器枚举并输出 UTC', () => {
  const after = new Date('2026-11-17T00:00:00.000Z')
  assert.equal(nextScheduledRun({ frequency: 'daily', time: '02:30' }, 'Asia/Shanghai', after), '2026-11-17T18:30:00.000Z')
  assert.equal(nextScheduledRun({ frequency: 'weekly', time: '23:00', weekday: 0 }, 'Asia/Shanghai', after), '2026-11-22T15:00:00.000Z')
  assert.equal(nextScheduledRun({ frequency: 'every6h', time: '01:00' }, 'UTC', after), '2026-11-17T01:00:00.000Z')
  assert.throws(() => nextScheduledRun({ frequency: 'hourly', time: '01:00' }, 'UTC', after), /仅支持/)
  assert.throws(() => nextScheduledRun({ frequency: 'weekly', time: '01:00', weekday: 7 }, 'UTC', after), /weekday/)
})

test('中心备份密钥必须是 32 字节', () => {
  assert.equal(decodeBackupKey('00'.repeat(32)).length, 32)
  assert.equal(decodeBackupKey(Buffer.alloc(32).toString('base64')).length, 32)
  assert.throws(() => decodeBackupKey('246810'), /32/)
})
