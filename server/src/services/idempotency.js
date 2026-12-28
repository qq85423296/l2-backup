import { createHash } from 'node:crypto'
import { canonicalize } from '../lib/json.js'
import { ApiError } from '../lib/errors.js'
import { nowIso, transaction } from '../db.js'

/**
 * 通用幂等事务封装。可选 assertAccess 在事务内、查询幂等记录前执行，
 * 用于按当前资源归属复核权限；未传入时保持原有行为。
 */
export function idempotent(db, auth, route, key, body, status, callback, assertAccess) {
  if (key !== undefined && (!/^[A-Za-z0-9._:-]{1,128}$/.test(key))) {
    throw new ApiError(400, 'INVALID_IDEMPOTENCY_KEY', 'Idempotency-Key 格式无效')
  }
  return transaction(db, () => {
    if (assertAccess) assertAccess()
    if (key) {
      const requestHash = createHash('sha256').update(canonicalize(body)).digest('hex')
      const existing = db.prepare('SELECT * FROM idempotency_keys WHERE actor_id=? AND route=? AND key=?').get(auth.user.id, route, key)
      if (existing && existing.expires_at > nowIso()) {
        if (existing.request_hash !== requestHash) throw new ApiError(409, 'IDEMPOTENCY_CONFLICT', '相同 Idempotency-Key 不能用于不同请求')
        return { status: existing.response_status, data: JSON.parse(existing.response_json), replayed: true }
      }
      if (existing) db.prepare('DELETE FROM idempotency_keys WHERE actor_id=? AND route=? AND key=?').run(auth.user.id, route, key)
      const data = callback()
      db.prepare('INSERT INTO idempotency_keys(actor_id,route,key,request_hash,response_status,response_json,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)')
        .run(auth.user.id, route, key, requestHash, status, JSON.stringify(data), nowIso(), new Date(Date.now() + 7 * 86400000).toISOString())
      return { status, data, replayed: false }
    }
    return { status, data: callback(), replayed: false }
  })
}
