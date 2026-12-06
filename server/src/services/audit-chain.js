import { createHash } from 'node:crypto'
import { canonicalize } from '../lib/json.js'

export function auditEventHash(event) {
  return createHash('sha256').update(canonicalize({
    id: event.id,
    actor_id: event.actor_id ?? null,
    organization_id: event.organization_id ?? null,
    action: event.action,
    resource: event.resource,
    result: event.result,
    request_id: event.request_id,
    details_json: event.details_json || '{}',
    previous_hash: event.previous_hash || null,
    created_at: event.created_at,
  })).digest('hex')
}
