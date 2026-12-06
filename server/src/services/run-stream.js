import { scopedRun } from '../policy.js'
import { requirePermission } from './access-control.js'

export function streamRunEvents(req, res, db, auth, runId) {
  const run = scopedRun(db, auth, runId)
  requirePermission(db, auth, 'run.read', { nodeId: run.node_id })
  requirePermission(db, auth, 'run.read', { accountId: run.target_account_id })
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-store',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
    'X-Content-Type-Options': 'nosniff',
  })
  res.flushHeaders()
  let lastSequence = 0
  const send = row => {
    res.write(`id: ${run.id}:${row.sequence}\nevent: run-event\ndata: ${JSON.stringify({
      sequence: row.sequence,
      type: row.event_type,
      occurredAt: row.occurred_at,
      receivedAt: row.received_at,
      payload: JSON.parse(row.payload_json),
    })}\n\n`)
    lastSequence = Math.max(lastSequence, row.sequence)
  }
  const initial = db.prepare('SELECT sequence,event_type,occurred_at,payload_json,received_at FROM run_events WHERE run_id=? ORDER BY sequence').all(run.id)
  for (const row of initial) send(row)
  const timer = setInterval(() => {
    try {
      const rows = db.prepare('SELECT sequence,event_type,occurred_at,payload_json,received_at FROM run_events WHERE run_id=? AND sequence>? ORDER BY sequence').all(run.id, lastSequence)
      for (const row of rows) send(row)
      res.write(`: heartbeat ${new Date().toISOString()}\n\n`)
    } catch {
      clearInterval(timer)
      clearInterval(heartbeat)
      res.end()
    }
  }, 1000)
  const heartbeat = setInterval(() => {
    try { res.write(`: keepalive ${new Date().toISOString()}\n\n`) } catch { /* client disconnected */ }
  }, 15000)
  heartbeat.unref?.()
  timer.unref?.()
  req.on('close', () => {
    clearInterval(timer)
    clearInterval(heartbeat)
  })
}
