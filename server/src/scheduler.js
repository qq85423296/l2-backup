import { randomUUID } from 'node:crypto'
import { nowIso, transaction } from './db.js'
import { nextScheduledRun } from './lib/time.js'
import { createRun } from './services/control.js'
import { processNotificationOutbox } from './services/user-alerts.js'

export function dispatchDueTasks(db, at = new Date()) {
  return transaction(db, () => {
    const due = db.prepare(`SELECT * FROM backup_tasks WHERE enabled=1 AND manual_only=0 AND deleted_at IS NULL AND config_status='已应用' AND next_run IS NOT NULL AND next_run<=? ORDER BY next_run LIMIT 50`).all(at.toISOString())
    const dispatched = []
    for (const task of due) {
      const auth = { user: { id: null, organizationId: task.organization_id, role: 'admin' } }
      const occurrence = task.next_run
      const existing = db.prepare('SELECT id FROM backup_runs WHERE task_id=? AND occurrence_key=?').get(task.id, `scheduled:${occurrence}`)
      if (existing) {
        const following = nextScheduledRun(JSON.parse(task.schedule_json), task.timezone, new Date(Date.parse(occurrence) + 1000))
        db.prepare('UPDATE backup_tasks SET next_run=?,planned_next_run=?,updated_at=? WHERE id=?').run(following, following, nowIso(), task.id)
        dispatched.push(existing.id)
        continue
      }
      const safeOccurrence = occurrence.replaceAll(':', '-')
      const runId = `scheduled-${task.id}-${safeOccurrence}`
      const commandId = `scheduled-command-${task.id}-${safeOccurrence}`
      const result = createRun(db, auth, task.id, `scheduler-${randomUUID()}`, {
        occurrenceKey: `scheduled:${occurrence}`, trigger: 'scheduled', runId, commandId,
        payload: {
          runId, taskId: task.id, sourcePaths: JSON.parse(task.source_paths), subdirectory: task.subdirectory,
          configVersion: task.applied_version, occurrenceKey: `scheduled:${occurrence}`, offline: true,
        },
      })
      const following = nextScheduledRun(JSON.parse(task.schedule_json), task.timezone, new Date(Date.parse(occurrence) + 1000))
      db.prepare('UPDATE backup_tasks SET next_run=?,planned_next_run=?,updated_at=? WHERE id=?').run(following, following, nowIso(), task.id)
      dispatched.push(result.run.id)
    }
    return dispatched
  })
}

export function startScheduler(db, intervalMs, { notificationOptions = {} } = {}) {
  const timer = setInterval(() => {
    void (async () => {
      try { dispatchDueTasks(db) } catch { /* persistent next_run remains available for the next pass */ }
      try { await processNotificationOutbox(db, notificationOptions) } catch { /* delivery remains durable for the next pass */ }
    })()
  }, intervalMs)
  timer.unref()
  return timer
}
