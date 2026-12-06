import { apiFetch } from './api'
import {
  parseHealthStatus,
  parseUpdateSnapshot,
  parseUpdateStatus,
  parseVersionInfo,
  type HealthStatus,
  type UpdateSnapshot,
  type UpdateStatus,
  type VersionInfo,
} from '../types/updates'

export async function getVersionInfo(area: 'admin' | 'workspace'): Promise<VersionInfo> {
  const path = area === 'workspace' ? '/api/v1/version' : '/api/admin/v1/updates'
  return parseVersionInfo(await apiFetch<unknown>(path))
}
/** GET performs/refreshes the server-side release check and returns the current snapshot. */
export async function checkUpdates(): Promise<UpdateSnapshot> {
  return parseUpdateSnapshot(await apiFetch<unknown>('/api/admin/v1/updates'))
}

export async function applyUpdate(version: string): Promise<UpdateStatus> {
  return parseUpdateStatus(await apiFetch<unknown>('/api/admin/v1/updates/apply', {
    method: 'POST',
    json: { version },
  }))
}

export async function getUpdateStatus(): Promise<UpdateStatus> {
  return parseUpdateStatus(await apiFetch<unknown>('/api/admin/v1/updates/status'))
}

export async function getHealthStatus(): Promise<HealthStatus> {
  return parseHealthStatus(await apiFetch<unknown>('/health/ready', { csrf: false }))
}
