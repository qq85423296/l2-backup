import { apiFetch } from './api'

export interface OrganizationSettings {
  defaultBackupDirectory: string
  updatedAt: string | null
  updatedBy: string | null
}

interface OrganizationSettingsResponse {
  settings: OrganizationSettings
}

function validSettings(data: OrganizationSettingsResponse): OrganizationSettings {
  const settings = data?.settings
  if (!settings || typeof settings.defaultBackupDirectory !== 'string' || !settings.defaultBackupDirectory
    || (settings.updatedAt !== null && typeof settings.updatedAt !== 'string')
    || (settings.updatedBy !== null && typeof settings.updatedBy !== 'string')) {
    throw new Error('组织设置 API 返回了无效的默认备份目录或更新元数据。')
  }
  return settings
}

export async function getOrganizationSettings(): Promise<OrganizationSettings> {
  return validSettings(await apiFetch<OrganizationSettingsResponse>('/api/admin/v1/organization/settings'))
}

export async function updateOrganizationSettings(defaultBackupDirectory: string): Promise<OrganizationSettings> {
  const data = await apiFetch<OrganizationSettingsResponse>('/api/admin/v1/organization/settings', {
    method: 'PATCH',
    json: { defaultBackupDirectory },
  })
  return validSettings(data)
}
