import { AgentError } from './errors.js';
import { requireProviderCapability } from './provider-capabilities.js';

/** Application upload limit, independent of provider transport limits. */
export const MANUAL_UPLOAD_MAX_BYTES = 100 * 1024 * 1024;

function validateUpload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new AgentError('INVALID_COMMAND', '手动上传参数必须是对象');
  }
  if (!Number.isSafeInteger(payload.sizeBytes) || payload.sizeBytes <= 0 || payload.sizeBytes > MANUAL_UPLOAD_MAX_BYTES) {
    throw new AgentError('LIMIT_EXCEEDED', '手动上传单文件必须大于 0 且不超过 100MiB');
  }
  if (typeof payload.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(payload.sha256)) {
    throw new AgentError('CHECKSUM_INVALID', '手动上传 sha256 必须是 64 位小写 hex');
  }
}

/** Provider owns namespace validation, authorization and upload-session protocol. */
export async function prepareManualUpload(provider, payload = {}) {
  requireProviderCapability(provider, 'manualUpload', 'prepareManualUpload', '手动上传');
  validateUpload(payload);
  return provider.prepareManualUpload(payload);
}

export async function completeManualUpload(provider, payload = {}) {
  requireProviderCapability(provider, 'manualUpload', 'completeManualUpload', '手动上传');
  validateUpload(payload);
  return provider.completeManualUpload(payload);
}
