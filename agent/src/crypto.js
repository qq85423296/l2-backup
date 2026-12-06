import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { AgentError } from './errors.js';

export const KEY_ALGORITHM = 'AES-256-GCM';

export function parseMasterKey(value) {
  if (Buffer.isBuffer(value)) {
    if (value.length !== 32) throw new AgentError('INVALID_MASTER_KEY', 'BACKUP_MASTER_KEY 必须恰好 32 字节');
    return Buffer.from(value);
  }
  if (typeof value !== 'string' || value.trim() === '') {
    throw new AgentError('INVALID_MASTER_KEY', '必须通过 BACKUP_MASTER_KEY 提供 32 字节主密钥');
  }
  const input = value.trim();
  let key;
  if (input.startsWith('hex:')) {
    if (!/^[0-9a-fA-F]{64}$/.test(input.slice(4))) throw new AgentError('INVALID_MASTER_KEY', 'hex 主密钥必须是 64 个十六进制字符');
    key = Buffer.from(input.slice(4), 'hex');
  } else {
    const encoded = input.startsWith('base64:') ? input.slice(7) : input;
    if (!/^[0-9a-fA-F]{64}$/.test(encoded) || input.startsWith('base64:')) {
      try {
        const normalized = encoded.replace(/-/g, '+').replace(/_/g, '/');
        key = Buffer.from(normalized, 'base64');
      } catch {
        key = null;
      }
    } else {
      key = Buffer.from(encoded, 'hex');
    }
  }
  if (!key || key.length !== 32) {
    throw new AgentError('INVALID_MASTER_KEY', '主密钥使用 hex:64位十六进制 或 base64:32字节Base64');
  }
  // Reject non-canonical/truncated Base64 silently decoding to unexpected bytes.
  if (!input.startsWith('hex:') && !/^[0-9a-fA-F]{64}$/.test(input)) {
    const encoded = input.startsWith('base64:') ? input.slice(7) : input;
    const canonicalInput = encoded.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/g, '');
    const canonicalOutput = key.toString('base64').replace(/=+$/g, '');
    if (canonicalInput !== canonicalOutput) throw new AgentError('INVALID_MASTER_KEY', 'Base64 主密钥编码无效');
  }
  return key;
}

export function assertVersionId(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value) || value === '.' || value === '..') {
    throw new AgentError('INVALID_VERSION_ID', 'versionId/runId 只能包含安全 ASCII 字符，最长 128 字节');
  }
  return value;
}

export function encryptionContext({ nodeId = '', taskId = '', runId, versionId = runId, role, relativePath = '' }) {
  assertVersionId(runId);
  assertVersionId(versionId);
  if (versionId !== runId) throw new AgentError('INVALID_VERSION_ID', 'versionId 必须等于 runId');
  if (!['file', 'manifest'].includes(role)) throw new AgentError('INVALID_FORMAT', '未知对象角色');
  return {
    format: 'backup-format/1',
    nodeId: String(nodeId || ''),
    taskId: String(taskId || ''),
    runId,
    versionId,
    role,
    relativePath,
  };
}

export function aadFor(context) {
  return Buffer.from(JSON.stringify(context), 'utf8');
}

export function deriveObjectKey(dek, context) {
  return Buffer.from(hkdfSync('sha256', dek, context.runId, JSON.stringify({ ...context, usage: 'object-key' }), 32));
}

function descriptorAad(context, manifestDigest) {
  return Buffer.from(JSON.stringify({
    format: 'backup-descriptor/1',
    nodeId: context.nodeId,
    taskId: context.taskId,
    runId: context.runId,
    versionId: context.versionId,
    manifestDigest,
  }));
}

export function wrapDataKey(masterKey, dek, context, manifestDigest) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv(KEY_ALGORITHM, masterKey, nonce);
  cipher.setAAD(descriptorAad(context, manifestDigest));
  const ciphertext = Buffer.concat([cipher.update(dek), cipher.final()]);
  return {
    algorithm: KEY_ALGORITHM,
    nonce: nonce.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

export function unwrapDataKey(masterKey, wrapped, context, manifestDigest) {
  try {
    if (wrapped?.algorithm !== KEY_ALGORITHM) throw new AgentError('INVALID_FORMAT', '不支持的 DEK 包装算法');
    const nonce = Buffer.from(wrapped.nonce, 'base64');
    const tag = Buffer.from(wrapped.tag, 'base64');
    const ciphertext = Buffer.from(wrapped.ciphertext, 'base64');
    if (nonce.length !== 12 || tag.length !== 16 || ciphertext.length !== 32) throw new Error('无效的 DEK 包装长度');
    const decipher = createDecipheriv(KEY_ALGORITHM, masterKey, nonce);
    decipher.setAAD(descriptorAad(context, manifestDigest));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (error) {
    if (error instanceof AgentError) throw error;
    throw new AgentError('KEY_UNWRAP_FAILED', '描述符密钥解包认证失败', { cause: error });
  }
}
