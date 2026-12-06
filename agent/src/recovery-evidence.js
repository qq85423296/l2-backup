import path from 'node:path';
import { createReadStream } from 'node:fs';
import { lstat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { AgentError } from './errors.js';
import { assertNoSymlinkComponents, safeJoin } from './paths.js';

async function restoredRoot(restoreRoot, targetPath) {
  const target = safeJoin(restoreRoot, targetPath, 'targetPath');
  await assertNoSymlinkComponents(target);
  const stat = await lstat(target);
  if (!stat.isDirectory()) throw new AgentError('RESTORE_NOT_FOUND', '暂存恢复目标不是目录');
  return target;
}

async function regularFile(root, relative, label) {
  const absolute = safeJoin(root, relative, label);
  await assertNoSymlinkComponents(absolute);
  const stat = await lstat(absolute);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new AgentError('EVIDENCE_FILE_INVALID', `${label} 必须是暂存区内的普通文件`);
  return { absolute, stat };
}

async function sqliteEvidence(root, input) {
  if (typeof input?.databasePath !== 'string') throw new AgentError('INVALID_COMMAND', 'SQLite 验证需要 databasePath');
  const { absolute, stat } = await regularFile(root, input.databasePath, 'databasePath');
  let db;
  try {
    db = new DatabaseSync(absolute, { readOnly: true });
    db.exec('PRAGMA query_only=ON');
    const rows = db.prepare('PRAGMA integrity_check').all();
    const findings = rows.map((row) => String(row.integrity_check));
    const passed = findings.length > 0 && findings.every((finding) => finding === 'ok');
    return {
      result: passed ? 'PASS' : 'FAIL',
      report: { type: 'sqlite-integrity', databasePath: input.databasePath, sizeBytes: stat.size, integrityCheck: findings, readOnly: true },
    };
  } finally {
    db?.close();
  }
}

async function sha256File(absolute) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(absolute)) hash.update(chunk);
  return `sha256:${hash.digest('hex')}`;
}

async function websiteEvidence(root, input) {
  if (!Array.isArray(input?.files) || input.files.length === 0 || input.files.length > 1000) {
    throw new AgentError('INVALID_COMMAND', '网站结构验证需要 1–1000 个相对文件路径');
  }
  const files = [];
  for (const relative of new Set(input.files)) {
    const { absolute, stat } = await regularFile(root, relative, 'files[]');
    files.push({ path: relative, sizeBytes: stat.size, sha256: await sha256File(absolute) });
  }
  return {
    result: 'PASS',
    report: { type: 'website-structure', files, checkedFileCount: files.length, note: '仅证明指定暂存文件存在且已读取并计算摘要，不等于网站业务验收' },
  };
}

export async function executeRecoveryEvidence({ restoreRoot, targetPath, evidenceType, input }) {
  const root = await restoredRoot(restoreRoot, targetPath);
  if (evidenceType === 'sqlite-integrity') return sqliteEvidence(root, input);
  if (evidenceType === 'website-structure') return websiteEvidence(root, input);
  throw new AgentError('UNSUPPORTED_EVIDENCE_TYPE', `不支持的恢复验证类型: ${evidenceType}`);
}
