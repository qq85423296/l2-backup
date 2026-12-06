import path from 'node:path';
import { lstat, mkdir, readdir, statfs } from 'node:fs/promises';
import { AgentError } from './errors.js';

async function directoryBytes(root) {
  let total = 0;
  const stack = [root];
  while (stack.length) {
    const current = stack.pop();
    const stat = await lstat(current);
    if (stat.isSymbolicLink()) throw new AgentError('SYMLINK_NOT_ALLOWED', `容量目录不得包含符号链接: ${current}`);
    if (stat.isDirectory()) {
      const children = await readdir(current);
      for (const child of children) stack.push(path.join(current, child));
    } else if (stat.isFile()) {
      total += stat.size;
    }
  }
  return total;
}

export async function assertDirectoryCapacity({ root, additionalBytes, maxBytes = Infinity, reservedBytes = 0 }) {
  if (!Number.isSafeInteger(additionalBytes) || additionalBytes < 0
    || !Number.isSafeInteger(reservedBytes) || reservedBytes < 0
    || (maxBytes !== Infinity && (!Number.isSafeInteger(maxBytes) || maxBytes < 1))) {
    throw new AgentError('INVALID_CONFIG', '容量预算参数无效');
  }
  await mkdir(root, { recursive: true, mode: 0o700 });
  const [used, fsStat] = await Promise.all([
    maxBytes === Infinity ? 0 : directoryBytes(root),
    statfs(root),
  ]);
  if (used + additionalBytes > maxBytes) {
    throw new AgentError('CAPACITY_EXCEEDED', `目录容量将超过上限 ${maxBytes} 字节，停止接受新工作`);
  }
  const free = Number(fsStat.bavail) * Number(fsStat.bsize);
  if (free - additionalBytes < reservedBytes) {
    throw new AgentError('CAPACITY_EXCEEDED', '文件系统剩余空间不足，停止接受新工作');
  }
  return { used, free, maxBytes, reservedBytes };
}
