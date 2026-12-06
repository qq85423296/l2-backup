import path from 'node:path';
import { lstat, realpath } from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import { AgentError } from './errors.js';

export function isWithin(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}

export function assertRelativePath(value, label = 'path', { allowEmpty = false } = {}) {
  if (typeof value !== 'string' || (!allowEmpty && value.length === 0) || value.includes('\0')) {
    throw new AgentError('UNSAFE_PATH', `${label} 必须是非空且无 NUL 的相对路径`);
  }
  if (value === '' && allowEmpty) return value;
  if (path.posix.isAbsolute(value) || path.win32.isAbsolute(value) || value.includes('\\')) {
    throw new AgentError('UNSAFE_PATH', `${label} 必须是安全的 POSIX 相对路径`);
  }
  const segments = value.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    throw new AgentError('UNSAFE_PATH', `${label} 不得包含空段、点段或 ..`);
  }
  if (path.posix.normalize(value) !== value) {
    throw new AgentError('UNSAFE_PATH', `${label} 不是规范化相对路径`);
  }
  return value;
}

export function safeJoin(root, relative, label = 'path') {
  assertRelativePath(relative, label);
  const resolvedRoot = path.resolve(root);
  const destination = path.resolve(resolvedRoot, ...relative.split('/'));
  if (!isWithin(resolvedRoot, destination) || destination === resolvedRoot) {
    throw new AgentError('UNSAFE_PATH', `${label} 超出允许根目录`);
  }
  return destination;
}

export async function assertNoSymlinkComponents(absolutePath) {
  const resolved = path.resolve(absolutePath);
  const { root } = path.parse(resolved);
  const relative = resolved.slice(root.length);
  let current = root;
  for (const segment of relative.split(path.sep).filter(Boolean)) {
    current = path.join(current, segment);
    let stat;
    try {
      stat = await lstat(current);
    } catch (error) {
      throw new AgentError('SOURCE_NOT_FOUND', `路径不可读取: ${current}`, { cause: error });
    }
    if (stat.isSymbolicLink()) {
      throw new AgentError('SYMLINK_NOT_ALLOWED', `拒绝符号链接路径分量: ${current}`);
    }
  }
  return resolved;
}

export async function canonicalDirectory(value, label) {
  if (typeof value !== 'string' || !path.isAbsolute(value)) {
    throw new AgentError('INVALID_CONFIG', `${label} 必须是绝对路径`);
  }
  let resolved;
  try {
    resolved = await realpath(value);
  } catch (error) {
    throw new AgentError('INVALID_CONFIG', `${label} 不存在或不可访问`, { cause: error });
  }
  const stat = await lstat(resolved);
  if (!stat.isDirectory()) throw new AgentError('INVALID_CONFIG', `${label} 不是目录`);
  return resolved;
}

export async function canonicalSourceRoots(values) {
  if (!Array.isArray(values) || values.length === 0) {
    throw new AgentError('SOURCE_ROOTS_REQUIRED', '至少配置一个源根白名单');
  }
  const roots = [];
  for (const value of values) {
    const root = await canonicalDirectory(value, 'AGENT_SOURCE_ROOTS');
    if (root === path.parse(root).root) {
      throw new AgentError('UNSAFE_SOURCE_ROOT', '源根白名单不得是文件系统根目录');
    }
    await assertNoSymlinkComponents(root);
    if (!roots.includes(root)) roots.push(root);
  }
  return roots;
}

export async function canonicalSource(sourcePath, roots) {
  if (typeof sourcePath !== 'string' || !path.isAbsolute(sourcePath) || sourcePath.includes('\0')) {
    throw new AgentError('UNSAFE_PATH', '源路径必须是绝对路径');
  }
  await assertNoSymlinkComponents(sourcePath);
  let source;
  try {
    source = await realpath(sourcePath);
  } catch (error) {
    throw new AgentError('SOURCE_NOT_FOUND', '源路径不存在', { cause: error });
  }
  const root = roots.find((candidate) => isWithin(candidate, source));
  if (!root) throw new AgentError('SOURCE_OUTSIDE_WHITELIST', `源路径不在白名单内: ${sourcePath}`);
  return { source, root };
}

export async function ensureNoSymlinkParents(root, relativeParent) {
  if (relativeParent === '' || relativeParent === '.') return;
  let current = root;
  for (const segment of relativeParent.split(path.sep).filter(Boolean)) {
    current = path.join(current, segment);
    const stat = await lstat(current);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new AgentError('UNSAFE_PATH', `恢复目标父目录不安全: ${current}`);
    }
  }
}

export function regularFileOpenFlags() {
  return fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0);
}
