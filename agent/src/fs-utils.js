import path from 'node:path';
import { createReadStream, constants as fsConstants } from 'node:fs';
import { mkdir, open, readFile, rename, unlink, copyFile } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { AgentError } from './errors.js';

export async function fsyncDirectory(directory) {
  let handle;
  try {
    handle = await open(directory, 'r');
    await handle.sync();
  } catch {
    // Some platforms/filesystems do not permit directory fsync. File fsync and
    // atomic rename are still mandatory; this is best-effort directory durability.
  } finally {
    await handle?.close().catch(() => {});
  }
}

export async function atomicWriteFile(destination, data, { mode = 0o600 } = {}) {
  const directory = path.dirname(destination);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const temporary = path.join(directory, `.${path.basename(destination)}.${process.pid}.${randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(temporary, 'wx', mode);
    await handle.writeFile(data);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporary, destination);
    await fsyncDirectory(directory);
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

export async function writeJsonAtomic(destination, value, options) {
  await atomicWriteFile(destination, `${JSON.stringify(value, null, 2)}\n`, options);
}

export async function readJson(file, { missing = null, maxBytes = 16 * 1024 * 1024 } = {}) {
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return missing;
    throw error;
  }
  if (Buffer.byteLength(text) > maxBytes) throw new AgentError('INVALID_STATE', `JSON 文件过大: ${file}`);
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new AgentError('INVALID_JSON', `无法解析 JSON: ${file}`, { cause: error });
  }
}

export async function hashFile(file) {
  const hash = createHash('sha256');
  let size = 0;
  for await (const chunk of createReadStream(file)) {
    hash.update(chunk);
    size += chunk.length;
  }
  return { digest: `sha256:${hash.digest('hex')}`, size };
}

export async function pathLstat(file) {
  const { lstat } = await import('node:fs/promises');
  try {
    return await lstat(file);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

/**
 * Copy a file into `directory` as a hidden temporary file while hashing the
 * bytes, fsync it, then atomically rename it to `directory/name`. The digest
 * is compared with `expectedSha256` when provided. `existing` controls what
 * happens when the destination already exists: 'skip' keeps an identical
 * file and throws TARGET_EXISTS on a different digest; 'fail' always throws.
 */
export async function copyFileVerified(source, directory, name, {
  expectedSha256 = null, expectedSizeBytes = null, existing = 'skip', mode = 0o600,
} = {}) {
  if (name.includes('/') || name === '' || name === '.' || name === '..') {
    throw new AgentError('UNSAFE_PATH', '落盘文件名必须是安全单段');
  }
  const destination = path.join(directory, name);
  const temporary = path.join(directory, `.${name}.${process.pid}.${randomUUID()}.part`);
  let handle;
  try {
    const current = await pathLstat(destination);
    if (current) {
      if (!current.isFile() || current.isSymbolicLink()) {
        throw new AgentError('TARGET_EXISTS', '下载目标已存在且不是普通文件，拒绝覆盖');
      }
      if (existing === 'fail') throw new AgentError('TARGET_EXISTS', '下载目标已存在，拒绝覆盖');
      const hashed = await hashFile(destination);
      if (expectedSha256 && hashed.digest === expectedSha256
        && (expectedSizeBytes === null || hashed.size === expectedSizeBytes)) {
        return { path: destination, sizeBytes: hashed.size, sha256: hashed.digest, existed: true };
      }
      if (expectedSha256 && hashed.digest !== expectedSha256) {
        throw new AgentError('TARGET_EXISTS', '下载目标已存在且内容不同，拒绝覆盖');
      }
      if (!expectedSha256) throw new AgentError('TARGET_EXISTS', '下载目标已存在且没有可比对摘要，拒绝覆盖');
      return { path: destination, sizeBytes: hashed.size, sha256: hashed.digest, existed: true };
    }
    const hash = createHash('sha256');
    let size = 0;
    handle = await open(temporary, 'wx', mode);
    const stream = createReadStream(source);
    try {
      for await (const chunk of stream) {
        hash.update(chunk);
        size += chunk.length;
        await handle.writeFile(chunk);
      }
    } finally {
      stream.destroy();
    }
    await handle.sync();
    await handle.close();
    handle = undefined;
    const digest = `sha256:${hash.digest('hex')}`;
    if (expectedSizeBytes !== null && size !== expectedSizeBytes) {
      throw new AgentError('CHECKSUM_MISMATCH', '下载副本大小与预期不一致');
    }
    if (expectedSha256 && digest !== expectedSha256) {
      throw new AgentError('CHECKSUM_MISMATCH', '下载副本 SHA-256 与预期不一致');
    }
    // 同目录 rename 保证原子落盘；COPYFILE_EXCL 语义由上面的存在检查承担。
    try {
      await rename(temporary, destination);
    } catch (error) {
      if (error?.code === 'EEXIST' || error?.code === 'EPERM') {
        await copyFile(temporary, destination, fsConstants.COPYFILE_EXCL);
      } else {
        throw error;
      }
    }
    await fsyncDirectory(directory);
    return { path: destination, sizeBytes: size, sha256: digest, existed: false };
  } catch (error) {
    await handle?.close().catch(() => {});
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

export function sleep(milliseconds, signal) {
  if (milliseconds <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(done, milliseconds);
    function done() {
      signal?.removeEventListener('abort', aborted);
      resolve();
    }
    function aborted() {
      clearTimeout(timer);
      reject(new AgentError('ABORTED', '操作已中止'));
    }
    if (signal) {
      if (signal.aborted) aborted();
      else signal.addEventListener('abort', aborted, { once: true });
    }
  });
}
