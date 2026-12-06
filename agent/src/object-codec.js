import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { open } from 'node:fs/promises';
import { Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGzip, createGunzip } from 'node:zlib';
import { AgentError } from './errors.js';
import { aadFor, deriveObjectKey, KEY_ALGORITHM } from './crypto.js';

// Storage-agnostic seal/open primitives shared by every Provider. Nothing in
// this module knows about local directories, digests-as-paths, or remote
// references: callers own where bytes live and how they are located.
const MAGIC = Buffer.from('YDYOBJ1\0', 'utf8');
const KIND_OFFSET = 8;
const NONCE_OFFSET = 12;
const NONCE_SIZE = 12;
const TAG_OFFSET = 24;
const TAG_SIZE = 16;
export const OBJECT_HEADER_SIZE = 40;
const ROLE_KIND = { file: 1, manifest: 2 };
const KIND_ROLE = { 1: 'file', 2: 'manifest' };

function hashPassThrough(hash, onBytes) {
  let size = 0;
  return new Transform({
    transform(chunk, encoding, callback) {
      hash.update(chunk);
      size += chunk.length;
      onBytes?.(size);
      callback(null, chunk);
    },
  });
}

function mapDecodeError(error, digest) {
  if (error instanceof AgentError) return error;
  return new AgentError('OBJECT_DECODE_FAILED', `对象解密、认证或 gunzip 失败: ${digest}`, { cause: error });
}

function assertContext(context) {
  if (!ROLE_KIND[context?.role]) throw new AgentError('INVALID_FORMAT', '对象加密上下文角色无效');
}

/**
 * Encrypt+gzip `input` into a new sealed object file at `temporaryFile`.
 * The caller must supply a path inside a private temporary directory; this
 * function creates it exclusively (`wx`, 0600) and fsyncs before returning.
 * It never publishes: moving bytes into durable storage is the Provider's job.
 */
export async function sealObject({ input, dek, context, temporaryFile }) {
  assertContext(context);
  if (typeof temporaryFile !== 'string' || !temporaryFile) throw new AgentError('INVALID_CONFIG', '封存对象需要临时文件路径');
  const nonce = randomBytes(NONCE_SIZE);
  const key = deriveObjectKey(dek, context);
  const cipher = createCipheriv(KEY_ALGORITHM, key, nonce);
  cipher.setAAD(aadFor(context));
  const gzip = createGzip({ level: 6 });
  const plaintextHash = createHash('sha256');
  let plaintextSize = 0;
  const meter = hashPassThrough(plaintextHash, (size) => { plaintextSize = size; });
  let handle;
  let output;
  try {
    handle = await open(temporaryFile, 'wx', 0o600);
    const header = Buffer.alloc(OBJECT_HEADER_SIZE);
    MAGIC.copy(header, 0);
    header.writeUInt8(ROLE_KIND[context.role], KIND_OFFSET);
    nonce.copy(header, NONCE_OFFSET);
    await handle.write(header, 0, header.length, 0);
    output = handle.createWriteStream({ autoClose: false, start: OBJECT_HEADER_SIZE });
    await pipeline(input, meter, gzip, cipher, output);
    const tag = cipher.getAuthTag();
    await handle.write(tag, 0, tag.length, TAG_OFFSET);
    await handle.sync();
    // FileHandle streams with autoClose:false retain their handle reference
    // even after end/finish. Destroy them before FileHandle.close().
    output.destroy();
    await handle.close();
    handle = undefined;
    const ciphertextHash = createHash('sha256');
    let ciphertextSize = 0;
    const { createReadStream } = await import('node:fs');
    for await (const chunk of createReadStream(temporaryFile)) {
      ciphertextHash.update(chunk);
      ciphertextSize += chunk.length;
    }
    return {
      temporaryFile,
      ciphertextDigest: `sha256:${ciphertextHash.digest('hex')}`,
      ciphertextSize,
      plaintextDigest: `sha256:${plaintextHash.digest('hex')}`,
      plaintextSize,
    };
  } catch (error) {
    output?.destroy();
    await handle?.close().catch(() => {});
    throw error;
  } finally {
    output?.destroy();
    key.fill(0);
  }
}

/**
 * Read a sealed object file end-to-end, verify its full ciphertext SHA-256 and
 * size against caller expectations, then AES-GCM/gunzip it into `output` while
 * hashing the plaintext. A truncated, appended, or same-size-mutated object is
 * rejected before any plaintext is trusted.
 */
export async function readSealedObject({
  file,
  dek,
  context,
  expectedDigest,
  expectedSize,
  output,
  maxPlaintextBytes,
}) {
  assertContext(context);
  let handle;
  let hashInput;
  let decryptInput;
  try {
    handle = await open(file, 'r');
    const stat = await handle.stat();
    if (!stat.isFile()) throw new AgentError('INVALID_FORMAT', 'Provider 对象不是普通文件');
    if (expectedSize !== undefined && stat.size !== expectedSize) {
      throw new AgentError('CHECKSUM_MISMATCH', `对象大小不匹配: ${expectedDigest}`);
    }
    const ciphertextHash = createHash('sha256');
    const hashing = hashPassThrough(ciphertextHash);
    hashInput = handle.createReadStream({ autoClose: false, start: 0 });
    await pipeline(hashInput, hashing, new Writable({
      write(chunk, encoding, callback) { callback(); },
    }));
    const actualDigest = `sha256:${ciphertextHash.digest('hex')}`;
    if (actualDigest !== expectedDigest || stat.size !== (await handle.stat()).size) {
      throw new AgentError('CHECKSUM_MISMATCH', `Provider 对象完整回读摘要不匹配: ${expectedDigest}`);
    }

    const header = Buffer.alloc(OBJECT_HEADER_SIZE);
    const { bytesRead } = await handle.read(header, 0, OBJECT_HEADER_SIZE, 0);
    if (bytesRead !== OBJECT_HEADER_SIZE || !header.subarray(0, MAGIC.length).equals(MAGIC)) {
      throw new AgentError('INVALID_FORMAT', '对象头无效或被截断');
    }
    if (header[9] !== 0 || header[10] !== 0 || header[11] !== 0) {
      throw new AgentError('INVALID_FORMAT', '对象头保留位必须为零');
    }
    if (KIND_ROLE[header.readUInt8(KIND_OFFSET)] !== context.role) {
      throw new AgentError('INVALID_FORMAT', '对象角色与加密上下文不匹配');
    }
    const nonce = header.subarray(NONCE_OFFSET, NONCE_OFFSET + NONCE_SIZE);
    const tag = header.subarray(TAG_OFFSET, TAG_OFFSET + TAG_SIZE);
    const key = deriveObjectKey(dek, context);
    try {
      const decipher = createDecipheriv(KEY_ALGORITHM, key, nonce);
      decipher.setAAD(aadFor(context));
      decipher.setAuthTag(tag);
      const plaintextHash = createHash('sha256');
      let plaintextSize = 0;
      const meter = hashPassThrough(plaintextHash, (size) => {
        plaintextSize = size;
        if (maxPlaintextBytes !== undefined && size > maxPlaintextBytes) {
          throw new AgentError('LIMIT_EXCEEDED', '解密清单超过大小上限');
        }
      });
      decryptInput = handle.createReadStream({ autoClose: false, start: OBJECT_HEADER_SIZE });
      await pipeline(
        decryptInput,
        decipher,
        createGunzip(),
        meter,
        output,
      );
      decryptInput.destroy();
      hashInput.destroy();
      return {
        plaintextDigest: `sha256:${plaintextHash.digest('hex')}`,
        plaintextSize,
        ciphertextDigest: actualDigest,
        ciphertextSize: stat.size,
      };
    } finally {
      key.fill(0);
    }
  } catch (error) {
    throw mapDecodeError(error, expectedDigest);
  } finally {
    hashInput?.destroy();
    decryptInput?.destroy();
    await handle?.close().catch(() => {});
  }
}

/** Verify an object without retaining plaintext. */
export async function verifySealedObject(options) {
  return readSealedObject({
    ...options,
    output: new Writable({ write(chunk, encoding, callback) { callback(); } }),
  });
}

/**
 * Store an unencrypted object without compression or key material. This is the
 * plaintext counterpart to sealObject; callers still get a full SHA-256 and
 * byte count for content-verified readback and restore.
 */
export async function storePlaintextObject({ input, temporaryFile, maxBytes = Number.MAX_SAFE_INTEGER }) {
  if (typeof temporaryFile !== 'string' || !temporaryFile) {
    throw new AgentError('INVALID_CONFIG', '明文对象需要临时文件路径');
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new AgentError('INVALID_CONFIG', '明文对象大小上限无效');
  }
  const hash = createHash('sha256');
  let size = 0;
  const meter = new Transform({
    transform(chunk, _encoding, callback) {
      size += chunk.length;
      if (size > maxBytes) {
        callback(new AgentError('LIMIT_EXCEEDED', '明文对象超过大小上限'));
        return;
      }
      hash.update(chunk);
      callback(null, chunk);
    },
  });
  let handle;
  let output;
  try {
    handle = await open(temporaryFile, 'wx', 0o600);
    output = handle.createWriteStream({ autoClose: false, start: 0 });
    await pipeline(input, meter, output);
    await handle.sync();
    output.destroy();
    await handle.close();
    handle = undefined;
    return {
      temporaryFile,
      plaintextDigest: `sha256:${hash.digest('hex')}`,
      plaintextSize: size,
    };
  } catch (error) {
    output?.destroy();
    await handle?.close().catch(() => {});
    throw error;
  } finally {
    output?.destroy();
  }
}

/** Read a plaintext object end-to-end, enforcing its size, SHA-256 and budget. */
export async function readPlaintextObject({
  file, expectedDigest, expectedSize, output, maxBytes = Number.MAX_SAFE_INTEGER,
}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new AgentError('INVALID_CONFIG', '明文对象大小上限无效');
  }
  let handle;
  let input;
  try {
    handle = await open(file, 'r');
    const before = await handle.stat();
    if (!before.isFile()) throw new AgentError('INVALID_FORMAT', 'Provider 明文对象不是普通文件');
    if (before.size > maxBytes) throw new AgentError('LIMIT_EXCEEDED', 'Provider 明文对象超过大小上限');
    if (expectedSize !== undefined && before.size !== expectedSize) {
      throw new AgentError('CHECKSUM_MISMATCH', `明文对象大小不匹配: ${expectedDigest}`);
    }
    const hash = createHash('sha256');
    let size = 0;
    const meter = new Transform({
      transform(chunk, _encoding, callback) {
        size += chunk.length;
        if (size > maxBytes || (expectedSize !== undefined && size > expectedSize)) {
          callback(new AgentError('LIMIT_EXCEEDED', 'Provider 明文对象实际数据超过大小上限'));
          return;
        }
        hash.update(chunk);
        callback(null, chunk);
      },
    });
    input = handle.createReadStream({ autoClose: false, start: 0 });
    await pipeline(input, meter, output);
    const after = await handle.stat();
    const digest = `sha256:${hash.digest('hex')}`;
    if (size !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs
      || after.ctimeMs !== before.ctimeMs || (expectedSize !== undefined && size !== expectedSize)
      || digest !== expectedDigest) {
      throw new AgentError('CHECKSUM_MISMATCH', `Provider 明文对象完整回读摘要不匹配: ${expectedDigest}`);
    }
    return { plaintextDigest: digest, plaintextSize: size, ciphertextDigest: digest, ciphertextSize: size };
  } finally {
    input?.destroy();
    await handle?.close().catch(() => {});
  }
}

export async function verifyPlaintextObject(options) {
  return readPlaintextObject({
    ...options,
    output: new Writable({ write(chunk, encoding, callback) { callback(); } }),
  });
}

export async function readPlaintextObjectToBuffer(options) {
  const chunks = [];
  const result = await readPlaintextObject({
    ...options,
    output: new Writable({
      write(chunk, encoding, callback) {
        chunks.push(Buffer.from(chunk));
        callback();
      },
    }),
  });
  return { ...result, value: Buffer.concat(chunks) };
}

/** Verify and buffer a small object (manifests only). */
export async function readSealedObjectToBuffer(options) {
  // Buffered manifests are bounded by readSealedObject's plaintext limit.
  const chunks = [];
  const result = await readSealedObject({
    ...options,
    output: new Writable({
      write(chunk, encoding, callback) {
        chunks.push(Buffer.from(chunk));
        callback();
      },
    }),
  });
  return { ...result, value: Buffer.concat(chunks) };
}