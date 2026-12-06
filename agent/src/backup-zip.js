import path from 'node:path';
import { createReadStream } from 'node:fs';
import { lstat, mkdir, open, rename, rm } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { deflateRawSync, createInflateRaw } from 'node:zlib';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { AgentError } from './errors.js';

const LOCAL_HEADER = 0x04034b50;
const CENTRAL_HEADER = 0x02014b50;
const EOCD = 0x06054b50;
const ZIP64_EOCD = 0x06064b50;
const ZIP64_LOCATOR = 0x07064b50;
const UINT16_MAX = 0xffff;
const UINT32_MAX = 0xffffffff;
const MAX_ENTRIES = 10_000;
const MAX_ENTRY_NAME_BYTES = 1024;
const MAX_CENTRAL_BYTES = 16 * 1024 * 1024;
const MAX_DESCRIPTOR_BYTES = 1024 * 1024;
const DOS_DATE_1980_01_01 = 0x21;
const OBJECT_NAME = /^(?:manifest-)?[0-9a-f]{64}\.bin$/;
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

const CRC_TABLE = new Uint32Array(256);
for (let value = 0; value < 256; value += 1) {
  let crc = value;
  for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
  CRC_TABLE[value] = crc >>> 0;
}

class Crc32 {
  constructor() { this.value = 0xffffffff; }

  update(chunk) {
    let crc = this.value;
    for (const byte of chunk) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
    this.value = crc >>> 0;
  }

  final() { return (this.value ^ 0xffffffff) >>> 0; }
}

function invalid(message, cause) {
  return new AgentError('INVALID_FORMAT', message, cause ? { cause } : {});
}

function safeInteger(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) throw invalid(`${label} 超出 ZIP 可安全表示范围`);
  return value;
}

function uint64(buffer, offset, label) {
  const value = buffer.readBigUInt64LE(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw invalid(`${label} 超出 ZIP 可安全表示范围`);
  return Number(value);
}

function writeUint64(buffer, offset, value) {
  safeInteger(value, 'ZIP64 数值');
  buffer.writeBigUInt64LE(BigInt(value), offset);
}

async function readExact(handle, length, position, label = 'ZIP 数据') {
  safeInteger(length, label);
  safeInteger(position, label);
  const buffer = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    const { bytesRead } = await handle.read(buffer, offset, length - offset, position + offset);
    if (bytesRead === 0) throw invalid(`${label} 被截断`);
    offset += bytesRead;
  }
  return buffer;
}

export function validateBackupEntryName(name) {
  if (typeof name !== 'string' || name.length === 0 || Buffer.byteLength(name) > MAX_ENTRY_NAME_BYTES
    || name.includes('\\') || /[\u0000-\u001f\u007f]/.test(name) || name.startsWith('/')) {
    throw new AgentError('UNSAFE_PATH', 'ZIP 条目名称无效');
  }
  const segments = name.split('/');
  if (segments.some((segment) => !segment || segment === '.' || segment === '..')) {
    throw new AgentError('UNSAFE_PATH', 'ZIP 条目包含不安全路径段');
  }
  const sealedObject = segments.length === 2 && segments[0] === 'objects' && OBJECT_NAME.test(segments[1]);
  const plaintextFile = segments.length >= 2 && segments[0] === 'files';
  if (!['descriptor.json', 'manifest.json'].includes(name) && !sealedObject && !plaintextFile) {
    throw invalid(`ZIP 包含未知备份条目: ${name}`);
  }
  return name;
}

function decodeEntryName(bytes) {
  try {
    return validateBackupEntryName(utf8Decoder.decode(bytes));
  } catch (error) {
    if (error instanceof AgentError) throw error;
    throw invalid('ZIP 条目名称不是有效 UTF-8', error);
  }
}

function localHeader(entry) {
  const zip64 = entry.size >= UINT32_MAX || entry.compressedSize >= UINT32_MAX;
  const nameBytes = Buffer.from(entry.name, 'utf8');
  const extra = zip64 ? Buffer.alloc(20) : Buffer.alloc(0);
  if (zip64) {
    extra.writeUInt16LE(0x0001, 0);
    extra.writeUInt16LE(16, 2);
    writeUint64(extra, 4, entry.size);
    writeUint64(extra, 12, entry.compressedSize);
  }
  const header = Buffer.alloc(30);
  header.writeUInt32LE(LOCAL_HEADER, 0);
  header.writeUInt16LE(zip64 ? 45 : 20, 4);
  header.writeUInt16LE(0x0800, 6); // UTF-8 names; sizes/CRC are known before streaming.
  header.writeUInt16LE(entry.method, 8);
  header.writeUInt16LE(0, 10);
  header.writeUInt16LE(DOS_DATE_1980_01_01, 12);
  header.writeUInt32LE(entry.crc, 14);
  header.writeUInt32LE(zip64 ? UINT32_MAX : entry.compressedSize, 18);
  header.writeUInt32LE(zip64 ? UINT32_MAX : entry.size, 22);
  header.writeUInt16LE(nameBytes.length, 26);
  header.writeUInt16LE(extra.length, 28);
  return { zip64, nameBytes, extra, header };
}

function centralHeader(entry) {
  const local = localHeader(entry);
  const zip64 = local.zip64 || entry.offset >= UINT32_MAX;
  const extra = zip64 ? Buffer.alloc(28) : Buffer.alloc(0);
  if (zip64) {
    // Setting all three sentinel fields makes the extra-field order explicit:
    // uncompressed, compressed, then local-header offset.
    extra.writeUInt16LE(0x0001, 0);
    extra.writeUInt16LE(24, 2);
    writeUint64(extra, 4, entry.size);
    writeUint64(extra, 12, entry.compressedSize);
    writeUint64(extra, 20, entry.offset);
  }
  const header = Buffer.alloc(46);
  header.writeUInt32LE(CENTRAL_HEADER, 0);
  header.writeUInt16LE(0x031e, 4); // Unix, ZIP 3.0; no POSIX restore semantics are implied.
  header.writeUInt16LE(zip64 ? 45 : 20, 6);
  header.writeUInt16LE(0x0800, 8);
  header.writeUInt16LE(entry.method, 10);
  header.writeUInt16LE(0, 12);
  header.writeUInt16LE(DOS_DATE_1980_01_01, 14);
  header.writeUInt32LE(entry.crc, 16);
  header.writeUInt32LE(zip64 ? UINT32_MAX : entry.compressedSize, 20);
  header.writeUInt32LE(zip64 ? UINT32_MAX : entry.size, 24);
  header.writeUInt16LE(local.nameBytes.length, 28);
  header.writeUInt16LE(extra.length, 30);
  header.writeUInt16LE(0, 32);
  header.writeUInt16LE(0, 34);
  header.writeUInt16LE(0, 36);
  header.writeUInt32LE(0, 38);
  header.writeUInt32LE(zip64 ? UINT32_MAX : entry.offset, 42);
  return Buffer.concat([header, local.nameBytes, extra]);
}

async function scanSource(entry) {
  const before = await lstat(entry.sourcePath);
  if (!before.isFile() || before.isSymbolicLink()) throw new AgentError('LOCAL_STAGING_MISSING', 'ZIP 输入不是普通封存文件');
  if (entry.expectedSize !== undefined && before.size !== entry.expectedSize) {
    throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 输入封存对象大小已改变');
  }
  const crc = new Crc32();
  const hash = createHash('sha256');
  let size = 0;
  for await (const chunk of createReadStream(entry.sourcePath)) {
    crc.update(chunk);
    hash.update(chunk);
    size += chunk.length;
    safeInteger(size, 'ZIP 条目大小');
  }
  const after = await lstat(entry.sourcePath);
  if (after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) {
    throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 输入在读取期间发生变化');
  }
  const digest = `sha256:${hash.digest('hex')}`;
  if (entry.expectedDigest !== undefined && digest !== entry.expectedDigest) {
    throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 输入封存对象 SHA-256 已改变');
  }
  entry.size = size;
  entry.compressedSize = size;
  entry.crc = crc.final();
  if (entry.expectedDigest === undefined) entry.expectedDigest = digest;
}

/**
 * Builds a backup ZIP atomically. Encrypted .bin objects and plaintext original
 * files are streamed with STORE; only the bounded JSON descriptor is compressed
 * in memory. `entries` accepts full validated plaintext paths, while the legacy
 * `objects` argument retains the objects/<digest>.bin grammar byte-for-byte.
 */
export async function createBackupZip({ outputFile, descriptor, objects, entries: suppliedEntries }) {
  if (typeof outputFile !== 'string' || !path.isAbsolute(outputFile)) {
    throw new AgentError('INVALID_CONFIG', 'ZIP 输出必须是绝对路径');
  }
  const inputObjects = suppliedEntries !== undefined ? suppliedEntries : objects;
  if (!descriptor || typeof descriptor !== 'object' || !Array.isArray(inputObjects) || inputObjects.length === 0
    || inputObjects.length + 1 > MAX_ENTRIES) {
    throw new AgentError('INVALID_CONFIG', 'ZIP 需要描述符和至少一个文件或封存对象');
  }
  const descriptorBytes = Buffer.from(JSON.stringify(descriptor), 'utf8');
  if (descriptorBytes.length > MAX_DESCRIPTOR_BYTES) throw new AgentError('LIMIT_EXCEEDED', 'ZIP 描述符超过 1 MiB');
  const descriptorCrc = new Crc32();
  descriptorCrc.update(descriptorBytes);
  const compressedDescriptor = deflateRawSync(descriptorBytes);
  const entries = [{
    name: 'descriptor.json', method: 8, size: descriptorBytes.length,
    compressedSize: compressedDescriptor.length, compressed: compressedDescriptor,
    crc: descriptorCrc.final(),
  }];
  const names = new Set(entries.map((entry) => entry.name));
  for (const object of inputObjects) {
    const name = suppliedEntries !== undefined ? object?.name : `objects/${object?.name}`;
    validateBackupEntryName(name);
    if (names.has(name)) throw invalid(`ZIP 条目重复: ${name}`);
    if (typeof object.sourcePath !== 'string' || !path.isAbsolute(object.sourcePath)) {
      throw new AgentError('INVALID_CONFIG', 'ZIP 封存对象需要绝对 sourcePath');
    }
    names.add(name);
    const entry = {
      name, method: 0, sourcePath: object.sourcePath,
      expectedSize: object.expectedSize, expectedDigest: object.expectedDigest,
    };
    await scanSource(entry);
    entries.push(entry);
  }

  await mkdir(path.dirname(outputFile), { recursive: true, mode: 0o700 });
  const temporary = path.join(path.dirname(outputFile), `.${path.basename(outputFile)}.${process.pid}.${randomUUID()}.tmp`);
  let handle;
  let offset = 0;
  const packageHash = createHash('sha256');
  const write = async (value) => {
    let written = 0;
    while (written < value.length) {
      const result = await handle.write(value, written, value.length - written, offset + written);
      if (result.bytesWritten === 0) throw new Error('ZIP 写入没有进展');
      written += result.bytesWritten;
    }
    packageHash.update(value);
    offset += value.length;
    safeInteger(offset, 'ZIP 包大小');
  };
  try {
    handle = await open(temporary, 'wx', 0o600);
    for (const entry of entries) {
      entry.offset = offset;
      const local = localHeader(entry);
      await write(local.header);
      await write(local.nameBytes);
      await write(local.extra);
      if (entry.compressed) {
        await write(entry.compressed);
        continue;
      }
      const crc = new Crc32();
      const hash = createHash('sha256');
      let size = 0;
      for await (const chunk of createReadStream(entry.sourcePath)) {
        crc.update(chunk);
        hash.update(chunk);
        size += chunk.length;
        if (size > entry.size) throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 输入在打包期间增长');
        await write(chunk);
      }
      if (size !== entry.size || crc.final() !== entry.crc || `sha256:${hash.digest('hex')}` !== entry.expectedDigest) {
        throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 输入在打包期间发生变化');
      }
    }
    const centralOffset = offset;
    for (const entry of entries) await write(centralHeader(entry));
    const centralSize = offset - centralOffset;
    const needsZip64 = centralOffset >= UINT32_MAX || centralSize >= UINT32_MAX || entries.length >= UINT16_MAX;
    let zip64Offset = null;
    if (needsZip64) {
      zip64Offset = offset;
      const record = Buffer.alloc(56);
      record.writeUInt32LE(ZIP64_EOCD, 0);
      record.writeBigUInt64LE(44n, 4);
      record.writeUInt16LE(45, 12);
      record.writeUInt16LE(45, 14);
      record.writeUInt32LE(0, 16);
      record.writeUInt32LE(0, 20);
      writeUint64(record, 24, entries.length);
      writeUint64(record, 32, entries.length);
      writeUint64(record, 40, centralSize);
      writeUint64(record, 48, centralOffset);
      await write(record);
      const locator = Buffer.alloc(20);
      locator.writeUInt32LE(ZIP64_LOCATOR, 0);
      locator.writeUInt32LE(0, 4);
      writeUint64(locator, 8, zip64Offset);
      locator.writeUInt32LE(1, 16);
      await write(locator);
    }
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(EOCD, 0);
    eocd.writeUInt16LE(0, 4);
    eocd.writeUInt16LE(0, 6);
    eocd.writeUInt16LE(Math.min(entries.length, UINT16_MAX), 8);
    eocd.writeUInt16LE(Math.min(entries.length, UINT16_MAX), 10);
    eocd.writeUInt32LE(needsZip64 ? UINT32_MAX : centralSize, 12);
    eocd.writeUInt32LE(needsZip64 ? UINT32_MAX : centralOffset, 16);
    eocd.writeUInt16LE(0, 20);
    await write(eocd);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temporary, outputFile);
    return { path: outputFile, size: offset, digest: `sha256:${packageHash.digest('hex')}` };
  } catch (error) {
    await handle?.close().catch(() => {});
    await rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

function zip64Values(extra, { size, compressedSize, offset, local = false }) {
  const result = { size, compressedSize, offset };
  let cursor = 0;
  while (cursor + 4 <= extra.length) {
    const id = extra.readUInt16LE(cursor);
    const length = extra.readUInt16LE(cursor + 2);
    const start = cursor + 4;
    const end = start + length;
    if (end > extra.length) throw invalid('ZIP extra 字段被截断');
    if (id === 0x0001) {
      let position = start;
      const take = (label) => {
        if (position + 8 > end) throw invalid(`ZIP64 extra 缺少 ${label}`);
        const value = uint64(extra, position, label);
        position += 8;
        return value;
      };
      if (size === UINT32_MAX) result.size = take('未压缩大小');
      if (compressedSize === UINT32_MAX) result.compressedSize = take('压缩大小');
      if (!local && offset === UINT32_MAX) result.offset = take('本地头偏移');
      return result;
    }
    cursor = end;
  }
  if (size === UINT32_MAX || compressedSize === UINT32_MAX || (!local && offset === UINT32_MAX)) {
    throw invalid('ZIP64 条目缺少扩展大小或偏移');
  }
  return result;
}

async function readCentralDirectory(handle, fileSize) {
  if (fileSize < 22) throw invalid('备份包不是有效 ZIP：缺少 EOCD');
  const tailLength = Math.min(fileSize, 22 + UINT16_MAX);
  const tailOffset = fileSize - tailLength;
  const tail = await readExact(handle, tailLength, tailOffset, 'ZIP EOCD 尾部');
  let eocdOffset = -1;
  for (let index = tail.length - 22; index >= 0; index -= 1) {
    if (tail.readUInt32LE(index) !== EOCD) continue;
    if (index + 22 + tail.readUInt16LE(index + 20) === tail.length) {
      eocdOffset = tailOffset + index;
      break;
    }
  }
  if (eocdOffset < 0) throw invalid('备份包不是有效 ZIP：找不到完整 EOCD');
  const eocd = await readExact(handle, 22, eocdOffset, 'ZIP EOCD');
  if (eocd.readUInt16LE(4) !== 0 || eocd.readUInt16LE(6) !== 0
    || eocd.readUInt16LE(8) !== eocd.readUInt16LE(10)) throw invalid('不支持多磁盘 ZIP');
  let count = eocd.readUInt16LE(10);
  let centralSize = eocd.readUInt32LE(12);
  let centralOffset = eocd.readUInt32LE(16);
  let centralBoundary = eocdOffset;
  if (count === UINT16_MAX || centralSize === UINT32_MAX || centralOffset === UINT32_MAX
    || eocd.readUInt16LE(8) === UINT16_MAX) {
    if (eocdOffset < 20) throw invalid('ZIP64 缺少定位器');
    const locator = await readExact(handle, 20, eocdOffset - 20, 'ZIP64 定位器');
    if (locator.readUInt32LE(0) !== ZIP64_LOCATOR || locator.readUInt32LE(4) !== 0
      || locator.readUInt32LE(16) !== 1) throw invalid('ZIP64 定位器无效');
    const zip64Offset = uint64(locator, 8, 'ZIP64 EOCD 偏移');
    if (zip64Offset + 56 > eocdOffset - 20) throw invalid('ZIP64 EOCD 越界');
    const record = await readExact(handle, 56, zip64Offset, 'ZIP64 EOCD');
    if (record.readUInt32LE(0) !== ZIP64_EOCD || record.readBigUInt64LE(4) !== 44n
      || record.readUInt32LE(16) !== 0 || record.readUInt32LE(20) !== 0) throw invalid('ZIP64 EOCD 无效');
    count = uint64(record, 32, 'ZIP64 条目数');
    if (uint64(record, 24, 'ZIP64 磁盘条目数') !== count) throw invalid('不支持多磁盘 ZIP64');
    centralSize = uint64(record, 40, 'ZIP64 中央目录大小');
    centralOffset = uint64(record, 48, 'ZIP64 中央目录偏移');
    centralBoundary = zip64Offset;
  }
  if (count < 1 || count > MAX_ENTRIES) throw invalid('ZIP 条目数为空或超过安全上限');
  if (centralSize > MAX_CENTRAL_BYTES) throw new AgentError('LIMIT_EXCEEDED', 'ZIP 中央目录超过安全上限');
  if (centralOffset > centralBoundary || centralSize !== centralBoundary - centralOffset) {
    throw invalid('ZIP 中央目录偏移或大小不匹配');
  }
  const central = await readExact(handle, centralSize, centralOffset, 'ZIP 中央目录');
  const entries = new Map();
  let cursor = 0;
  for (let index = 0; index < count; index += 1) {
    if (cursor + 46 > central.length || central.readUInt32LE(cursor) !== CENTRAL_HEADER) {
      throw invalid('ZIP 中央目录条目被截断');
    }
    const nameLength = central.readUInt16LE(cursor + 28);
    const extraLength = central.readUInt16LE(cursor + 30);
    const commentLength = central.readUInt16LE(cursor + 32);
    const end = cursor + 46 + nameLength + extraLength + commentLength;
    if (end > central.length) throw invalid('ZIP 中央目录名称或扩展字段被截断');
    const name = decodeEntryName(central.subarray(cursor + 46, cursor + 46 + nameLength));
    if (entries.has(name)) throw invalid(`ZIP 条目重复: ${name}`);
    const flags = central.readUInt16LE(cursor + 8);
    const method = central.readUInt16LE(cursor + 10);
    if ((flags & 0x0041) !== 0 || ![0, 8].includes(method)) throw invalid('ZIP 条目加密或压缩方法不受支持');
    if (central.readUInt16LE(cursor + 34) !== 0) throw invalid('不支持多磁盘 ZIP 条目');
    const rawSize = central.readUInt32LE(cursor + 24);
    const rawCompressedSize = central.readUInt32LE(cursor + 20);
    const rawOffset = central.readUInt32LE(cursor + 42);
    const values = zip64Values(central.subarray(cursor + 46 + nameLength, cursor + 46 + nameLength + extraLength), {
      size: rawSize, compressedSize: rawCompressedSize, offset: rawOffset,
    });
    safeInteger(values.size, 'ZIP 条目大小');
    safeInteger(values.compressedSize, 'ZIP 条目压缩大小');
    safeInteger(values.offset, 'ZIP 本地头偏移');
    if (method === 0 && values.size !== values.compressedSize) throw invalid('ZIP STORE 条目压缩大小不一致');
    if (values.offset >= centralOffset) throw invalid('ZIP 本地头位于中央目录之后');
    entries.set(name, {
      name, flags, method, crc: central.readUInt32LE(cursor + 16),
      size: values.size, compressedSize: values.compressedSize, offset: values.offset,
    });
    cursor = end;
  }
  if (cursor !== central.length || !entries.has('descriptor.json')) throw invalid('ZIP 中央目录不完整或缺少 descriptor.json');
  return { entries, centralOffset };
}

async function locateEntryData(handle, entry, centralOffset) {
  const fixed = await readExact(handle, 30, entry.offset, 'ZIP 本地头');
  if (fixed.readUInt32LE(0) !== LOCAL_HEADER) throw invalid('ZIP 本地头签名无效');
  const nameLength = fixed.readUInt16LE(26);
  const extraLength = fixed.readUInt16LE(28);
  if (nameLength > MAX_ENTRY_NAME_BYTES) throw invalid('ZIP 本地条目名称过长');
  const variable = await readExact(handle, nameLength + extraLength, entry.offset + 30, 'ZIP 本地名称和扩展字段');
  const name = decodeEntryName(variable.subarray(0, nameLength));
  if (name !== entry.name || fixed.readUInt16LE(6) !== entry.flags || fixed.readUInt16LE(8) !== entry.method) {
    throw invalid('ZIP 本地头与中央目录不匹配');
  }
  const values = zip64Values(variable.subarray(nameLength), {
    size: fixed.readUInt32LE(22), compressedSize: fixed.readUInt32LE(18), offset: 0, local: true,
  });
  const usesDataDescriptor = (entry.flags & 0x0008) !== 0;
  if (!usesDataDescriptor && (values.size !== entry.size || values.compressedSize !== entry.compressedSize)) {
    throw invalid('ZIP 本地大小与中央目录不匹配');
  }
  const dataOffset = entry.offset + 30 + nameLength + extraLength;
  if (dataOffset > centralOffset || entry.compressedSize > centralOffset - dataOffset) {
    throw invalid('ZIP 条目数据与中央目录重叠或越界');
  }
  return dataOffset;
}

/** Extracts exactly one entry with streaming inflation, CRC and SHA-256 checks. */
export async function extractBackupZipEntry({
  zipFile, entryName, outputFile, expectedSize, maxBytes = Number.MAX_SAFE_INTEGER, expectedEntries,
}) {
  validateBackupEntryName(entryName);
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new AgentError('INVALID_CONFIG', 'ZIP 解压大小上限无效');
  if (expectedSize !== undefined && (!Number.isSafeInteger(expectedSize) || expectedSize < 0)) {
    throw new AgentError('INVALID_CONFIG', 'ZIP 期望条目大小无效');
  }
  const allowed = expectedEntries === undefined ? null : new Set(expectedEntries);
  if (allowed) for (const name of allowed) validateBackupEntryName(name);
  let handle;
  let outputHandle;
  let outputCreated = false;
  let input;
  let inflater;
  let output;
  try {
    handle = await open(zipFile, 'r');
    const stat = await handle.stat();
    if (!stat.isFile()) throw invalid('备份 ZIP 不是普通文件');
    const { entries, centralOffset } = await readCentralDirectory(handle, stat.size);
    if (allowed && (entries.size !== allowed.size || [...allowed].some((name) => !entries.has(name)))) {
      throw invalid('ZIP 条目集合与备份草稿不一致');
    }
    const entry = entries.get(entryName);
    if (!entry) throw new AgentError('VERSION_NOT_FOUND', `ZIP 中不存在条目: ${entryName}`);
    if (entry.size > maxBytes) throw new AgentError('LIMIT_EXCEEDED', 'ZIP 条目超过解压大小上限');
    if (expectedSize !== undefined && entry.size !== expectedSize) {
      throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 条目未压缩大小与预期不一致');
    }
    const dataOffset = await locateEntryData(handle, entry, centralOffset);
    input = entry.compressedSize === 0 ? Readable.from([]) : handle.createReadStream({
      autoClose: false, start: dataOffset, end: dataOffset + entry.compressedSize - 1,
    });
    inflater = entry.method === 8 ? createInflateRaw() : null;
    const crc = new Crc32();
    const hash = createHash('sha256');
    let size = 0;
    const verifier = new Transform({
      transform(chunk, _encoding, callback) {
        size += chunk.length;
        if (size > maxBytes || (expectedSize !== undefined && size > expectedSize)) {
          callback(new AgentError('LIMIT_EXCEEDED', 'ZIP 条目实际解压数据超过大小上限'));
          return;
        }
        crc.update(chunk);
        hash.update(chunk);
        callback(null, chunk);
      },
    });
    outputHandle = await open(outputFile, 'wx', 0o600);
    outputCreated = true;
    output = outputHandle.createWriteStream({ autoClose: false, start: 0 });
    await pipeline(input, ...(inflater ? [inflater] : []), verifier, output);
    if (size !== entry.size || (expectedSize !== undefined && size !== expectedSize)) {
      throw new AgentError('CHECKSUM_MISMATCH', 'ZIP 条目实际大小与中央目录或预期不一致');
    }
    if (crc.final() !== entry.crc) throw new AgentError('CHECKSUM_MISMATCH', `ZIP 条目 CRC 不匹配: ${entryName}`);
    await outputHandle.sync();
    output.destroy();
    await outputHandle.close();
    outputHandle = undefined;
    return { size, digest: `sha256:${hash.digest('hex')}`, crc: entry.crc };
  } catch (error) {
    if (error instanceof AgentError) throw error;
    throw invalid('ZIP 条目解压失败或格式无效', error);
  } finally {
    input?.destroy();
    inflater?.destroy();
    output?.destroy();
    await outputHandle?.close().catch(() => {});
    await handle?.close().catch(() => {});
    if (outputCreated && outputHandle) await rm(outputFile, { force: true }).catch(() => {});
  }
}
