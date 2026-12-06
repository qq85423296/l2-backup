import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';
import { mkdir, mkdtemp, open, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createBackupZip, extractBackupZipEntry } from '../src/backup-zip.js';

const CRC_TABLE = new Uint32Array(256);
for (let value = 0; value < 256; value += 1) {
  let crc = value;
  for (let bit = 0; bit < 8; bit += 1) crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
  CRC_TABLE[value] = crc >>> 0;
}
function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function objectName(bytes, manifest = false) { return `${manifest ? 'manifest-' : ''}${digest(bytes)}.bin`; }

async function fixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-backup-zip-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  return { base, zip: path.join(base, 'backup.zip') };
}

function rawZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const stored = entry.method === 8 ? deflateRawSync(entry.bytes) : entry.bytes;
    const size = entry.declaredSize ?? entry.bytes.length;
    const crc = entry.crc ?? crc32(entry.bytes);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(entry.method || 0, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(stored.length, 18);
    local.writeUInt32LE(size, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, stored);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(entry.method || 0, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(stored.length, 20);
    central.writeUInt32LE(size, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(Buffer.concat([central, name]));
    offset += local.length + name.length + stored.length;
  }
  const centralOffset = offset;
  const centralBytes = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBytes.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  return Buffer.concat([...locals, centralBytes, eocd]);
}

test('ZIP roundtrip streams descriptor DEFLATE and nested encrypted STORE entries', async (t) => {
  const f = await fixture(t);
  const encrypted = randomBytes(256 * 1024);
  const manifest = randomBytes(32 * 1024);
  const sourceA = path.join(f.base, 'a.bin');
  const sourceB = path.join(f.base, 'manifest.bin');
  await writeFile(sourceA, encrypted);
  await writeFile(sourceB, manifest);
  const descriptor = { format: 'backup-descriptor/1', runId: 'run-zip', nested: { public: '元数据' } };
  const receipt = await createBackupZip({
    outputFile: f.zip,
    descriptor,
    objects: [
      { name: objectName(encrypted), sourcePath: sourceA, expectedSize: encrypted.length, expectedDigest: `sha256:${digest(encrypted)}` },
      { name: objectName(manifest, true), sourcePath: sourceB, expectedSize: manifest.length, expectedDigest: `sha256:${digest(manifest)}` },
    ],
  });
  assert.equal(receipt.size, (await stat(f.zip)).size);
  assert.match(receipt.digest, /^sha256:[0-9a-f]{64}$/);
  const entries = ['descriptor.json', `objects/${objectName(encrypted)}`, `objects/${objectName(manifest, true)}`];
  const descriptorOut = path.join(f.base, 'descriptor.json');
  const descriptorResult = await extractBackupZipEntry({
    zipFile: f.zip, entryName: 'descriptor.json', outputFile: descriptorOut,
    expectedSize: Buffer.byteLength(JSON.stringify(descriptor)), expectedEntries: entries,
  });
  assert.deepEqual(JSON.parse(await readFile(descriptorOut, 'utf8')), descriptor);
  assert.equal(descriptorResult.size, Buffer.byteLength(JSON.stringify(descriptor)));
  for (const [name, original] of [[objectName(encrypted), encrypted], [objectName(manifest, true), manifest]]) {
    const output = path.join(f.base, name);
    const result = await extractBackupZipEntry({
      zipFile: f.zip, entryName: `objects/${name}`, outputFile: output,
      expectedSize: original.length, maxBytes: original.length, expectedEntries: entries,
    });
    assert.equal(result.digest, `sha256:${digest(original)}`);
    assert.deepEqual(await readFile(output), original);
  }
});

test('multi-chunk encrypted object remains streamable and tampering fails CRC without leaving output', async (t) => {
  const f = await fixture(t);
  const source = path.join(f.base, 'large.bin');
  const handle = await open(source, 'wx');
  const chunk = randomBytes(1024 * 1024);
  const hash = createHash('sha256');
  for (let index = 0; index < 12; index += 1) {
    hash.update(chunk);
    await handle.write(chunk);
  }
  await handle.close();
  const size = 12 * chunk.length;
  const name = `${hash.digest('hex')}.bin`;
  await createBackupZip({
    outputFile: f.zip, descriptor: { runId: 'run-large' },
    objects: [{ name, sourcePath: source, expectedSize: size, expectedDigest: `sha256:${digest(await readFile(source))}` }],
  });
  const bytes = await readFile(f.zip);
  const localName = Buffer.from(`objects/${name}`);
  const nameAt = bytes.indexOf(localName);
  assert.ok(nameAt > 30);
  const dataAt = nameAt + localName.length;
  bytes[dataAt + 100] ^= 0x80;
  const tampered = path.join(f.base, 'tampered.zip');
  await writeFile(tampered, bytes);
  const output = path.join(f.base, 'must-not-survive.bin');
  await assert.rejects(extractBackupZipEntry({
    zipFile: tampered, entryName: `objects/${name}`, outputFile: output, expectedSize: size,
  }), { code: 'CHECKSUM_MISMATCH' });
  await assert.rejects(stat(output), { code: 'ENOENT' });
});

test('reader rejects duplicate, traversal and unknown entries from independently crafted ZIPs', async (t) => {
  const f = await fixture(t);
  const descriptor = Buffer.from('{"runId":"run-malformed"}');
  const encrypted = Buffer.from('ciphertext');
  const name = objectName(encrypted);
  for (const [label, entries, code] of [
    ['duplicate', [
      { name: 'descriptor.json', bytes: descriptor }, { name: 'descriptor.json', bytes: descriptor },
    ], 'INVALID_FORMAT'],
    ['traversal', [
      { name: 'descriptor.json', bytes: descriptor }, { name: 'objects/../escape.bin', bytes: encrypted },
    ], 'UNSAFE_PATH'],
    ['unknown', [
      { name: 'descriptor.json', bytes: descriptor }, { name: 'objects/plaintext.txt', bytes: encrypted },
    ], 'INVALID_FORMAT'],
    ['unexpected-valid-name', [
      { name: 'descriptor.json', bytes: descriptor }, { name: `objects/${name}`, bytes: encrypted },
    ], 'INVALID_FORMAT'],
  ]) {
    const zip = path.join(f.base, `${label}.zip`);
    await writeFile(zip, rawZip(entries));
    await assert.rejects(extractBackupZipEntry({
      zipFile: zip, entryName: 'descriptor.json', outputFile: path.join(f.base, `${label}.json`),
      ...(label === 'unexpected-valid-name' ? { expectedEntries: ['descriptor.json'] } : {}),
    }), { code }, label);
  }
  await assert.rejects(createBackupZip({
    outputFile: path.join(f.base, 'unsafe.zip'), descriptor: {},
    objects: [{ name: '../escape.bin', sourcePath: path.join(f.base, 'missing') }],
  }), { code: 'UNSAFE_PATH' });
});

test('plaintext entry grammar rejects collisions, traversal and reserved metadata aliases', async (t) => {
  const f = await fixture(t);
  const descriptor = Buffer.from('{"encrypted":false,"encryption":"none"}');
  const manifest = Buffer.from('{"entries":[]}');
  for (const [label, entries, code] of [
    ['plain-duplicate', [
      { name: 'descriptor.json', bytes: descriptor }, { name: 'manifest.json', bytes: manifest },
      { name: 'files/source/a.txt', bytes: Buffer.from('a') }, { name: 'files/source/a.txt', bytes: Buffer.from('b') },
    ], 'INVALID_FORMAT'],
    ['plain-traversal', [
      { name: 'descriptor.json', bytes: descriptor }, { name: 'files/source/../escape', bytes: Buffer.from('x') },
    ], 'UNSAFE_PATH'],
    ['plain-absolute', [
      { name: 'descriptor.json', bytes: descriptor }, { name: 'files//etc/passwd', bytes: Buffer.from('x') },
    ], 'UNSAFE_PATH'],
  ]) {
    const zip = path.join(f.base, `${label}.zip`);
    await writeFile(zip, rawZip(entries));
    await assert.rejects(extractBackupZipEntry({
      zipFile: zip, entryName: 'descriptor.json', outputFile: path.join(f.base, `${label}.json`),
    }), { code }, label);
  }
  const source = path.join(f.base, 'plain.txt');
  await writeFile(source, 'plain');
  await assert.rejects(createBackupZip({
    outputFile: path.join(f.base, 'plain-collision.zip'), descriptor: {},
    entries: [
      { name: 'manifest.json', sourcePath: source },
      { name: 'manifest.json', sourcePath: source },
    ],
  }), { code: 'INVALID_FORMAT' });
  await assert.rejects(stat(path.join(f.base, 'plain-collision.zip')), { code: 'ENOENT' });
});

test('reader rejects deflate bombs and expected-size mismatches before unbounded inflation', async (t) => {
  const f = await fixture(t);
  const bomb = Buffer.alloc(16 * 1024 * 1024, 65);
  const name = objectName(bomb);
  const zip = path.join(f.base, 'bomb.zip');
  await writeFile(zip, rawZip([
    { name: 'descriptor.json', bytes: Buffer.from('{}') },
    { name: `objects/${name}`, bytes: bomb, method: 8 },
  ]));
  await assert.rejects(extractBackupZipEntry({
    zipFile: zip, entryName: `objects/${name}`, outputFile: path.join(f.base, 'bomb.bin'), maxBytes: 1024,
  }), { code: 'LIMIT_EXCEEDED' });

  const lyingZip = path.join(f.base, 'lying-bomb.zip');
  await writeFile(lyingZip, rawZip([
    { name: 'descriptor.json', bytes: Buffer.from('{}') },
    { name: `objects/${name}`, bytes: bomb, method: 8, declaredSize: 1 },
  ]));
  await assert.rejects(extractBackupZipEntry({
    zipFile: lyingZip, entryName: `objects/${name}`, outputFile: path.join(f.base, 'lying.bin'), expectedSize: 1, maxBytes: 1024,
  }), { code: 'LIMIT_EXCEEDED' });
});

test('writer rejects digest changes and does not publish a partial ZIP', async (t) => {
  const f = await fixture(t);
  await mkdir(path.dirname(f.zip), { recursive: true });
  const source = path.join(f.base, 'object.bin');
  const bytes = Buffer.from('sealed bytes');
  await writeFile(source, bytes);
  await assert.rejects(createBackupZip({
    outputFile: f.zip, descriptor: { runId: 'run-digest' },
    objects: [{ name: objectName(bytes), sourcePath: source, expectedDigest: `sha256:${'0'.repeat(64)}` }],
  }), { code: 'CHECKSUM_MISMATCH' });
  await assert.rejects(stat(f.zip), { code: 'ENOENT' });
});

function rawZip64(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const stored = entry.method === 8 ? deflateRawSync(entry.bytes) : entry.bytes;
    const crc = crc32(entry.bytes);
    const localExtra = Buffer.alloc(20);
    localExtra.writeUInt16LE(0x0001, 0);
    localExtra.writeUInt16LE(16, 2);
    localExtra.writeBigUInt64LE(BigInt(entry.bytes.length), 4);
    localExtra.writeBigUInt64LE(BigInt(stored.length), 12);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(45, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(entry.method || 0, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(0xffffffff, 18);
    local.writeUInt32LE(0xffffffff, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(localExtra.length, 28);
    locals.push(local, name, localExtra, stored);

    const centralExtra = Buffer.alloc(28);
    centralExtra.writeUInt16LE(0x0001, 0);
    centralExtra.writeUInt16LE(24, 2);
    centralExtra.writeBigUInt64LE(BigInt(entry.bytes.length), 4);
    centralExtra.writeBigUInt64LE(BigInt(stored.length), 12);
    centralExtra.writeBigUInt64LE(BigInt(offset), 20);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(45, 4);
    central.writeUInt16LE(45, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(entry.method || 0, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(0xffffffff, 20);
    central.writeUInt32LE(0xffffffff, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(centralExtra.length, 30);
    central.writeUInt32LE(0xffffffff, 42);
    centrals.push(Buffer.concat([central, name, centralExtra]));
    offset += local.length + name.length + localExtra.length + stored.length;
  }
  const centralOffset = offset;
  const centralBytes = Buffer.concat(centrals);
  const zip64Offset = centralOffset + centralBytes.length;
  const zip64 = Buffer.alloc(56);
  zip64.writeUInt32LE(0x06064b50, 0);
  zip64.writeBigUInt64LE(44n, 4);
  zip64.writeUInt16LE(45, 12);
  zip64.writeUInt16LE(45, 14);
  zip64.writeBigUInt64LE(BigInt(entries.length), 24);
  zip64.writeBigUInt64LE(BigInt(entries.length), 32);
  zip64.writeBigUInt64LE(BigInt(centralBytes.length), 40);
  zip64.writeBigUInt64LE(BigInt(centralOffset), 48);
  const locator = Buffer.alloc(20);
  locator.writeUInt32LE(0x07064b50, 0);
  locator.writeBigUInt64LE(BigInt(zip64Offset), 8);
  locator.writeUInt32LE(1, 16);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0xffff, 8);
  eocd.writeUInt16LE(0xffff, 10);
  eocd.writeUInt32LE(0xffffffff, 12);
  eocd.writeUInt32LE(0xffffffff, 16);
  return { bytes: Buffer.concat([...locals, centralBytes, zip64, locator, eocd]), zip64Offset };
}

test('small handcrafted ZIP64 EOCD/locator and extended fields extract without a >4GiB fixture', async (t) => {
  const f = await fixture(t);
  const encrypted = randomBytes(513);
  const descriptor = Buffer.from(JSON.stringify({ runId: 'run-zip64-small', versionId: 'run-zip64-small' }));
  const name = objectName(encrypted);
  const fixtureZip64 = rawZip64([
    { name: 'descriptor.json', bytes: descriptor, method: 8 },
    { name: `objects/${name}`, bytes: encrypted },
  ]);
  await writeFile(f.zip, fixtureZip64.bytes);
  const entries = ['descriptor.json', `objects/${name}`];
  const descriptorOut = path.join(f.base, 'zip64-descriptor.json');
  await extractBackupZipEntry({
    zipFile: f.zip, entryName: 'descriptor.json', outputFile: descriptorOut,
    expectedSize: descriptor.length, expectedEntries: entries,
  });
  assert.deepEqual(await readFile(descriptorOut), descriptor);
  const objectOut = path.join(f.base, 'zip64-object.bin');
  const extracted = await extractBackupZipEntry({
    zipFile: f.zip, entryName: `objects/${name}`, outputFile: objectOut,
    expectedSize: encrypted.length, maxBytes: encrypted.length, expectedEntries: entries,
  });
  assert.equal(extracted.digest, `sha256:${digest(encrypted)}`);
  assert.deepEqual(await readFile(objectOut), encrypted);

  const oversized = Buffer.from(fixtureZip64.bytes);
  oversized.writeBigUInt64LE(BigInt(17 * 1024 * 1024), fixtureZip64.zip64Offset + 40);
  const oversizedZip = path.join(f.base, 'oversize-central.zip');
  await writeFile(oversizedZip, oversized);
  await assert.rejects(extractBackupZipEntry({
    zipFile: oversizedZip, entryName: 'descriptor.json', outputFile: path.join(f.base, 'must-not-extract.json'),
  }), { code: 'LIMIT_EXCEEDED' });
});
