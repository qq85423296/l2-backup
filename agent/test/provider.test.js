import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { LocalFsProvider } from '../src/local-fs.js';

async function providerFixture(t) {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-provider-test-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const provider = await LocalFsProvider.open(path.join(base, 'repository'));
  return { base, provider };
}

test('local-fs 同名对象并发发布为原子 no-replace，内容一致才复用', async (t) => {
  const { provider } = await providerFixture(t);
  const one = path.join(provider.temporaryRoot, 'one.partial');
  const two = path.join(provider.temporaryRoot, 'two.partial');
  const bytes = Buffer.from('identical fully fsynced object bytes');
  await writeFile(one, bytes);
  await writeFile(two, bytes);
  const [first, second] = await Promise.all([provider.publishObject(one), provider.publishObject(two)]);
  assert.equal(first.objectRef, second.objectRef);
  assert.notEqual(first.reused, second.reused, '一个发布，另一个在 EEXIST 后完整 hash 复用');
  const destination = provider.objectPath(first.objectRef);
  assert.deepEqual(await readFile(destination), bytes);
  await assert.rejects(readFile(one), { code: 'ENOENT' });
  await assert.rejects(readFile(two), { code: 'ENOENT' });
});

test('local-fs 同摘要路径冲突不得覆盖已有对象', async (t) => {
  const { provider } = await providerFixture(t);
  const initial = path.join(provider.temporaryRoot, 'initial.partial');
  await writeFile(initial, 'expected object');
  const published = await provider.publishObject(initial);
  const destination = provider.objectPath(published.objectRef);
  await writeFile(destination, 'conflicting existing object');

  const contender = path.join(provider.temporaryRoot, 'contender.partial');
  await writeFile(contender, 'expected object');
  await assert.rejects(provider.publishObject(contender), { code: 'OBJECT_CONFLICT' });
  assert.equal(await readFile(destination, 'utf8'), 'conflicting existing object');
});
