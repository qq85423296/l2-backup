import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { LocalFsProvider } from '../src/local-fs.js';

test('local-fs 浏览限制授权仓库、同名分页与目录变化', async (t) => {
  const base = await mkdtemp(path.join(os.tmpdir(), 'ydy-local-browse-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const repositoryRoot = path.join(base, 'repository');
  await mkdir(repositoryRoot, { recursive: true });
  const provider = await LocalFsProvider.open(repositoryRoot);
  await writeFile(path.join(repositoryRoot, 'root.txt'), 'root');
  await mkdir(path.join(repositoryRoot, 'child'));
  await writeFile(path.join(repositoryRoot, 'child', 'a.txt'), 'a');
  for (let index = 0; index < 101; index += 1) await writeFile(path.join(repositoryRoot, `f${String(index).padStart(3, '0')}.txt`), 'x');

  const root = await provider.browseDirectory({ rootRef: repositoryRoot, accountId: 'account-a' });
  assert.equal(root.entries.length, 100);
  assert.equal(root.truncated, true);
  assert.ok(root.nextCursor);
  const next = await provider.browseDirectory({ rootRef: repositoryRoot, accountId: 'account-a', cursor: root.nextCursor });
  assert.equal(next.entries.length, 6);
  assert.equal(next.truncated, false);

  await assert.rejects(provider.browseDirectory({ rootRef: base, accountId: 'account-a' }), { code: 'TARGET_FORBIDDEN' });
  await assert.rejects(provider.browseDirectory({ rootRef: repositoryRoot, accountId: 'account-b', cursor: root.nextCursor }), { code: 'CURSOR_INVALID' });

  await writeFile(path.join(repositoryRoot, 'aaa-new-file.txt'), 'new');
  await assert.rejects(provider.browseDirectory({ rootRef: repositoryRoot, accountId: 'account-a', cursor: root.nextCursor }), { code: 'CURSOR_STALE' });
  const child = await provider.browseDirectory({ rootRef: repositoryRoot, accountId: 'account-a', path: 'child' });
  assert.equal(child.entries[0].name, 'a.txt');
  assertNoUnexpectedWrites(repositoryRoot);
});

function assertNoUnexpectedWrites(repositoryRoot) {
  // Browsing creates no versions or encrypted objects.
  return readdir(path.join(repositoryRoot, 'versions')).then(entries => assert.deepEqual(entries, []));
}
