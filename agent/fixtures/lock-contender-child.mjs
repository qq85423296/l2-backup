import path from 'node:path';
import { access, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { StateStore } from '../src/state.js';

const [stateDir, barrier, contenderId] = process.argv.slice(2);
async function waitForFile(file, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await access(file);
      return;
    } catch {
      await delay(5);
    }
  }
  throw new Error(`屏障超时: ${path.basename(file)}`);
}

const store = await new StateStore(stateDir).init();
await writeFile(path.join(barrier, `ready-${contenderId}`), 'ready\n');
await waitForFile(path.join(barrier, 'go'));
let acquired = false;
try {
  await store.acquireLock();
  acquired = true;
  await writeFile(path.join(barrier, `status-${contenderId}.json`), JSON.stringify({ status: 'ACQUIRED' }));
  await waitForFile(path.join(barrier, 'release'));
  process.exitCode = 0;
} catch (error) {
  const rejected = error?.code === 'ALREADY_RUNNING';
  await writeFile(
    path.join(barrier, `status-${contenderId}.json`),
    JSON.stringify({ status: rejected ? 'ALREADY_RUNNING' : 'ERROR', code: error?.code || 'UNKNOWN' }),
  );
  process.exitCode = rejected ? 20 : 1;
} finally {
  if (acquired) await store.releaseLock();
}
