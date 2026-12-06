import { StateStore } from '../src/state.js';

const store = new StateStore(process.argv[2]);
await store.init();
await store.acquireLock();
process.kill(process.pid, 'SIGKILL');
