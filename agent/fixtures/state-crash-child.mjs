import { StateStore } from '../src/state.js';

const store = new StateStore(process.argv[2]);
await store.init();
await store.receiveCommand({ id: 'command-crash', type: 'BACKUP_RUN', payload: { runId: 'run-crash' } });
await store.beginCommand('command-crash', 'run-crash');
await store.finishCommand('command-crash', {
  succeeded: true,
  result: { versionId: 'run-crash' },
  runId: 'run-crash',
  eventPayload: { versionId: 'run-crash', verification: '强核验' },
});
process.kill(process.pid, 'SIGKILL');
