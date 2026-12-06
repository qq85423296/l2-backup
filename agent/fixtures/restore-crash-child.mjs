import { readFileSync } from 'node:fs';
import { directRestore } from '../src/backup.js';

const options = JSON.parse(readFileSync(process.argv[2], 'utf8'));
await directRestore({
  ...options,
  masterKey: process.env.BACKUP_MASTER_KEY,
  afterPublish() {
    process.kill(process.pid, 'SIGKILL');
  },
});
