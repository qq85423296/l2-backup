#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { directRestore } from './backup.js';
import { publicError } from './errors.js';

const USAGE = `用法:
  BACKUP_MASTER_KEY=base64:... node src/offline-restore.js \\
    --repository-root /absolute/repository \\
    --version-id RUN_ID \\
    --restore-root /absolute/recovery \\
    --target relative/staging-directory

只依赖本地仓库和 BACKUP_MASTER_KEY，不读取 CONTROL_URL，不连接控制面。
目标必须是不存在的相对路径；成功后状态为 PENDING_REVIEW（待人工复核）。
`;

export function parseOfflineArguments(argv) {
  const options = {};
  const names = {
    '--repository-root': 'repositoryRoot',
    '--version-id': 'versionId',
    '--restore-root': 'restoreRoot',
    '--target': 'targetPath',
    '--target-path': 'targetPath',
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--help' || argument === '-h') return { help: true };
    const key = names[argument];
    if (!key || index + 1 >= argv.length) throw new Error(`未知或不完整参数: ${argument}`);
    options[key] = argv[++index];
  }
  for (const key of ['repositoryRoot', 'versionId', 'restoreRoot', 'targetPath']) {
    if (!options[key]) throw new Error(`缺少参数 ${key}`);
  }
  return options;
}

export async function offlineRestoreMain(argv = process.argv.slice(2), env = process.env) {
  const options = parseOfflineArguments(argv);
  if (options.help) {
    process.stdout.write(USAGE);
    return null;
  }
  const result = await directRestore({ ...options, masterKey: env.BACKUP_MASTER_KEY });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return result;
}

const invokedPath = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (import.meta.url === invokedPath) {
  offlineRestoreMain().catch((error) => {
    const safe = error?.code ? publicError(error) : { code: 'INVALID_ARGUMENT', message: error.message };
    console.error(JSON.stringify({ status: 'ERROR', error: safe }));
    console.error(USAGE);
    process.exitCode = 1;
  });
}
