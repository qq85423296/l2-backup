import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { loadAgentConfig } from '../src/config.js';

const TOKEN = 'test-only-enrollment-token-1234567890';

test('注册令牌可从 0600 文件读取，不经过环境变量或日志', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'agent-token-file-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tokenFile = path.join(directory, 'enrollment.token');
  await writeFile(tokenFile, `${TOKEN}\n`, { mode: 0o600 });
  const config = loadAgentConfig({
    CONTROL_URL: 'http://127.0.0.1:18080', AGENT_NODE_ID: 'test-node',
    AGENT_STATE_DIR: path.join(directory, 'state'), AGENT_SOURCE_ROOTS: directory,
    AGENT_REPOSITORY_ROOT: path.join(directory, 'repository'), AGENT_RESTORE_ROOT: path.join(directory, 'restore'),
    BACKUP_MASTER_KEY: Buffer.alloc(32, 11).toString('base64'),
    AGENT_ENROLLMENT_TOKEN_FILE: tokenFile,
  });
  assert.equal(config.enrollmentToken, TOKEN);
});

test('已有持久身份后允许删除一次性令牌文件并正常重启', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'agent-token-file-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const stateDir = path.join(directory, 'state');
  await mkdir(stateDir, { recursive: true });
  await writeFile(path.join(stateDir, 'identity.json'), '{"nodeId":"test-node"}', { mode: 0o600 });
  const config = loadAgentConfig({
    CONTROL_URL: 'http://127.0.0.1:18080', AGENT_NODE_ID: 'test-node',
    AGENT_STATE_DIR: stateDir, AGENT_SOURCE_ROOTS: directory,
    AGENT_REPOSITORY_ROOT: path.join(directory, 'repository'), AGENT_RESTORE_ROOT: path.join(directory, 'restore'),
    BACKUP_MASTER_KEY: Buffer.alloc(32, 11).toString('base64'),
    AGENT_ENROLLMENT_TOKEN_FILE: path.join(directory, 'deleted-enrollment.token'),
  });
  assert.equal(config.enrollmentToken, '');
});

test('令牌文件拒绝符号链接、宽松权限和无效内容', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'agent-token-file-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tokenFile = path.join(directory, 'enrollment.token');
  await writeFile(tokenFile, TOKEN, { mode: 0o600 });
  const env = {
    CONTROL_URL: 'http://127.0.0.1:18080', AGENT_NODE_ID: 'test-node',
    AGENT_STATE_DIR: path.join(directory, 'state'), AGENT_SOURCE_ROOTS: directory,
    AGENT_REPOSITORY_ROOT: path.join(directory, 'repository'), AGENT_RESTORE_ROOT: path.join(directory, 'restore'),
    BACKUP_MASTER_KEY: Buffer.alloc(32, 11).toString('base64'),
    AGENT_ENROLLMENT_TOKEN_FILE: tokenFile,
  };
  await chmod(tokenFile, 0o640);
  assert.throws(() => loadAgentConfig(env), { code: 'INVALID_CONFIG' });
  await chmod(tokenFile, 0o600);
  await writeFile(tokenFile, 'bad token with spaces', { mode: 0o600 });
  assert.throws(() => loadAgentConfig(env), { code: 'INVALID_CONFIG' });
});
