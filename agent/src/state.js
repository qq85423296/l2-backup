import path from 'node:path';
import { chmod, mkdir, readFile, realpath, unlink } from 'node:fs/promises';
import { randomBytes, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { AgentError } from './errors.js';
import { readJson, writeJsonAtomic } from './fs-utils.js';

function emptyState() {
  return {
    format: 'agent-state/1',
    configVersion: 0,
    appliedVersion: 0,
    config: null,
    configReceivedAt: null,
    previousConfig: null,
    commands: {},
    runs: {},
    discovery: {},
    outbox: [],
  };
}

function clone(value) {
  return value === undefined ? undefined : structuredClone(value);
}

function validatedCloudBinding(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || typeof value.profile !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(value.profile)
    || typeof value.rootRef !== 'string' || !value.rootRef || value.rootRef.length > 512
    || /^\s|\s$|[\r\n\0]/.test(value.rootRef)
    || (value.namePath !== undefined && (typeof value.namePath !== 'string' || !value.namePath
      || !path.posix.isAbsolute(value.namePath) || value.namePath.includes('\\') || /[\r\n\0]/.test(value.namePath)))
    || !Number.isSafeInteger(value.authGeneration) || value.authGeneration < 1) {
    throw new AgentError('INVALID_STATE', '持久化云盘绑定格式无效');
  }
  return {
    profile: value.profile,
    rootRef: value.rootRef,
    ...(value.namePath !== undefined ? { namePath: value.namePath } : {}),
    authGeneration: value.authGeneration,
  };
}

const STATE_SCHEMA_VERSION = 1;
const STATE_SCHEMA = `
CREATE TABLE IF NOT EXISTS local_state (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  document_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inbox (
  command_id TEXT PRIMARY KEY,
  command_json TEXT NOT NULL,
  received_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
  ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
  event_key TEXT NOT NULL UNIQUE,
  batch_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  sequence INTEGER NOT NULL CHECK(sequence > 0),
  event_json TEXT NOT NULL,
  UNIQUE(run_id, sequence)
);
`;

const activeProcessLocks = new Map();
let cachedBootId;

async function processStartTime(pid) {
  try {
    const stat = await readFile(`/proc/${pid}/stat`, 'utf8');
    const closingParenthesis = stat.lastIndexOf(')');
    const fields = stat.slice(closingParenthesis + 2).trim().split(/\s+/);
    const startTime = fields[19];
    return /^\d+$/.test(startTime || '') ? startTime : null;
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ESRCH') return null;
    throw error;
  }
}

async function processBootId() {
  if (cachedBootId) return cachedBootId;
  try {
    cachedBootId = (await readFile('/proc/sys/kernel/random/boot_id', 'utf8')).trim();
    return cachedBootId;
  } catch {
    return null;
  }
}

function eventWithSequence(state, runId, type, payload) {
  const previous = state.runs[runId] || { runId, sequence: 0 };
  const sequence = previous.sequence + 1;
  const occurredAt = new Date().toISOString();
  state.runs[runId] = {
    ...previous,
    sequence,
    status: type === 'SUCCEEDED' ? 'SUCCEEDED'
      : type === 'FAILED' ? 'FAILED'
        : type === 'UNKNOWN_OUTCOME' ? 'UNKNOWN' : 'RUNNING',
    updatedAt: occurredAt,
  };
  if (state.outbox.length >= 10_000) throw new AgentError('OUTBOX_LIMIT', 'Outbox 已达上限，停止接受新工作');
  const event = {
    eventKey: `${runId}:${sequence}`,
    batchId: randomUUID(),
    runId,
    sequence,
    type,
    occurredAt,
    payload: clone(payload || {}),
  };
  state.outbox.push(event);
  return event;
}

export class StateStore {
  constructor(stateDir) {
    if (typeof stateDir !== 'string' || !path.isAbsolute(stateDir)) throw new AgentError('INVALID_CONFIG', 'AGENT_STATE_DIR 必须是绝对路径');
    this.requestedDir = stateDir;
    this.identityFile = path.join(stateDir, 'identity.json');
    this.stateFile = path.join(stateDir, 'state.json');
    this.localDatabaseFile = path.join(stateDir, 'local.db');
    this.lockFile = path.join(stateDir, 'agent.lock');
    this.identity = null;
    this.state = emptyState();
    this.queue = Promise.resolve();
    this.database = null;
    this.lockToken = null;
    this.lockDatabase = null;
  }

  async init() {
    await mkdir(this.requestedDir, { recursive: true, mode: 0o700 });
    this.dir = await realpath(this.requestedDir);
    await chmod(this.dir, 0o700);
    this.identityFile = path.join(this.dir, 'identity.json');
    this.stateFile = path.join(this.dir, 'state.json');
    this.localDatabaseFile = path.join(this.dir, 'local.db');
    this.lockFile = path.join(this.dir, 'agent.lock');
    this.lockDatabaseFile = path.join(this.dir, 'agent.lock.sqlite');
    this.identity = await readJson(this.identityFile, { missing: null, maxBytes: 1024 * 1024 });
    let legacy = null;
    try {
      this.database = new DatabaseSync(this.localDatabaseFile);
      this.database.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
      if (this.database.prepare('PRAGMA journal_mode').get().journal_mode !== 'wal'
        || this.database.prepare('PRAGMA synchronous').get().synchronous !== 2) {
        throw new AgentError('STATE_UNAVAILABLE', 'Agent 状态目录不支持所需的 SQLite WAL/FULL 持久化');
      }
      const version = this.database.prepare('PRAGMA user_version').get().user_version;
      if (version > STATE_SCHEMA_VERSION) throw new AgentError('INVALID_STATE', `Agent SQLite 状态版本过新: ${version}`);
      this.database.exec(STATE_SCHEMA);
      const persisted = this.database.prepare('SELECT document_json FROM local_state WHERE id=1').get();
      if (persisted) {
        this.state = this.readPersistedState(persisted.document_json);
      } else {
        legacy = await readJson(this.stateFile, { missing: null });
        if (legacy && (legacy.format !== 'agent-state/1' || !legacy.commands || !Array.isArray(legacy.outbox))) {
          throw new AgentError('INVALID_STATE', 'Agent 旧状态格式不受支持');
        }
        this.state = legacy ? { ...emptyState(), ...legacy } : emptyState();
        if (this.state.cloudBinding) this.state.cloudBinding = validatedCloudBinding(this.state.cloudBinding);
        this.persistState(this.state, emptyState());
      }
      this.database.exec(`PRAGMA user_version = ${STATE_SCHEMA_VERSION}`);
      await chmod(this.localDatabaseFile, 0o600);
    } catch (error) {
      try { this.database?.close(); } catch {}
      this.database = null;
      if (error instanceof AgentError) throw error;
      throw new AgentError('STATE_UNAVAILABLE', '无法打开或迁移 Agent SQLite 状态', { cause: error });
    }
    if (this.identity) await chmod(this.identityFile, 0o600);
    if (legacy) await chmod(this.stateFile, 0o600);
    return this;
  }

  readPersistedState(documentJson) {
    try {
      const document = JSON.parse(documentJson);
      if (document.format !== 'agent-state/1') throw new AgentError('INVALID_STATE', 'Agent SQLite 状态格式不受支持');
      const commands = {};
      for (const row of this.database.prepare('SELECT command_json FROM inbox ORDER BY received_at,command_id').all()) {
        const command = JSON.parse(row.command_json);
        commands[command.id] = command;
      }
      const outbox = this.database.prepare('SELECT event_json FROM outbox ORDER BY ordinal').all()
        .map((row) => JSON.parse(row.event_json));
      const restored = { ...emptyState(), ...document, commands, outbox };
      if (document.cloudBinding) restored.cloudBinding = validatedCloudBinding(document.cloudBinding);
      return restored;
    } catch (error) {
      if (error instanceof AgentError) throw error;
      throw new AgentError('INVALID_STATE', 'Agent SQLite 状态内容损坏', { cause: error });
    }
  }

  persistState(next, previous) {
    if (!this.database) throw new AgentError('STATE_UNAVAILABLE', 'Agent SQLite 状态尚未初始化');
    const document = { ...next };
    delete document.commands;
    delete document.outbox;
    try {
      this.database.exec('BEGIN IMMEDIATE');
      this.database.prepare(`INSERT INTO local_state(id,document_json) VALUES(1,?)
        ON CONFLICT(id) DO UPDATE SET document_json=excluded.document_json`).run(JSON.stringify(document));
      for (const id of Object.keys(previous.commands || {})) {
        if (!next.commands[id]) this.database.prepare('DELETE FROM inbox WHERE command_id=?').run(id);
      }
      for (const command of Object.values(next.commands)) {
        const before = previous.commands?.[command.id];
        if (before && JSON.stringify(before) === JSON.stringify(command)) continue;
        this.database.prepare(`INSERT INTO inbox(command_id,command_json,received_at,updated_at) VALUES(?,?,?,?)
          ON CONFLICT(command_id) DO UPDATE SET command_json=excluded.command_json,updated_at=excluded.updated_at`)
          .run(command.id, JSON.stringify(command), command.receivedAt, command.updatedAt);
      }
      const previousEvents = new Map((previous.outbox || []).map((event) => [event.eventKey, event]));
      const nextKeys = new Set(next.outbox.map((event) => event.eventKey));
      for (const key of previousEvents.keys()) {
        if (!nextKeys.has(key)) this.database.prepare('DELETE FROM outbox WHERE event_key=?').run(key);
      }
      for (const event of next.outbox) {
        const before = previousEvents.get(event.eventKey);
        if (before) {
          if (JSON.stringify(before) !== JSON.stringify(event)) {
            throw new AgentError('EVENT_SEQUENCE_CONFLICT', `本地事件键不得改变内容: ${event.eventKey}`);
          }
          continue;
        }
        this.database.prepare('INSERT INTO outbox(event_key,batch_id,run_id,sequence,event_json) VALUES(?,?,?,?,?)')
          .run(event.eventKey, event.batchId, event.runId, event.sequence, JSON.stringify(event));
      }
      this.database.exec('COMMIT');
    } catch (error) {
      try { this.database.exec('ROLLBACK'); } catch {}
      if (error instanceof AgentError) throw error;
      throw new AgentError('STATE_PERSIST_FAILED', 'Agent SQLite 状态事务提交失败', { cause: error });
    }
  }

  snapshot() {
    return clone(this.state);
  }

  getIdentity() {
    return clone(this.identity);
  }

  getCloudBinding() {
    return clone(this.state.cloudBinding || null);
  }

  async clearCloudBinding() {
    return this.mutate((state) => {
      delete state.cloudBinding;
      return null;
    });
  }

  async saveCloudBinding(binding) {
    const next = validatedCloudBinding(binding);
    return this.mutate((state) => {
      const current = state.cloudBinding ? validatedCloudBinding(state.cloudBinding) : null;
      if (current) {
        if (current.profile !== next.profile) {
          throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '已有云盘绑定属于其他 profile，拒绝换号或覆盖');
        }
        if (current.namePath) {
          if (current.namePath !== next.namePath) {
            throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '已有云盘绑定属于其他 namePath，拒绝换目录');
          }
        } else if (current.rootRef !== next.rootRef) {
          // Legacy bindings may gain namePath only for the exact same root.
          throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '无 namePath 的旧绑定不允许更换 rootRef');
        }
        if (next.authGeneration < current.authGeneration) {
          throw new AgentError('ACCOUNT_CONFIG_MISMATCH', '云盘授权代次不得回退');
        }
      }
      state.cloudBinding = next;
      return next;
    });
  }

  getCommand(id) {
    return clone(this.state.commands[id] || null);
  }

  getDiscoveryBaseline(taskId) {
    return clone(this.state.discovery[taskId] || null);
  }

  async setDiscoveryBaseline(taskId, baseline) {
    return this.mutate((state) => {
      state.discovery[taskId] = clone(baseline);
      return state.discovery[taskId];
    });
  }

  async mutate(mutator) {
    const operation = this.queue.then(async () => {
      const draft = clone(this.state);
      const result = await mutator(draft);
      this.persistState(draft, this.state);
      this.state = draft;
      return clone(result);
    });
    this.queue = operation.then(() => undefined, () => undefined);
    return operation;
  }

  async prepareEnrollment({ nodeId, controlUrl, tokenHash }) {
    return this.mutate((state) => {
      const attempt = state.enrollmentAttempt;
      if (attempt?.nodeId === nodeId && attempt.controlUrl === controlUrl && attempt.tokenHash === tokenHash) {
        if (!/^[a-f0-9]{64}$/.test(attempt.nonce || '')) throw new AgentError('INVALID_STATE', '持久化注册恢复凭据无效');
        return attempt.nonce;
      }
      state.enrollmentAttempt = { nodeId, controlUrl, tokenHash, nonce: randomBytes(32).toString('hex') };
      return state.enrollmentAttempt.nonce;
    });
  }

  async saveIdentity(identity) {
    if (!identity?.agentToken || !identity?.nodeId) throw new AgentError('INVALID_IDENTITY', '注册响应缺少持久凭据');
    await writeJsonAtomic(this.identityFile, identity);
    this.identity = clone(identity);
  }

  async receiveCommand(command, { discoveryBaseline = null } = {}) {
    return this.mutate((state) => {
      const existing = state.commands[command.id];
      if (existing) {
        if (existing.type !== command.type || JSON.stringify(existing.payload) !== JSON.stringify(command.payload)) {
          throw new AgentError('COMMAND_CONFLICT', `同一命令 ID 的载荷发生变化: ${command.id}`);
        }
        return { command: existing, created: false };
      }
      const receivedAt = new Date().toISOString();
      const stored = {
        id: command.id,
        type: command.type,
        payload: clone(command.payload || {}),
        state: 'RECEIVED',
        receivedAt,
        updatedAt: receivedAt,
      };
      state.commands[command.id] = stored;
      if (discoveryBaseline) stored.discoveryBaseline = clone(discoveryBaseline);
      return { command: stored, created: true };
    });
  }

  async markCommandAccepted(id) {
    return this.mutate((state) => {
      const command = state.commands[id];
      if (!command) throw new AgentError('COMMAND_NOT_FOUND', id);
      command.acceptedAt = new Date().toISOString();
      command.updatedAt = command.acceptedAt;
      return command;
    });
  }

  async recordRunEvent(runId, type, payload = {}) {
    if (typeof runId !== 'string' || !runId || runId.length > 128 || type !== 'PROGRESS') {
      throw new AgentError('INVALID_COMMAND', '进度事件 runId 或类型无效');
    }
    return this.mutate((state) => eventWithSequence(state, runId, type, payload));
  }

  async beginCommand(id, runId, eventPayload = {}) {
    return this.mutate((state) => {
      const command = state.commands[id];
      if (!command) throw new AgentError('COMMAND_NOT_FOUND', id);
      if (['SUCCEEDED', 'FAILED'].includes(command.state)) return command;
      command.state = 'RUNNING';
      command.updatedAt = new Date().toISOString();
      if (runId) {
        command.runId = runId;
        if (!state.runs[runId]) eventWithSequence(state, runId, 'STARTED', { ...eventPayload, commandId: id, versionId: runId });
      }
      return command;
    });
  }

  async waitCommand(id, {
    state = 'WAITING_CONFIRMATION', result, message, runId,
    pendingProviderOperation, waitCommand, resumeCommand, eventPayload,
  }) {
    if (!['WAITING_CONFIRMATION', 'WAITING_PROVIDER'].includes(state)) {
      throw new AgentError('INVALID_STATE', `不支持的等待状态: ${state}`);
    }
    return this.mutate((draft) => {
      const command = draft.commands[id];
      if (!command) throw new AgentError('COMMAND_NOT_FOUND', id);
      if (['SUCCEEDED', 'FAILED'].includes(command.state)) return command;
      command.state = state;
      command.result = clone(result);
      command.message = message;
      command.updatedAt = new Date().toISOString();
      command.waitCommand = waitCommand;
      command.resumeCommand = clone(resumeCommand);
      command.pendingProviderOperation = pendingProviderOperation ? clone(pendingProviderOperation) : null;
      // Only explicit, non-secret operation coordinates may cross this API.
      const serialized = JSON.stringify(command.pendingProviderOperation || {});
      if (/confirmToken|confirmationToken|agentToken|masterKey/i.test(serialized)) {
        throw new AgentError('INVALID_STATE', '等待状态不得持久化任何凭据');
      }
      if (runId) {
        command.runId = runId;
        eventWithSequence(draft, runId, 'PROVIDER_WAITING', {
          ...eventPayload, commandId: id, waitState: state,
          waitCommand, pendingProviderOperation: command.pendingProviderOperation,
        });
      }
      return command;
    });
  }

  async finishCommand(id, { succeeded, result, message, runId, eventPayload, discoveryBaseline = null }) {
    return this.mutate((state) => {
      const command = state.commands[id];
      if (!command) throw new AgentError('COMMAND_NOT_FOUND', id);
      if (['SUCCEEDED', 'FAILED'].includes(command.state)) return command;
      command.state = succeeded ? 'SUCCEEDED' : 'FAILED';
      command.result = clone(result);
      command.message = message;
      command.pendingProviderOperation = null;
      command.waitCommand = null;
      command.resumeCommand = null;
      command.updatedAt = new Date().toISOString();
      if (runId) {
        command.runId = runId;
        eventWithSequence(state, runId, succeeded ? 'SUCCEEDED' : 'FAILED', eventPayload);
      }
      if (succeeded && discoveryBaseline) {
        state.discovery[discoveryBaseline.taskId] = clone(discoveryBaseline);
      }
      return command;
    });
  }

  async applyConfig(config) {
    return this.mutate((state) => {
      state.previousConfig = state.config ? { config: state.config, configVersion: state.configVersion } : null;
      state.config = clone(config);
      state.configReceivedAt = new Date().toISOString();
      state.configVersion = config.configVersion;
      state.appliedVersion = config.configVersion;
      return { configVersion: state.configVersion, appliedVersion: state.appliedVersion };
    });
  }

  pendingOutbox(limit = 50) {
    return clone(this.state.outbox.slice(0, limit));
  }

  async acknowledgeOutbox(eventKeys) {
    const accepted = new Set(eventKeys);
    return this.mutate((state) => {
      const before = state.outbox.length;
      state.outbox = state.outbox.filter((event) => !accepted.has(event.eventKey));
      return before - state.outbox.length;
    });
  }

  async acquireLock() {
    if (this.lockToken) return;
    if (activeProcessLocks.has(this.lockFile)) throw new AgentError('ALREADY_RUNNING', '同一状态目录已有 Agent 实例');
    const token = randomUUID();
    let database;
    try {
      database = new DatabaseSync(this.lockDatabaseFile);
      database.exec('PRAGMA busy_timeout = 0');
      // The kernel releases this SQLite lock on exit/SIGKILL. Stale JSON never
      // decides ownership and is never conditionally unlinked by contenders.
      database.exec('BEGIN IMMEDIATE');
    } catch (error) {
      if (database) {
        try { database.exec('ROLLBACK'); } catch {}
        try { database.close(); } catch {}
      }
      if (error?.errcode === 5 || error?.errcode === 6 || /database (?:is|table is) locked/i.test(error?.message || '')) {
        throw new AgentError('ALREADY_RUNNING', '同一状态目录已有 Agent 实例', { cause: error });
      }
      throw new AgentError('LOCK_UNAVAILABLE', '无法建立 Agent 状态目录互斥锁', { cause: error });
    }
    try {
      await chmod(this.lockDatabaseFile, 0o600);
      const owner = {
        pid: process.pid,
        token,
        processStart: await processStartTime(process.pid),
        bootId: await processBootId(),
        createdAt: new Date().toISOString(),
      };
      // This is diagnostic metadata only. The SQLite transaction above is the
      // actual cross-process mutex; atomic replacement is serialized by it.
      await writeJsonAtomic(this.lockFile, owner);
      this.lockDatabase = database;
      this.lockToken = token;
      activeProcessLocks.set(this.lockFile, token);
    } catch (error) {
      try { database.exec('ROLLBACK'); } catch {}
      try { database.close(); } catch {}
      throw error;
    }
  }

  async releaseLock() {
    if (!this.lockToken) return;
    const token = this.lockToken;
    const database = this.lockDatabase;
    try {
      const owner = JSON.parse(await readFile(this.lockFile, 'utf8'));
      if (owner.token === token) await unlink(this.lockFile);
    } catch {} finally {
      if (database) {
        try { database.exec('ROLLBACK'); } catch {}
        try { database.close(); } catch {}
      }
      if (activeProcessLocks.get(this.lockFile) === token) activeProcessLocks.delete(this.lockFile);
      this.lockDatabase = null;
      this.lockToken = null;
    }
  }
}
