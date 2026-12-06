#!/usr/bin/env node
// L2 云备份受控远程自卸载器。本文件必须保持完全独立：不允许 import agent/src
// 任何模块，因为执行时程序目录可能已被删除。Agent 把本文件复制到
// DATA_DIR/uninstaller.mjs，然后以分离进程运行它完成服务停止与程序清理，
// 最后把可信回执一次性回报控制中心。

import { execFile } from 'node:child_process';
import { rm } from 'node:fs/promises';
import { existsSync, lstatSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';

const MAX_COMMAND_JSON_BYTES = 64 * 1024;
const RECEIPT_REPORT_ATTEMPTS = 3;
const RECEIPT_REPORT_TIMEOUT_MS = 10_000;

function fail(message) {
  console.error(JSON.stringify({ level: 'error', message }));
  process.exitCode = 1;
}

function safeDirectory(value, label) {
  if (typeof value !== 'string' || !path.isAbsolute(value) || value.includes('\0')
    || value === '/' || value.includes('//')
    || value.split('/').includes('..')) {
    throw new Error(`${label} 必须是安全的非根绝对路径`);
  }
  return path.resolve(value).replace(/\/+$/, '') || '/';
}

function atomicWrite(destination, text, mode = 0o600) {
  const temporary = path.join(path.dirname(destination), `.${path.basename(destination)}.${process.pid}.${randomUUID()}.tmp`);
  writeFileSync(temporary, text, { mode });
  renameSync(temporary, destination);
}

async function updateReceipt(receiptPath, mutate, readImpl = readFileSync) {
  let receipt;
  try {
    receipt = JSON.parse(readImpl(receiptPath, 'utf8'));
  } catch {
    receipt = { phases: [] };
  }
  mutate(receipt);
  atomicWrite(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`);
}

async function recordPhase(receiptPath, phase, detail, readImpl = readFileSync, status = '已完成') {
  await updateReceipt(receiptPath, (receipt) => {
    receipt.phases = Array.isArray(receipt.phases) ? receipt.phases : [];
    receipt.phases.push({ phase, at: new Date().toISOString(), detail, status });
  }, readImpl);
}

function run(command, args, { allowFailure = false } = {}) {
  return new Promise((resolve) => {
    execFile(command, args, { timeout: 60_000 }, (error, stdout, stderr) => {
      if (error && !allowFailure) {
        resolve({ ok: false, error: `${error.message}${stderr ? `: ${String(stderr).trim()}` : ''}` });
        return;
      }
      resolve({ ok: !error, output: String(stdout || '').trim() });
    });
  });
}

/** Shell 单引号安全转义：所有用户数据路径拼入 remediation 命令时使用。 */
function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function localUninstallCommand(config) {
  const serviceName = shellQuote(config.serviceName);
  const unitFile = shellQuote(`/etc/systemd/system/${config.serviceName}`);
  const installDir = shellQuote(config.installDir);
  return `sudo systemctl disable --now ${serviceName} && sudo rm -f ${unitFile} && sudo systemctl daemon-reload && sudo rm -rf ${installDir}`;
}

/** descendant 是否位于 ancestor 内部（含相等）。双方均为规范化绝对路径。 */
function isInside(ancestor, descendant) {
  if (ancestor === '/' || descendant === '/') return ancestor === descendant;
  const relative = path.relative(ancestor, descendant);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}

/**
 * 程序目录删除保护：installDir 的任何祖先/内部关系不得覆盖用户数据。
 * 检查全部保护路径（数据目录、状态、备份源、下载根、暂存根、插件目录），
 * 任一保护路径位于 installDir 内部（无论嵌套多少层）都拒绝删除。
 */
function assertInstallDirSafe(installDir, protectedPaths) {
  for (const candidate of protectedPaths) {
    if (!candidate) continue;
    const resolved = safeDirectory(candidate, '保护路径');
    if (isInside(installDir, resolved)) {
      throw Object.assign(
        new Error(`程序目录 ${installDir} 包含用户数据路径 ${resolved}，拒绝删除`),
        { code: 'UNINSTALL_DATA_OVERLAP' },
      );
    }
  }
}

async function reportReceiptToCenter({ controlUrl, agentToken, receiptPath, readImpl = readFileSync, fetchImpl = fetch }) {
  const receipt = JSON.parse(readImpl(receiptPath, 'utf8'));
  const body = JSON.stringify({
    nodeId: receipt.nodeId,
    deletionId: receipt.deletionId,
    commandId: receipt.commandId,
    status: receipt.status,
    phases: receipt.phases || [],
    dataDirPreserved: receipt.dataDirPreserved === true,
    error: receipt.error || null,
    finishedAt: receipt.finishedAt || null,
  });
  for (let attempt = 1; attempt <= RECEIPT_REPORT_ATTEMPTS; attempt += 1) {
    try {
      const response = await fetchImpl(`${controlUrl.replace(/\/+$/, '')}/api/agent/v1/uninstall-receipt`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(agentToken ? { authorization: `Bearer ${agentToken}` } : {}),
        },
        body,
        signal: AbortSignal.timeout(RECEIPT_REPORT_TIMEOUT_MS),
      });
      if (response.ok) {
        await updateReceipt(receiptPath, (draft) => { draft.receiptReported = true; }, readImpl);
        return true;
      }
    } catch {
      // 离线或中心不可达：有限重试，最终留在回执文件中由人工核查。
    }
    if (attempt < RECEIPT_REPORT_ATTEMPTS) {
      await new Promise((resolve) => setTimeout(resolve, 3000 * attempt));
    }
  }
  return false;
}

// 测试与宿主差异通过依赖注入替换；默认实现使用真实系统调用。
export async function runUninstall({
  commandFile,
  existsImpl = existsSync,
  lstatImpl = lstatSync,
  runImpl = run,
  rmImpl = rm,
  readImpl = readFileSync,
  fetchImpl,
  controlUrl,
  agentToken,
} = {}) {
  const raw = readImpl(commandFile, 'utf8');
  if (raw.length > MAX_COMMAND_JSON_BYTES) throw new Error('卸载命令文件过大');
  const config = JSON.parse(raw);
  const installDir = safeDirectory(config.installDir, 'installDir');
  const dataDir = safeDirectory(config.dataDir, 'dataDir');
  const serviceName = String(config.serviceName || '');
  if (!/^[A-Za-z0-9][A-Za-z0-9._@-]*\.service$/.test(serviceName)) {
    throw new Error('serviceName 必须是安全的 systemd 服务名');
  }
  const receiptPath = path.join(dataDir, 'uninstall-receipt.json');
  if (!existsImpl(receiptPath)) {
    throw new Error(`缺少卸载回执文件: ${receiptPath}`);
  }
  const unitFile = `/etc/systemd/system/${serviceName}`;
  const remediation = localUninstallCommand({ serviceName, installDir });

  // 用户数据保护：程序目录不得包含任何数据路径（多级嵌套也拒绝）。
  const protectedPaths = [dataDir, ...(Array.isArray(config.protectedPaths) ? config.protectedPaths : [])];
  try {
    assertInstallDirSafe(installDir, protectedPaths);
  } catch (error) {
    // 数据重叠也必须留下失败回执，中心与人工才能看到准确原因。
    await updateReceipt(receiptPath, (receipt) => {
      receipt.status = '失败';
      receipt.error = { code: error.code || 'UNINSTALL_DATA_OVERLAP', message: error.message, remediation };
      receipt.finishedAt = new Date().toISOString();
    }, readImpl);
    return { ok: false, error: error.code || 'UNINSTALL_DATA_OVERLAP', reported: false };
  }

  await updateReceipt(receiptPath, (receipt) => {
    receipt.startedAt = receipt.startedAt || new Date().toISOString();
    receipt.status = '运行中';
    receipt.installDir = installDir;
    receipt.dataDir = dataDir;
    receipt.serviceName = serviceName;
    receipt.localUninstallCommand = remediation;
  }, readImpl);

  const failWith = async (code, message) => {
    await updateReceipt(receiptPath, (receipt) => {
      receipt.status = '失败';
      receipt.error = { code, message, remediation };
      receipt.finishedAt = new Date().toISOString();
    }, readImpl);
    return { ok: false, error: code };
  };

  // 阶段 1：停止并禁用服务。幂等，失败如实终止。
  const stop = await runImpl('systemctl', ['stop', serviceName], { allowFailure: true });
  await recordPhase(receiptPath, '停止服务', stop.ok ? 'systemctl stop 完成' : `停止失败: ${stop.error || stop.output}`, readImpl,
    stop.ok ? '已完成' : '失败');
  if (!stop.ok) return { ...(await failWith('UNINSTALL_SERVICE_STOP_FAILED', `停止 systemd 服务失败: ${stop.error || stop.output || '未知错误'}`)), reported: false };

  const disable = await runImpl('systemctl', ['disable', serviceName], { allowFailure: true });
  await recordPhase(receiptPath, '禁用服务', disable.ok ? 'systemctl disable 完成' : `禁用失败: ${disable.error || disable.output}`, readImpl,
    disable.ok ? '已完成' : '失败');
  if (!disable.ok) return { ...(await failWith('UNINSTALL_SERVICE_DISABLE_FAILED', `禁用 systemd 服务失败: ${disable.error || disable.output || '未知错误'}`)), reported: false };

  // 阶段 2：删除服务单元并验证删除结果；符号链接同样删除（只删链接本身）。
  if (existsImpl(unitFile)) {
    const unitStat = lstatImpl(unitFile);
    if (unitStat?.isDirectory()) {
      return { ...(await failWith('UNINSTALL_UNIT_INVALID', `服务单元 ${unitFile} 是目录，拒绝处理`)), reported: false };
    }
    const removeUnit = await runImpl('rm', ['-f', unitFile], { allowFailure: true });
    const stillPresent = existsImpl(unitFile);
    await recordPhase(receiptPath, '删除服务单元',
      removeUnit.ok && !stillPresent ? `已删除 ${unitFile}` : `删除失败: ${removeUnit.error || removeUnit.output || '文件仍存在'}`,
      readImpl, removeUnit.ok && !stillPresent ? '已完成' : '失败');
    if (!removeUnit.ok || stillPresent) {
      return { ...(await failWith('UNINSTALL_UNIT_REMOVE_FAILED', `删除服务单元失败: ${removeUnit.error || removeUnit.output || '文件仍存在'}`)), reported: false };
    }
  } else {
    await recordPhase(receiptPath, '删除服务单元', '服务单元不存在，跳过', readImpl);
  }

  // 阶段 3：daemon-reload 结果如实记录；失败不得宣称已执行。
  const reload = await runImpl('systemctl', ['daemon-reload'], { allowFailure: true });
  await recordPhase(receiptPath, '重载 systemd', reload.ok ? 'daemon-reload 已执行' : `重载失败: ${reload.error || reload.output}`, readImpl,
    reload.ok ? '已完成' : '失败');
  if (!reload.ok) {
    return { ...(await failWith('UNINSTALL_DAEMON_RELOAD_FAILED', `systemctl daemon-reload 失败: ${reload.error || reload.output || '未知错误'}`)), reported: false };
  }

  // 阶段 4：删除程序目录。数据目录、备份源与下载目录属于用户数据，保留。
  if (existsImpl(installDir)) {
    // 再次校验（防止 receipt 中的路径被篡改后绕过首次检查）。
    try {
      assertInstallDirSafe(installDir, protectedPaths);
    } catch (error) {
      return { ...(await failWith(error.code || 'UNINSTALL_DATA_OVERLAP', error.message)), reported: false };
    }
    try {
      await rmImpl(installDir, { recursive: true, force: true });
    } catch (error) {
      return { ...(await failWith('UNINSTALL_FILES_REMOVE_FAILED', `删除程序目录失败: ${error.message}`)), reported: false };
    }
    if (existsImpl(installDir)) {
      return { ...(await failWith('UNINSTALL_FILES_REMOVE_FAILED', `程序目录删除后仍存在: ${installDir}`)), reported: false };
    }
    await recordPhase(receiptPath, '清理程序文件', `已删除 ${installDir}；用户数据目录 ${dataDir} 保留`, readImpl);
  } else {
    await recordPhase(receiptPath, '清理程序文件', '程序目录不存在，跳过', readImpl);
  }

  await updateReceipt(receiptPath, (receipt) => {
    receipt.status = '已完成';
    receipt.dataDirPreserved = true;
    receipt.finishedAt = new Date().toISOString();
  }, readImpl);

  // 阶段 5：一次性向中心回报终态回执；中心据此区分已完成/超时未知。
  const effectiveUrl = controlUrl || config.controlUrl;
  const effectiveToken = agentToken || config.agentToken || '';
  let reported = false;
  if (effectiveUrl) {
    reported = await reportReceiptToCenter({
      controlUrl: effectiveUrl,
      agentToken: effectiveToken,
      receiptPath,
      readImpl,
      fetchImpl,
    });
  }
  return { ok: true, reported };
}

async function main() {
  const argv = process.argv.slice(2);
  let commandFile = '';
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === '--command' && argv[index + 1]) commandFile = argv[index + 1];
  }
  if (!commandFile || !path.isAbsolute(commandFile)) {
    fail('用法: uninstaller.mjs --command /绝对路径/uninstall-command.json');
    return;
  }
  try {
    const result = await runUninstall({ commandFile });
    console.log(JSON.stringify({ status: result.ok ? '已完成' : '失败', ...result }));
    if (!result.ok) process.exitCode = 1;
  } catch (error) {
    fail(`卸载器执行失败: ${error.message}`);
  }
}

const invoked = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (import.meta.url === invoked) {
  main();
}
