import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { INSTALLER_SCRIPT } from '../src/services/installer.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const BUILD_SCRIPT = path.join(REPO_ROOT, 'scripts', 'build-agent-installer.mjs');

test('安装器脚本通过 bash -n 语法检查', () => {
  const check = spawnSync('bash', ['-n'], { input: INSTALLER_SCRIPT, encoding: 'utf8' });
  assert.ok(check.error === undefined || check.error === null, '环境缺少 bash，无法校验安装器脚本');
  assert.equal(check.status, 0, `bash -n 失败:\n${check.stderr}`);
});

test('安装器创建 0700 独立插件目录并写入 L2_PLUGIN_DIR 环境', () => {
  assert.ok(
    INSTALLER_SCRIPT.includes('install -d -m 0700 "$DATA_DIR" "$DATA_DIR/state" "$DATA_DIR/repository" "$DATA_DIR/restore" "$DATA_DIR/plugins"'),
    '安装器必须在目录准备步骤以 0700 创建 $DATA_DIR/plugins',
  );
  assert.ok(
    INSTALLER_SCRIPT.includes('printf \'L2_PLUGIN_DIR=%s\\n\' "$DATA_DIR/plugins"'),
    '服务环境必须写入 L2_PLUGIN_DIR 指向独立插件目录',
  );
  assert.ok(
    INSTALLER_SCRIPT.includes('validate_directory "$DATA_DIR" \'--data-dir\''),
    '插件目录来源 DATA_DIR 必须经过安全路径校验',
  );
  assert.ok(
    INSTALLER_SCRIPT.includes('EnvironmentFile=$ENVIRONMENT_FILE'),
    'systemd 单元必须加载包含 L2_PLUGIN_DIR 的环境文件',
  );
});

test('插件目录是持久数据：升级与重装路径清单不得清理或迁移 plugins', () => {
  // 提取脚本中所有操作 "$DATA_DIR/plugins" 的行，逐行审查操作类型。
  const lines = INSTALLER_SCRIPT.split('\n')
    .map((line) => line.trim())
    .filter((line) => line.includes('$DATA_DIR/plugins'));
  assert.ok(lines.length >= 2, '脚本必须同时创建并引用插件目录');
  for (const line of lines) {
    assert.match(line, /^(install -d|#|printf)/, `插件目录只允许创建与引用，禁止其他操作: ${line}`);
  }
  // 重装只迁移 state（重新注册场景），不得触碰插件目录。
  const stateMigration = INSTALLER_SCRIPT.includes('mv "$DATA_DIR/state" "$PREVIOUS_STATE/state"');
  const pluginMigration = /rm\s+(?:-rf\s+)?--?\s*.*plugins|mv\s+.*"\$DATA_DIR\/plugins"/;
  assert.ok(stateMigration, '脚本应保留既有 state 迁移语义');
  assert.equal(pluginMigration.test(INSTALLER_SCRIPT), false, '禁止删除或迁移插件目录');
  // cleanup 只作用于 mktemp 工作目录。
  const cleanupLine = INSTALLER_SCRIPT.split('\n').map((l) => l.trim())
    .find((l) => l.includes('rm -rf'));
  assert.ok(cleanupLine?.includes('-- "$WORK_DIR"'), '脚本清理只允许删除临时工作目录');
});

test('L2_PLUGIN_DIR 的值不可注入服务环境文件', () => {
  // agent.env 以 printf '%s' 直接写入；DATA_DIR 已被 validate_directory 约束为
  // ^/[A-Za-z0-9._/-]+$ 且不含 .. 与 //，因此不携带引号、空白或换行。
  assert.ok(
    INSTALLER_SCRIPT.includes('[[ "$value" =~ ^/[A-Za-z0-9._/-]+$ ]]'),
    'validate_directory 必须限定安全字符集',
  );
  const dataDirAssignment = INSTALLER_SCRIPT.includes('--data-dir) DATA_DIR="$2" ;;');
  assert.ok(dataDirAssignment, '--data-dir 必须先校验后使用');
  assert.ok(
    INSTALLER_SCRIPT.indexOf('validate_directory "$DATA_DIR" \'--data-dir\'')
      < INSTALLER_SCRIPT.indexOf('install -d -m 0700 "$DATA_DIR"'),
    'DATA_DIR 必须在创建任何子目录之前完成校验',
  );
});

/** 从 build-agent-installer.mjs 提取打包路径清单（required 数组 + tar 参数）。 */
function packagedPaths() {
  const source = readFileSync(BUILD_SCRIPT, 'utf8');
  const matches = [...source.matchAll(/'((?:agent|server|package\.json)[A-Za-z0-9._/-]*)'/g)];
  const paths = new Set(matches.map((match) => match[1]));
  assert.ok(paths.size >= 10, '打包清单解析失败');
  return paths;
}

function isPackaged(relative, packages) {
  if (packages.has(relative)) return true;
  // agent/src 整目录打包：任何 agent/src 下的文件都随包分发。
  return relative === 'agent/src' || relative.startsWith('agent/src/');
}

/** 解析模块静态导入闭包（from '...'），只允许相对路径与 node: 内置。 */
function importClosure(entries) {
  const seen = new Map();
  const queue = [...entries];
  while (queue.length > 0) {
    const file = queue.pop();
    if (seen.has(file)) continue;
    seen.set(file, true);
    const source = readFileSync(path.join(REPO_ROOT, file), 'utf8');
    const specifiers = [...source.matchAll(/from\s*'([^']+)'/g)].map((match) => match[1]);
    for (const specifier of specifiers) {
      if (specifier.startsWith('node:')) continue;
      assert.ok(
        specifier.startsWith('./') || specifier.startsWith('../'),
        `${file} 引用了非相对模块 ${specifier}，安装包无法自包含`,
      );
      const resolved = path.posix.normalize(
        path.posix.join(path.posix.dirname(file), specifier),
      );
      assert.ok(existsSync(path.join(REPO_ROOT, resolved)), `${file} 的导入目标不存在: ${resolved}`);
      const stat = statSync(path.join(REPO_ROOT, resolved));
      assert.ok(stat.isFile(), `${file} 的导入目标不是文件: ${resolved}`);
      queue.push(resolved);
    }
  }
  return [...seen.keys()].sort();
}

test('安装包静态导入闭包完整：插件同步所需的全部模块都在打包清单内', () => {
  const packages = packagedPaths();
  for (const required of [
    'server/src/services/plugin-packages.js',
    'server/src/services/plugin-write-lock.js',
    'server/src/services/plugin-compatibility.js',
    'server/src/services/plugin-distribution.js',
    'agent/src/plugins/plugin-sync.js',
    'agent/src/plugins/external-loader.js',
  ]) {
    assert.ok(packages.has(required), `打包清单必须包含 ${required}`);
    const stat = statSync(path.join(REPO_ROOT, required));
    assert.ok(stat.isFile() && !stat.isSymbolicLink(), `${required} 必须是普通文件`);
  }
  // 种子包含 plugin-sync.js：它的运行时动态导入目标 plugin-packages.js 及其
  // 全部静态依赖都必须随安装包分发（安装器预检只解析静态导入，运行时缺模块
  // 会让目标节点的心跳同步在首包安装时崩溃）。
  const closure = importClosure(['agent/src/index.js', 'agent/src/plugins/plugin-sync.js']);
  const missing = closure.filter((file) => !isPackaged(file, packages));
  assert.deepEqual(
    missing,
    [],
    'Agent 运行时静态导入闭包超出打包清单，安装器依赖预检将在目标节点失败',
  );
  assert.ok(closure.includes('agent/src/plugins/plugin-sync.js'), '主循环必须接线插件同步模块');
  assert.ok(closure.includes('server/src/services/plugin-distribution.js'),
    'plugin-packages 的静态依赖必须在包内');
  assert.ok(closure.includes('server/src/services/plugin-compatibility.js'),
    '插件兼容性契约必须在包内');
  // provider-registry.js 只被服务端管理员流程动态导入（synchronizeExternalRuntime），
  // Agent 的 verifyInstalledPlugin/verifyPluginPackageBytes 路径不可达：不应打包。
  assert.equal(
    closure.includes('server/src/services/provider-registry.js'),
    false,
    '服务端管理专用注册表不应进入 Agent 安装包',
  );
});

test('插件同步运行时契约：verifyPluginPackageBytes 与 verifyInstalledPlugin 可用', async () => {
  // plugin-sync.js 通过运行时动态 import 复用服务端共享验签实现，且明确
  // fail closed（无此接口则拒绝安装）。锁定该接口存在，防止双向漂移。
  const pluginPackages = await import('../src/services/plugin-packages.js');
  assert.equal(typeof pluginPackages.verifyPluginPackageBytes, 'function',
    '共享插件包校验接口必须存在（Agent fail closed 依赖它）');
  assert.equal(typeof pluginPackages.verifyInstalledPlugin, 'function',
    '已安装插件校验接口必须存在（external-loader 依赖它）');
  assert.equal(typeof pluginPackages.MAX_PLUGIN_ZIP_BYTES, 'number');
});

test('安装器脚本把外部插件目录写进帮助文本，运维可见升级保留语义', () => {
  assert.match(INSTALLER_SCRIPT, /外部插件目录默认为数据目录下的 plugins/);
  assert.match(INSTALLER_SCRIPT, /升级与重装\s*不清空其中已安装插件/);
});
