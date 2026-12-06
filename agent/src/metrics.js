import { existsSync, readFileSync } from 'node:fs';
import { readFile, statfs } from 'node:fs/promises';
import os from 'node:os';
import { AgentError } from './errors.js';

// 资源采样使用 Node 内置能力与 Linux /proc 文件，不引入任何第三方依赖：
// systeminformation（MIT）已调研，但安装器当前是零 npm install 的离线一行
// 安装形态，引入运行时依赖会破坏该形态；内置采样同样覆盖 CPU/内存/磁盘/网络。

const MOUNTINFO = '/proc/self/mountinfo';
const NETWORK_DEV = '/proc/net/dev';
const MAX_DISKS = 64;
const MIN_NETWORK_INTERVAL_MS = 1000;

// mountinfo 与 /proc/net/dev 使用八进制转义表示空白字符。
function unescapeMountField(value) {
  return value.replace(/\\(\d{3})/g, (match, code) => {
    const parsed = Number.parseInt(code, 8);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 255) return match;
    return String.fromCharCode(parsed);
  });
}

const PSEUDO_FILESYSTEM_TYPES = new Set([
  'proc', 'sysfs', 'devtmpfs', 'devpts', 'tmpfs', 'ramfs', 'cgroup', 'cgroup2',
  'securityfs', 'debugfs', 'tracefs', 'pstore', 'bpf', 'bpf_fs', 'configfs',
  'autofs', 'mqueue', 'hugetlbfs', 'efivarfs', 'fusectl', 'cramfs', 'squashfs',
  'iso9660', 'udf', 'nsfs', 'rpc_pipefs', 'devdir', 'dev',
]);

const VIRTUAL_NETWORK_PREFIXES = ['lo', 'veth', 'docker', 'br-', 'virbr', 'tap', 'tun', 'vEthernet', 'dummy', 'sit', 'wlx-none'];

// 容器运行时在宿主机上的内部挂载点不属于用户关心的存储布局。
const CONTAINER_RUNTIME_MARKERS = ['/docker/', '/containers/', '/kubelet/', '/containerd/'];

function isRuntimeInternalMount(mountpoint) {
  return CONTAINER_RUNTIME_MARKERS.some((marker) => mountpoint.includes(marker));
}

function isVirtualInterface(name) {
  if (name === 'lo' || name.startsWith('lo:')) return true;
  return VIRTUAL_NETWORK_PREFIXES.some((prefix) => name.startsWith(prefix));
}

/** 容器形态探测：仅用于详情展示采集范围，失败视为非容器。 */
export function detectContainerEnvironment({ existsImpl = existsSync, readFileSyncImpl = readFileSync } = {}) {
  try {
    if (existsImpl('/.dockerenv') || existsImpl('/run/.containerenv')) return true;
    const cgroup = String(readFileSyncImpl('/proc/self/cgroup', 'utf8'));
    return /(?:docker|containerd|kubepods|lxc|libpod)/.test(cgroup);
  } catch {
    return false;
  }
}

function parseMountinfo(text) {
  const mounts = [];
  for (const line of String(text).split('\n')) {
    if (!line.trim()) continue;
    const fields = line.split(' ');
    // mountinfo: id parent major:minor root mountpoint options... - fstype source superoptions
    const hyphen = fields.indexOf('-');
    if (hyphen < 6) continue;
    const mountpoint = unescapeMountField(fields[4]);
    const fstype = fields[hyphen + 1];
    if (!mountpoint.startsWith('/') || !fstype) continue;
    mounts.push({ mountpoint, fstype });
  }
  return mounts;
}

function roundUsagePercent(value) {
  if (!Number.isFinite(value) || value < 0) return null;
  return Math.round(Math.min(value, 100) * 10) / 10;
}

/**
 * Create a stateful resource sampler. Each sample compares against the previous
 * one for rate metrics (CPU usage, network throughput); the first call only
 * establishes a baseline, so callers should warm the sampler during startup.
 * Any sub-metric failure is silently omitted; sampling never throws.
 */
export function createResourceMetricsSampler({
  osModule = os,
  readFileImpl = readFile,
  statfsImpl = statfs,
  existsImpl = existsSync,
  readFileSyncImpl = readFileSync,
  now = () => Date.now(),
} = {}) {
  let previousCpu = null;
  let previousNetwork = null;
  let previousAtMs = null;

  function readProc(file) {
    return readFileImpl(file, 'utf8');
  }

  async function sampleCpu(atMs) {
    try {
      const cpus = osModule.cpus?.() || [];
      if (!Array.isArray(cpus) || cpus.length === 0 || !cpus[0]?.model) return null;
      let idle = 0;
      let total = 0;
      for (const cpu of cpus) {
        const times = cpu.times || {};
        idle += Number(times.idle || 0);
        total += Number(times.user || 0) + Number(times.nice || 0) + Number(times.sys || 0)
          + Number(times.idle || 0) + Number(times.irq || 0);
      }
      const cpu = { model: String(cpus[0].model).slice(0, 200), cores: cpus.length, usagePercent: null };
      if (previousCpu !== null && previousAtMs !== null && atMs > previousAtMs) {
        const idleDelta = idle - previousCpu.idle;
        const totalDelta = total - previousCpu.total;
        if (totalDelta > 0 && idleDelta >= 0) {
          cpu.usagePercent = roundUsagePercent((1 - idleDelta / totalDelta) * 100);
        }
      }
      previousCpu = { idle, total };
      return cpu;
    } catch {
      return null;
    }
  }

  async function sampleMemory() {
    try {
      const totalBytes = Number(osModule.totalmem?.());
      const freeBytes = Number(osModule.freemem?.());
      if (!Number.isSafeInteger(totalBytes) || totalBytes <= 0
        || !Number.isSafeInteger(freeBytes) || freeBytes < 0) return null;
      const usedBytes = totalBytes - freeBytes;
      if (usedBytes < 0) return null;
      return { usedBytes, totalBytes };
    } catch {
      return null;
    }
  }

  function sampleSystem(container) {
    try {
      const platform = String(osModule.platform?.() || '');
      const arch = String(osModule.arch?.() || '');
      const uptimeSeconds = Math.max(0, Math.floor(Number(osModule.uptime?.()) || 0));
      if (!platform || !arch) return null;
      return { platform, arch, uptimeSeconds, container };
    } catch {
      return null;
    }
  }

  async function sampleDisks() {
    let mounts;
    try {
      mounts = parseMountinfo(await readProc(MOUNTINFO));
    } catch {
      return null;
    }
    const disks = [];
    const seen = new Set();
    try {
      for (const { mountpoint, fstype } of mounts) {
        if (disks.length >= MAX_DISKS) break;
        if (seen.has(mountpoint) || PSEUDO_FILESYSTEM_TYPES.has(fstype)) continue;
        // 容器内 overlay 是根文件系统本身，保留；宿主机运行时内部挂载过滤。
        if (fstype === 'overlay' && mountpoint !== '/' && isRuntimeInternalMount(mountpoint)) continue;
        if (isRuntimeInternalMount(mountpoint) && mountpoint !== '/') continue;
        seen.add(mountpoint);
        let stat;
        try { stat = await statfsImpl(mountpoint); } catch { continue; }
        const blockSize = Number(stat.bsize);
        const blocks = Number(stat.blocks);
        const free = Number(stat.bfree);
        // Linux statfs flags: ST_RDONLY = 0x1。bavail < bfree 是 root 保留块的
        // 正常现象，不能作为只读判定。
        const readOnly = Number(stat.flags) > 0 && (Number(stat.flags) & 0x1) !== 0;
        if (!Number.isSafeInteger(blockSize) || blockSize <= 0
          || !Number.isSafeInteger(blocks) || blocks <= 0) continue;
        const totalBytes = blocks * blockSize;
        const usedBytes = (blocks - free) * blockSize;
        if (!Number.isSafeInteger(totalBytes) || totalBytes <= 0
          || !Number.isSafeInteger(usedBytes) || usedBytes < 0) continue;
        disks.push({ mount: mountpoint, usedBytes, totalBytes, ...(readOnly ? { readOnly: true } : {}) });
      }
    } catch {
      return null;
    }
    if (disks.length === 0) return null;
    disks.sort((a, b) => a.mount.localeCompare(b.mount));
    return disks;
  }

  async function sampleNetwork(atMs) {
    let text;
    try {
      text = await readProc(NETWORK_DEV);
    } catch {
      return null;
    }
    let rxBytes = 0;
    let txBytes = 0;
    for (const line of String(text).split('\n').slice(2)) {
      const [rawName, rest] = line.split(':');
      if (!rest) continue;
      const name = rawName.trim();
      if (!name || isVirtualInterface(name)) continue;
      const counters = rest.trim().split(/\s+/).map(Number);
      if (counters.length < 9 || !Number.isSafeInteger(counters[0]) || !Number.isSafeInteger(counters[8])
        || counters[0] < 0 || counters[8] < 0) continue;
      rxBytes += counters[0];
      txBytes += counters[8];
    }
    const network = { rxBytesPerSecond: null, txBytesPerSecond: null };
    if (previousNetwork !== null && previousAtMs !== null && atMs - previousAtMs >= MIN_NETWORK_INTERVAL_MS) {
      const seconds = (atMs - previousAtMs) / 1000;
      const rxDelta = rxBytes - previousNetwork.rxBytes;
      const txDelta = txBytes - previousNetwork.txBytes;
      if (rxDelta >= 0 && txDelta >= 0) {
        network.rxBytesPerSecond = Math.round(rxDelta / seconds);
        network.txBytesPerSecond = Math.round(txDelta / seconds);
      }
    }
    previousNetwork = { rxBytes, txBytes };
    return network;
  }

  return {
    /** Warm up rate baselines so the first real heartbeat carries rates. */
    async warmUp() {
      const atMs = now();
      await sampleCpu(atMs);
      await sampleNetwork(atMs);
      previousAtMs = atMs;
      return true;
    },

    async sample() {
      const atMs = now();
      let cpu;
      let memory;
      let system;
      let disks;
      let network;
      try {
        cpu = await sampleCpu(atMs);
        memory = await sampleMemory();
        const container = detectContainerEnvironment({ existsImpl, readFileSyncImpl });
        system = sampleSystem(container);
        disks = await sampleDisks();
        network = await sampleNetwork(atMs);
        previousAtMs = atMs;
      } catch {
        // Sampling must never break the heartbeat; report only what succeeded.
        return null;
      }
      const metrics = {
        sampledAt: new Date(atMs).toISOString(),
        ...(cpu ? { cpu } : {}),
        ...(memory ? { memory } : {}),
        ...(system ? { system } : {}),
        ...(disks ? { disks } : {}),
        ...(network ? { network } : {}),
      };
      return metrics;
    },
  };
}

/** Validate a heartbeat metrics payload per the frozen control-plane contract. */
export function normalizeHeartbeatMetrics(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'object' || Array.isArray(value)) {
    throw new AgentError('INVALID_CONFIG', '心跳 metrics 必须是对象');
  }
  const safeNumber = (input, label) => {
    const parsed = Number(input);
    if (!Number.isFinite(parsed) || parsed < 0) throw new AgentError('INVALID_CONFIG', `metrics.${label} 必须是非负数`);
    return parsed;
  };
  if (!value.sampledAt || !Number.isFinite(Date.parse(value.sampledAt))) {
    throw new AgentError('INVALID_CONFIG', 'metrics.sampledAt 必须是有效时间');
  }
  const cpu = value.cpu === undefined ? null : value.cpu;
  const memory = value.memory === undefined ? null : value.memory;
  const system = value.system === undefined ? null : value.system;
  const disks = value.disks === undefined ? null : value.disks;
  const network = value.network === undefined ? null : value.network;
  if (cpu !== null && (typeof cpu !== 'object' || Array.isArray(cpu)
    || (cpu.usagePercent !== null && cpu.usagePercent !== undefined
      && (roundUsagePercent(safeNumber(cpu.usagePercent, 'cpu.usagePercent')) === null || safeNumber(cpu.usagePercent, 'cpu.usagePercent') > 100))
    || (cpu.cores !== undefined && !Number.isSafeInteger(cpu.cores))
    || (cpu.model !== undefined && typeof cpu.model !== 'string'))) {
    throw new AgentError('INVALID_CONFIG', 'metrics.cpu 结构无效');
  }
  if (memory !== null && (typeof memory !== 'object' || Array.isArray(memory)
    || !Number.isSafeInteger(memory.usedBytes) || !Number.isSafeInteger(memory.totalBytes)
    || memory.usedBytes < 0 || memory.totalBytes <= 0)) {
    throw new AgentError('INVALID_CONFIG', 'metrics.memory 结构无效');
  }
  if (system !== null && (typeof system !== 'object' || Array.isArray(system)
    || typeof system.platform !== 'string' || typeof system.arch !== 'string'
    || !Number.isSafeInteger(system.uptimeSeconds) || system.uptimeSeconds < 0
    || typeof system.container !== 'boolean')) {
    throw new AgentError('INVALID_CONFIG', 'metrics.system 结构无效');
  }
  if (disks !== null) {
    if (!Array.isArray(disks) || disks.length > MAX_DISKS) throw new AgentError('INVALID_CONFIG', 'metrics.disks 结构无效');
    for (const disk of disks) {
      if (!disk || typeof disk.mount !== 'string' || !disk.mount.startsWith('/')
        || !Number.isSafeInteger(disk.usedBytes) || !Number.isSafeInteger(disk.totalBytes)
        || disk.usedBytes < 0 || disk.totalBytes <= 0) {
        throw new AgentError('INVALID_CONFIG', 'metrics.disks 条目无效');
      }
    }
  }
  if (network !== null && (typeof network !== 'object' || Array.isArray(network)
    || (network.rxBytesPerSecond !== null && network.rxBytesPerSecond !== undefined && !Number.isFinite(safeNumber(network.rxBytesPerSecond, 'network.rxBytesPerSecond')))
    || (network.txBytesPerSecond !== null && network.txBytesPerSecond !== undefined && !Number.isFinite(safeNumber(network.txBytesPerSecond, 'network.txBytesPerSecond'))))) {
    throw new AgentError('INVALID_CONFIG', 'metrics.network 结构无效');
  }
  return {
    sampledAt: value.sampledAt,
    ...(cpu ? { cpu } : {}),
    ...(memory ? { memory } : {}),
    ...(system ? { system } : {}),
    ...(disks ? { disks } : {}),
    ...(network ? { network } : {}),
  };
}
