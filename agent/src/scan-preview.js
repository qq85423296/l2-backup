import { AgentError } from './errors.js';
import { scanSourceInventory } from './backup.js';
import { normalizeFilters } from './config.js';

/**
 * Read-only source inventory. This never reads file contents, creates a backup
 * version, encrypts objects or creates a cloud plan. It uses the same source
 * boundary and symlink checks as the real backup path.
 */
export async function previewSources({
  sourcePaths,
  sourceRoots,
  excludedRoots = [],
  maxFiles = 10_000,
  maxBytes = 1024 * 1024 * 1024 * 1024,
  filters = {},
  stableWindowMs,
  maxFileSizeBytes,
  now,
}) {
  if (!Array.isArray(sourcePaths) || sourcePaths.length === 0) {
    throw new AgentError('INVALID_COMMAND', '扫描预览需要至少一个 sourcePath');
  }
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles > 100_000
    || !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new AgentError('INVALID_CONFIG', '扫描预览文件/字节预算无效');
  }
  const requestedFilters = normalizeFilters(filters);
  const inventory = await scanSourceInventory(sourcePaths, sourceRoots, excludedRoots, {
    maxFiles,
    maxBytes,
    filters: {
      ...requestedFilters,
      ...(maxFileSizeBytes !== undefined ? { maxFileSizeBytes } : {}),
    },
    stableWindowMs,
    now,
  });
  const { entries, stats } = inventory;
  const files = entries.filter((entry) => entry.type === 'file');
  const directories = entries.filter((entry) => entry.type === 'directory');
  return {
    type: 'scan-preview/1',
    scannedAt: new Date().toISOString(),
    fileCount: files.length,
    directoryCount: directories.length,
    totalBytes: files.reduce((total, entry) => total + entry.scanStat.size, 0),
    limits: { maxFiles, maxBytes, maxFileSizeBytes: inventory.filters.maxFileSizeBytes },
    filters: inventory.filters,
    filterStats: stats,
    skipped: {
      fileCount: stats.excludedIncludeCount + stats.excludedExcludeCount + stats.oversizedFileCount + stats.unstableFileCount,
      oversizedFileCount: stats.oversizedFileCount,
      oversizedBytes: stats.oversizedBytes,
      unstableFileCount: stats.unstableFileCount,
      unstableBytes: stats.unstableBytes,
    },
    truncated: false,
    entries: entries.map((entry) => ({
      type: entry.type,
      path: entry.path,
      mode: entry.mode,
      mtimeMs: entry.mtimeMs,
      ...(entry.type === 'file' ? { sizeBytes: entry.scanStat.size } : {}),
    })),
  };
}
