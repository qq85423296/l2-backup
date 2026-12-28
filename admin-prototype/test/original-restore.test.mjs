import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  ORIGINAL_RESTORE_MAX_FAILED_PATHS,
  ORIGINAL_RESTORE_MAX_PATHS,
  buildOriginalRestorePayload,
  createOriginalManifestLoader,
  createOriginalManifestState,
  createOriginalRestoreIdempotencyTracker,
  describeManifestLoadError,
  describeOriginalFiles,
  expandOriginalSelection,
  isOriginalRestoreOperation,
  isSafeRelativePath,
  isValidDigestFormat,
  manifestListLabelMap,
  manifestListLabel,
  newOriginalRestoreIdempotencyKey,
  originalFailedPaths,
  originalManifestPath,
  originalManifestUsableForBatch,
  originalRestoreErrorMessage,
  originalRestoreIntentFingerprint,
  originalRestorePath,
  originalRestoreResultSummary,
  originalRestoreStatusText,
  originalRestoreStatusTone,
  originalTargetDir,
  parseOriginalManifest,
} from '../src/utils/original-restore.ts'

const digest = char => `sha256:${char.repeat(64)}`

function manifestPayload(entries, overrides = {}) {
  return { manifestDigest: digest('a'), entries, ...overrides }
}

/** 覆盖目录、空目录、零字节文件与普通文件的对象形式清单。 */
function sampleEntries() {
  return [
    { path: 'docs', type: 'directory' },
    { path: 'docs/empty', type: 'directory' },
    { path: 'docs/a.txt', type: 'file', size: 12, plaintextDigest: digest('1') },
    { path: 'docs/sub', type: 'directory' },
    { path: 'docs/sub/b.bin', type: 'file', size: 0, plaintextDigest: digest('2') },
    { path: 'root.dat', type: 'file', size: 100, plaintextDigest: digest('3') },
  ]
}

function parsedSample() {
  const parsed = parseOriginalManifest(manifestPayload(sampleEntries()))
  assert.equal(parsed.ok, true)
  return parsed.manifest
}

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

test('manifest parser accepts object and tuple entries, empty directories and zero-byte files', () => {
  const manifest = parsedSample()
  assert.equal(manifest.manifestDigest, digest('a'))
  // 条目按路径字符串升序排列
  assert.deepEqual(manifest.entries.map(entry => entry.path), [
    'docs', 'docs/a.txt', 'docs/empty', 'docs/sub', 'docs/sub/b.bin', 'root.dat',
  ])
  const zeroByte = manifest.entries.find(entry => entry.path === 'docs/sub/b.bin')
  assert.equal(zeroByte.type, 'file')
  assert.equal(zeroByte.size, 0)
  assert.equal(zeroByte.plaintextDigest, digest('2'))
  const emptyDirectory = manifest.entries.find(entry => entry.path === 'docs/empty')
  assert.equal(emptyDirectory.type, 'directory')
  assert.equal(emptyDirectory.size, null)
  assert.equal(emptyDirectory.plaintextDigest, null)

  // 元组形式 [path,"file",size,plaintextDigest] / [path,"directory",null,null] 同样可解析
  const tuple = parseOriginalManifest(manifestPayload([
    ['目录甲', 'directory', null, null],
    ['目录甲/文件.txt', 'file', 5, digest('9')],
  ]))
  assert.equal(tuple.ok, true)
  assert.deepEqual(tuple.manifest.entries.map(entry => entry.type), ['directory', 'file'])

  // 服务端 GET /manifest DTO 字段（sizeBytes/sha256，含 truncated/complete 标志）按原样可解析
  const serverDto = parseOriginalManifest({
    versionId: 'vs-1',
    manifestDigest: digest('c'),
    truncated: false,
    complete: true,
    entries: [
      { path: '资料', type: 'directory', sizeBytes: null, sha256: null, mode: 0o755, mtimeMs: 1 },
      { path: '资料/零字节.txt', type: 'file', sizeBytes: 0, sha256: digest('0'), mode: 0o644, mtimeMs: 2 },
      { path: '资料/大文件.bin', type: 'file', sizeBytes: 4096, sha256: digest('f'), mode: 0o644, mtimeMs: 3 },
    ],
  })
  assert.equal(serverDto.ok, true)
  assert.deepEqual(serverDto.manifest.entries.map(entry => entry.path), ['资料', '资料/大文件.bin', '资料/零字节.txt'])
  assert.equal(serverDto.manifest.entries.find(entry => entry.path === '资料/零字节.txt').size, 0)
  assert.equal(serverDto.manifest.entries.find(entry => entry.path === '资料/大文件.bin').plaintextDigest, digest('f'))
  assert.equal(serverDto.manifest.entries.find(entry => entry.path === '资料').size, null)
})

test('manifest rejections distinguish truncated or missing manifests from invalid content', () => {
  // 清单缺失或截断：提示改用下载备份包或离线取回
  for (const payload of [
    manifestPayload(sampleEntries(), { truncated: true }),
    manifestPayload(sampleEntries(), { complete: false }),
    { manifestDigest: digest('a'), entries: [] },
    { manifestDigest: digest('a') },
  ]) {
    const parsed = parseOriginalManifest(payload)
    assert.equal(parsed.ok, false, JSON.stringify(payload))
    assert.equal(parsed.rejection.code, 'MANIFEST_INCOMPLETE')
    assert.match(parsed.rejection.message, /下载备份包|离线取回/)
  }
  // 无效内容：摘要格式、条目类型、大小、路径与冲突均给出具体说明
  for (const [payload, pattern] of [
    [manifestPayload(sampleEntries(), { manifestDigest: 'sha256:short' }), /manifestDigest/],
    [manifestPayload(sampleEntries(), { manifestDigest: 'md5:' + 'a'.repeat(32) }), /manifestDigest/],
    [{ entries: sampleEntries() }, /manifestDigest/],
    [manifestPayload([{ path: 'a', type: 'symlink' }]), /类型/],
    [manifestPayload([{ path: 'a', type: 'file', size: -1, plaintextDigest: digest('1') }]), /大小/],
    [manifestPayload([{ path: 'a', type: 'file', size: 1.5, plaintextDigest: digest('1') }]), /大小/],
    [manifestPayload([{ path: 'a', type: 'file', size: 3, plaintextDigest: 'sha256:UPPER' + 'a'.repeat(58) }]), /摘要/],
    [manifestPayload([{ path: 'a', type: 'directory', size: 3 }]), /不应携带大小/],
    [manifestPayload([{ path: 'a', type: 'directory', plaintextDigest: digest('1') }]), /不应携带摘要/],
    [manifestPayload([...sampleEntries(), { path: 'docs', type: 'directory' }]), /重复/],
    [manifestPayload([{ path: '/abs/a', type: 'file', size: 1, plaintextDigest: digest('1') }]), /相对路径/],
    [manifestPayload([{ path: 'a/../b', type: 'file', size: 1, plaintextDigest: digest('1') }]), /相对路径/],
    [manifestPayload([{ path: 'a\\b', type: 'file', size: 1, plaintextDigest: digest('1') }]), /相对路径/],
    [manifestPayload([{ path: 'docs/a.txt/child', type: 'file', size: 1, plaintextDigest: digest('1') }, ...sampleEntries()]), /冲突/],
    ['not-an-object', /格式无效/],
  ]) {
    const parsed = parseOriginalManifest(payload)
    assert.equal(parsed.ok, false, JSON.stringify(payload))
    assert.equal(parsed.rejection.code, 'MANIFEST_INVALID')
    assert.match(parsed.rejection.message, pattern)
  }
  // 摘要与路径的独立校验函数
  assert.equal(isValidDigestFormat(digest('f')), true)
  assert.equal(isValidDigestFormat('sha256:XYZ'), false)
  assert.equal(isSafeRelativePath('a/b.txt'), true)
  assert.equal(isSafeRelativePath(''), false)
  assert.equal(isSafeRelativePath('./a'), false)
})

test('selection expansion counts directories, descendants and overlap exactly once', () => {
  const manifest = parsedSample()
  // 目录选择包含全部后代；与已选子项交叠只计一次
  const overlap = expandOriginalSelection(manifest, ['docs/a.txt', 'docs'])
  assert.equal(overlap.ok, true)
  assert.deepEqual(overlap.stats.paths, ['docs', 'docs/a.txt'])
  assert.deepEqual(overlap.stats.expandedPaths, ['docs', 'docs/a.txt', 'docs/empty', 'docs/sub', 'docs/sub/b.bin'])
  assert.equal(overlap.stats.fileCount, 2)
  assert.equal(overlap.stats.directoryCount, 3)
  assert.equal(overlap.stats.sizeBytes, 12)
  // 嵌套目录选择交叠去重
  const nested = expandOriginalSelection(manifest, ['docs', 'docs/sub'])
  assert.deepEqual(nested.stats.expandedPaths, overlap.stats.expandedPaths)
  // 单独空目录：仅目录计数
  const emptyDir = expandOriginalSelection(manifest, ['docs/empty'])
  assert.deepEqual(emptyDir.stats.expandedPaths, ['docs/empty'])
  assert.equal(emptyDir.stats.fileCount, 0)
  assert.equal(emptyDir.stats.directoryCount, 1)
  assert.equal(emptyDir.stats.sizeBytes, 0)
  // 单独零字节文件：计入文件与 0 字节
  const zeroByte = expandOriginalSelection(manifest, ['docs/sub/b.bin'])
  assert.deepEqual(zeroByte.stats.expandedPaths, ['docs/sub/b.bin'])
  assert.equal(zeroByte.stats.fileCount, 1)
  assert.equal(zeroByte.stats.sizeBytes, 0)
  // 单独普通文件
  const single = expandOriginalSelection(manifest, ['root.dat'])
  assert.equal(single.stats.fileCount, 1)
  assert.equal(single.stats.sizeBytes, 100)
  // 未知选择与非法路径明确报错
  assert.equal(expandOriginalSelection(manifest, ['nope.txt']).ok, false)
  assert.match(expandOriginalSelection(manifest, ['nope.txt']).error, /不在批次清单内：nope\.txt/)
  assert.equal(expandOriginalSelection(manifest, ['../etc']).ok, false)
})

test('restore payload follows the frozen request contract with strict validation', () => {
  const payload = buildOriginalRestorePayload('node-1', {
    manifestDigest: digest('a'),
    paths: ['root.dat', 'docs', 'root.dat'],
  })
  assert.deepEqual(payload, { mode: 'original', targetNodeId: 'node-1', manifestDigest: digest('a'), paths: ['docs', 'root.dat'] })
  // 指定目录：去空白后携带
  const withPath = buildOriginalRestorePayload('node-1', { manifestDigest: digest('a'), paths: ['docs'], targetPath: ' 恢复目录 ' })
  assert.equal(withPath.targetPath, '恢复目录')
  // 空白 targetPath 不携带
  assert.equal(buildOriginalRestorePayload('node-1', { manifestDigest: digest('a'), paths: ['docs'], targetPath: '   ' }).targetPath, undefined)
  // 契约拒绝：空选择、超限、非法摘要、非法目标目录
  assert.throws(() => buildOriginalRestorePayload('node-1', { manifestDigest: digest('a'), paths: [] }), /请先在明文清单中选择/)
  const tooMany = Array.from({ length: ORIGINAL_RESTORE_MAX_PATHS + 1 }, (_, index) => `p${index}`)
  assert.throws(() => buildOriginalRestorePayload('node-1', { manifestDigest: digest('a'), paths: tooMany }), /最多选择 1000 个路径/)
  assert.throws(() => buildOriginalRestorePayload('node-1', { manifestDigest: 'sha256:bad', paths: ['docs'] }), /清单摘要无效/)
  assert.throws(() => buildOriginalRestorePayload('', { manifestDigest: digest('a'), paths: ['docs'] }), /目标节点/)
  assert.throws(() => buildOriginalRestorePayload('node-1', { manifestDigest: digest('a'), paths: ['docs'], targetPath: '/abs' }), /相对子目录/)
  assert.throws(() => buildOriginalRestorePayload('node-1', { manifestDigest: digest('a'), paths: ['docs'], targetPath: 'a/../b' }), /相对子目录/)
  assert.throws(() => buildOriginalRestorePayload('node-1', {
    manifestDigest: digest('a'), paths: ['docs'], targetPath: Array.from({ length: 9 }, () => 'd').join('/'),
  }), /最多 8 层/)
  // 请求地址独立于旧恢复入口
  assert.equal(originalRestorePath('batch/1'), '/api/v1/backup-sets/batch%2F1/restore-originals')
  assert.equal(originalManifestPath('batch 1'), '/api/v1/backup-sets/batch%201/manifest')
})

test('original job status keeps Chinese states with tone and operation detection', () => {
  for (const [row, expected] of [
    [{ operation: 'original', statusCode: 'QUEUED' }, '排队中'],
    [{ operation: 'original', statusCode: 'PENDING' }, '排队中'],
    [{ operation: 'original', statusCode: 'RUNNING' }, '恢复执行中'],
    [{ operation: 'original', statusCode: 'RESTORING' }, '恢复执行中'],
    [{ operation: 'original', statusCode: 'SUCCEEDED' }, '已完成'],
    [{ operation: 'original', statusCode: 'FAILED' }, '恢复失败'],
    [{ operation: 'original', statusCode: 'UNKNOWN' }, '结果未知'],
    [{ operation: 'original', status: '恢复执行中' }, '恢复执行中'],
    [{ operation: 'original', status: '已完成' }, '已完成'],
    [{ operation: 'original' }, '排队中'],
  ]) {
    assert.equal(originalRestoreStatusText(row), expected, JSON.stringify(row))
  }
  assert.equal(originalRestoreStatusTone({ operation: 'original', statusCode: 'SUCCEEDED' }), 'success')
  assert.equal(originalRestoreStatusTone({ operation: 'original', statusCode: 'FAILED' }), 'danger')
  assert.equal(originalRestoreStatusTone({ operation: 'original', statusCode: 'UNKNOWN' }), 'danger')
  assert.equal(originalRestoreStatusTone({ operation: 'original', statusCode: 'RUNNING' }), 'info')
  assert.equal(isOriginalRestoreOperation({ operation: 'original' }), true)
  assert.equal(isOriginalRestoreOperation({ operation: 'download' }), false)
  assert.equal(isOriginalRestoreOperation({}), false)
})

test('receipt projection keeps target directory, completion statistics and failed paths', () => {
  // 具体目录：优先成功回执 targetDir，其次上报根 + 相对目录
  assert.equal(originalTargetDir({ operation: 'original', result: { targetDir: '/data/download/original-r1' } }), '/data/download/original-r1')
  assert.equal(originalTargetDir({ operation: 'original', targetRoot: '/data/download/', path: 'original-r2' }), '/data/download/original-r2')
  assert.equal(originalTargetDir({ operation: 'original', path: 'original-r3' }), 'original-r3')
  assert.equal(originalTargetDir({}), '—')
  // 完成统计：文件/目录/字节与复读核验
  const summary = originalRestoreResultSummary({
    operation: 'original',
    result: { fileCount: 3, directoryCount: 1, sizeBytes: 2048, verified: true },
  })
  assert.equal(summary, '文件 3 个 · 目录 1 个 · 2048 字节 · 内容复读核验通过')
  assert.equal(originalRestoreResultSummary({ operation: 'original', result: { fileCount: 2, directoryCount: 0, sizeBytes: 0 } }), '文件 2 个 · 目录 0 个 · 0 字节')
  // 非原文件恢复作业或缺失回执不产生统计
  assert.equal(originalRestoreResultSummary({ operation: 'download', result: { fileCount: 3 } }), '')
  assert.equal(originalRestoreResultSummary({ operation: 'original', result: null }), '')
  // 失败回执：脱敏错误信息 + 缺失或损坏项（最多 20 项，限清单内相对路径）
  const failedPaths = [...Array(30)].map((_, index) => `missing/${index}.txt`)
  const failed = { code: 'RESTORE_VERIFY_FAILED', message: '部分原文件缺失或损坏', failedPaths: [...failedPaths, '../unsafe', 42] }
  assert.equal(originalRestoreErrorMessage({ error: failed }), '部分原文件缺失或损坏（RESTORE_VERIFY_FAILED）')
  const projected = originalFailedPaths({ error: failed })
  assert.equal(projected.length, ORIGINAL_RESTORE_MAX_FAILED_PATHS)
  assert.deepEqual(projected, failedPaths.slice(0, 20))
  assert.deepEqual(originalFailedPaths({ error: {} }), [])
  // 列表单行所选路径摘要
  assert.equal(describeOriginalFiles(['a.txt', 'b.txt']), 'a.txt；b.txt')
  assert.equal(describeOriginalFiles(['a.txt', 'b.txt', 'c.txt']), 'a.txt；b.txt；c.txt')
  assert.equal(describeOriginalFiles(['a.txt', 'b.txt', 'c.txt', 'd.txt']), 'a.txt；b.txt；c.txt 等 4 项')
  assert.equal(describeOriginalFiles([]), '')
  assert.equal(describeOriginalFiles(null), '')
})

test('manifest entry label distinguishes empty directories, directories and file sizes', () => {
  const manifest = parsedSample()
  assert.equal(manifestListLabel(manifest, 'docs'), '目录')
  assert.equal(manifestListLabel(manifest, 'docs/empty'), '空目录')
  assert.equal(manifestListLabel(manifest, 'docs/a.txt'), '12 B')
  assert.equal(manifestListLabel(manifest, 'docs/sub/b.bin'), '0 B')
  assert.equal(manifestListLabel(null, 'docs'), '')
  assert.equal(manifestListLabel(manifest, 'unknown'), '')
  const labels = manifestListLabelMap(manifest)
  assert.equal(labels.get('docs'), '目录')
  assert.equal(labels.get('docs/empty'), '空目录')
  assert.equal(labels.get('docs/a.txt'), '12 B')
  assert.equal(labels.get('root.dat'), '100 B')
  assert.equal(manifestListLabelMap(null).size, 0)
})

test('manifest loader keeps only the latest result across batch and mode switches', async () => {
  const state = createOriginalManifestState()
  let batchADeferred = deferred()
  const loader = createOriginalManifestLoader(
    batchId => (batchId === 'batch-a' ? batchADeferred.promise : Promise.resolve(manifestPayload(sampleEntries(), { manifestDigest: digest('b') }))),
    state,
  )
  // 先挂起 batch-a，再切换到 batch-b：新结果立即生效
  const stale = loader.load('batch-a')
  assert.equal(state.loading, true)
  const fresh = loader.load('batch-b')
  await fresh
  assert.equal(state.loading, false)
  assert.equal(state.manifest.manifestDigest, digest('b'))
  // 过时的成功（且是截断清单）被丢弃
  batchADeferred.resolve(manifestPayload(sampleEntries(), { truncated: true }))
  await stale
  assert.equal(state.manifest.manifestDigest, digest('b'))
  assert.equal(state.unavailableReason, '')
  assert.equal(state.loadError, '')
  // 过时的失败同样被丢弃
  batchADeferred = deferred()
  const staleError = loader.load('batch-a')
  const switched = loader.load('batch-b')
  await switched
  batchADeferred.reject(new Error('过时失败'))
  await staleError
  assert.equal(state.loadError, '')
  assert.equal(state.manifest.manifestDigest, digest('b'))
  // reset 使命在途请求失效并清空状态（不等待其返回）
  batchADeferred = deferred()
  const pending = loader.load('batch-a')
  loader.reset()
  await Promise.resolve()
  assert.equal(state.loading, false)
  assert.equal(state.manifest, null)
  assert.equal(state.unavailableReason, '')
  assert.equal(state.loadError, '')
  void pending
})

test('manifest loader clears previous batch content immediately and rejects stale responses after failure', async () => {
  const state = createOriginalManifestState()
  let batchB = deferred()
  const loader = createOriginalManifestLoader((batchId) => {
    if (batchId === 'batch-a') return Promise.resolve(manifestPayload(sampleEntries()))
    if (batchId === 'batch-b') return batchB.promise
    return Promise.reject(new Error('网络不可用'))
  }, state)

  const first = await loader.load('batch-a')
  assert.equal(first.ok, true)
  assert.equal(state.batchId, 'batch-a')
  assert.equal(originalManifestUsableForBatch(state, 'batch-a'), true)
  assert.equal(originalManifestUsableForBatch(state, 'batch-b'), false)

  // 已选 A 后切换到 B：切换瞬间就必须清空 A 的清单与选择可用性，等待中不可提交
  const switching = loader.load('batch-b')
  assert.equal(state.batchId, 'batch-b')
  assert.equal(state.loading, true)
  assert.equal(state.manifest, null)
  assert.equal(state.unavailableReason, '')
  assert.equal(state.loadError, '')
  assert.equal(originalManifestUsableForBatch(state, 'batch-b'), false)
  assert.equal(originalManifestUsableForBatch(state, 'batch-a'), false)

  // B 截断失败：保持不可用，绝不回退显示 A 的路径
  batchB.resolve(manifestPayload(sampleEntries(), { truncated: true }))
  const failed = await switching
  assert.equal(failed.ok, false)
  assert.equal(failed.rejection.code, 'MANIFEST_INCOMPLETE')
  assert.equal(state.loading, false)
  assert.equal(state.batchId, 'batch-b')
  assert.equal(state.manifest, null)
  assert.match(state.unavailableReason, /下载备份包|离线取回/)
  assert.equal(originalManifestUsableForBatch(state, 'batch-b'), false)

  // 过时批次响应即使成功也丢弃，不能复活旧清单
  const stalePending = deferred()
  const staleLoader = createOriginalManifestLoader((batchId) => {
    if (batchId === 'batch-old') return stalePending.promise
    if (batchId === 'batch-c') return Promise.reject(new Error('服务暂不可用'))
    return Promise.reject(new Error('未知批次'))
  }, state)
  const stale = staleLoader.load('batch-old')
  const latest = staleLoader.load('batch-c')
  await latest
  assert.equal(state.batchId, 'batch-c')
  assert.equal(state.manifest, null)
  assert.match(state.loadError, /服务暂不可用/)
  assert.equal(originalManifestUsableForBatch(state, 'batch-c'), false)
  stalePending.resolve(manifestPayload(sampleEntries(), { manifestDigest: digest('e') }))
  assert.equal(await stale, null)
  assert.equal(state.batchId, 'batch-c')
  assert.equal(state.manifest, null)
  assert.equal(state.unavailableReason, '')
  assert.match(state.loadError, /服务暂不可用/)
  assert.equal(originalManifestUsableForBatch(state, 'batch-old'), false)
  assert.equal(originalManifestUsableForBatch(state, 'batch-c'), false)

  // reset 后批次身份一并清空
  staleLoader.reset()
  assert.equal(state.batchId, '')
  assert.equal(state.loading, false)
  assert.equal(state.manifest, null)
})

test('original restore idempotency tracker reuses key only for unchanged intent in the same wizard', () => {
  let created = 0
  const tracker = createOriginalRestoreIdempotencyTracker(batchId => `key-${batchId}-${++created}`)
  const payload = buildOriginalRestorePayload('node-1', {
    manifestDigest: digest('a'),
    paths: ['docs', 'root.dat'],
  })
  const firstKey = tracker.keyFor('batch-a', payload)
  assert.equal(firstKey, 'key-batch-a-1')
  // 响应丢失后同一向导原样重试：复用幂等键
  assert.equal(tracker.keyFor('batch-a', payload), firstKey)
  assert.equal(tracker.keyFor('batch-a', { ...payload, paths: [...payload.paths] }), firstKey)

  // 变更目标目录、目标节点、所选路径、清单摘要或批次都生成新键
  const variants = [
    { ...payload, targetPath: '另一个目录' },
    { ...payload, targetNodeId: 'node-2' },
    { ...payload, paths: ['docs/a.txt'] },
    { ...payload, manifestDigest: digest('b') },
  ]
  const keys = new Set([firstKey])
  for (const variant of variants) {
    const key = tracker.keyFor('batch-a', variant)
    assert.notEqual(key, firstKey)
    keys.add(key)
    // 每个新意图自身的重试同样复用
    assert.equal(tracker.keyFor('batch-a', variant), key)
  }
  assert.equal(keys.size, variants.length + 1)
  const otherBatch = tracker.keyFor('batch-b', payload)
  assert.ok(!keys.has(otherBatch))
  assert.equal(tracker.keyFor('batch-b', payload), otherBatch)

  // 重新开始（reset）必须换新键
  tracker.reset()
  const restarted = tracker.keyFor('batch-a', payload)
  assert.notEqual(restarted, firstKey)
  assert.equal(tracker.keyFor('batch-a', payload), restarted)
  assert.equal(originalRestoreIntentFingerprint('batch-a', payload), originalRestoreIntentFingerprint('batch-a', { ...payload, paths: [...payload.paths] }))
  assert.notEqual(originalRestoreIntentFingerprint('batch-a', payload), originalRestoreIntentFingerprint('batch-a', { ...payload, targetPath: 'x' }))

  // 默认生成键满足服务端字符约束且 reset 后不同
  const defaultKey = newOriginalRestoreIdempotencyKey('batch/a')
  assert.match(defaultKey, /^[A-Za-z0-9._:-]{1,128}$/)
  const defaultTracker = createOriginalRestoreIdempotencyTracker()
  const k1 = defaultTracker.keyFor('batch/a', payload)
  assert.match(k1, /^[A-Za-z0-9._:-]{1,128}$/)
  assert.equal(defaultTracker.keyFor('batch/a', payload), k1)
  defaultTracker.reset()
  assert.notEqual(defaultTracker.keyFor('batch/a', payload), k1)
})

test('large manifest selection expands across pages without path-scan blowup', () => {
  const entries = []
  for (let index = 0; index < 6000; index += 1) {
    const folder = `page-${Math.floor(index / 600)}`
    entries.push({ path: folder, type: 'directory' })
    entries.push({ path: `${folder}/dir-${index}`, type: 'directory' })
    entries.push({ path: `${folder}/dir-${index}/file-${index}.txt`, type: 'file', size: index, plaintextDigest: digest('a') })
  }
  // 同一父目录重复声明只保留一份，仍保留 6000 个文件与 6000 个子目录的大清单规模
  const unique = new Map()
  for (const entry of entries) unique.set(entry.path, entry)
  const parsed = parseOriginalManifest(manifestPayload([...unique.values()]))
  assert.equal(parsed.ok, true)
  const manifest = parsed.manifest
  const selectedPaths = []
  for (let index = 0; index < ORIGINAL_RESTORE_MAX_PATHS; index += 1) {
    const folder = `page-${Math.floor(index / 600)}`
    selectedPaths.push(manifest.entries.find(entry => entry.path === `${folder}/dir-${index}/file-${index}.txt`).path)
  }
  const started = Date.now()
  const expanded = expandOriginalSelection(manifest, selectedPaths)
  const elapsed = Date.now() - started
  assert.equal(expanded.ok, true)
  assert.equal(expanded.stats.paths.length, ORIGINAL_RESTORE_MAX_PATHS)
  assert.equal(expanded.stats.fileCount, ORIGINAL_RESTORE_MAX_PATHS)
  assert.equal(expanded.stats.directoryCount, 0)
  assert.ok(elapsed < 2000, `展开耗时过长：${elapsed}ms`)
  // 跨页选择（首项与超出单页 200 项的项）都保留
  assert.ok(selectedPaths.includes('page-0/dir-0/file-0.txt'))
  assert.ok(selectedPaths.includes('page-1/dir-900/file-900.txt'))
  assert.equal(expanded.stats.paths.includes('page-0/dir-0/file-0.txt'), true)
})

test('manifest load errors split unavailable manifests from retryable failures', async () => {
  // 清单类错误（含 MANIFEST 代码或 404）：不可按路径选择，引导改用下载备份包/离线取回
  for (const error of [
    Object.assign(new Error('批次明文清单缺失'), { code: 'MANIFEST_MISSING', status: 409 }),
    Object.assign(new Error('未找到该批次'), { status: 404 }),
  ]) {
    const detail = describeManifestLoadError(error)
    assert.equal(detail.unavailable, true)
    assert.match(detail.message, /下载备份包|离线取回/)
  }
  const retryable = describeManifestLoadError(new Error('无法连接服务，请检查网络'))
  assert.equal(retryable.unavailable, false)
  assert.match(retryable.message, /无法连接服务/)

  const unavailableState = createOriginalManifestState()
  const unavailableLoader = createOriginalManifestLoader(async () => { throw Object.assign(new Error('批次明文清单缺失'), { code: 'MANIFEST_MISSING', status: 409 }) }, unavailableState)
  await unavailableLoader.load('batch-x')
  assert.match(unavailableState.unavailableReason, /下载备份包|离线取回/)
  assert.equal(unavailableState.loadError, '')

  const retryState = createOriginalManifestState()
  const retryLoader = createOriginalManifestLoader(async () => { throw new Error('无法连接服务') }, retryState)
  await retryLoader.load('batch-y')
  assert.match(retryState.loadError, /无法连接服务/)
  assert.equal(retryState.unavailableReason, '')
  assert.equal(retryState.loading, false)

  // 空批次号直接重置，不发起请求
  const idleState = createOriginalManifestState()
  let requested = 0
  const idleLoader = createOriginalManifestLoader(async () => { requested += 1; return manifestPayload(sampleEntries()) }, idleState)
  await idleLoader.load('')
  assert.equal(requested, 0)
  assert.equal(idleState.manifest, null)
})

test('recovery page keeps download default, separates object and plaintext manifests, and wires the new endpoints', () => {
  const page = readFileSync(new URL('../src/views/workspace/RecoveryPage.vue', import.meta.url), 'utf8')
  // 保留旧流程与原包默认：向导默认 mode=download，打开向导重置为 download
  assert.match(page, /mode: 'download' as 'download' \| 'original'/)
  assert.match(page, /wizard\.mode = 'download'/)
  // 真实模式接 GET 清单与新版 POST 恢复原文件
  assert.match(page, /batchId => apiFetch\(originalManifestPath\(batchId\)\)/)
  assert.match(page, /originalRestorePath\(batch\.id\)/)
  assert.match(page, /buildOriginalRestorePayload\(node\.id, \{/)
  assert.match(page, /createOriginalRestoreIdempotencyTracker/)
  assert.match(page, /originalIdempotency\.keyFor\(batch\.id, payload\)/)
  assert.match(page, /'Idempotency-Key': idempotencyKey/)
  assert.doesNotMatch(page, /'Idempotency-Key': `original-\$\{batch\.id\}-\$\{Date\.now\(\)\}`/)
  assert.match(page, /manifestDigest: manifest\.manifestDigest/)
  assert.match(page, /paths: detail\.paths/)
  // 区分对象与明文清单：下载用云端对象白名单，原文件用明文清单路径
  assert.match(page, /v-model="wizard\.objectIds"/)
  assert.match(page, /v-model="wizard\.paths"/)
  const originalBranch = page.slice(page.indexOf('// 恢复原文件（§11.7.2）'), page.indexOf('// files 严格使用云端对象白名单'))
  assert.ok(originalBranch.includes('buildOriginalRestorePayload'))
  assert.doesNotMatch(originalBranch, /objectIds/)
  assert.doesNotMatch(originalBranch, /buildDownloadPayload/)
  // 原型模式不模拟原文件恢复数据
  assert.match(page, /<ElRadio value="original" :disabled="!isRealMode">/)
  assert.match(page, /原文件恢复仅在真实模式可用/)
  // 切换/异步竞态防护：切换方式或批次时清空选择（含 objectIds）并重载清单，卸载与重开向导都失效在途请求
  assert.match(page, /function clearSelectionsForContextChange\(clearTargetPath: boolean\) \{\s*\n\s*wizard\.objectIds = \[\]\s*\n\s*wizard\.paths = \[\]/)
  assert.match(page, /watch\(\(\) => wizard\.batchId, \(\) => \{\s*\n\s*clearSelectionsForContextChange\(true\)\s*\n\s*wizard\.targetNodeId = defaultTargetNodeId\(selectedBatch\.value\)/)
  assert.match(page, /watch\(\(\) => wizard\.mode, \(\) => \{\s*\n\s*clearSelectionsForContextChange\(false\)/)
  assert.match(page, /watch\(targetNodes, nodes => \{\s*\n\s*if \(!nodes\.some\(node => node\.id === wizard\.targetNodeId\)\)/)
  assert.match(page, /watch\(wizardVisible, visible => \{\s*\n\s*if \(!visible\) \{\s*\n\s*wizardSequence \+= 1/)
  assert.match(page, /originalManifestUsableForBatch\(manifestState, wizard\.batchId\)/)
  assert.match(page, /if \(sequence !== wizardSequence\) return/)
  assert.match(page, /manifestLoader\.reset\(\)/)
  assert.match(page, /manifestState\.loading/)
  assert.match(page, /重试加载清单/)
  // 目标节点、目标路径、所选内容变化后必须重新确认，提交前核对确认状态
  assert.match(page, /watch\(\(\) => wizard\.targetNodeId, \(\) => \{\s*\n\s*wizard\.confirmed = false/)
  assert.match(page, /watch\(\(\) => wizard\.targetPath, \(\) => \{\s*\n\s*wizard\.confirmed = false/)
  assert.match(page, /watch\(\(\) => wizard\.paths, \(\) => \{\s*\n\s*wizard\.confirmed = false/)
  assert.match(page, /watch\(\(\) => wizard\.objectIds, \(\) => \{\s*\n\s*wizard\.confirmed = false/)
  const submitBody = page.slice(page.indexOf('async function submitDownload()'), page.indexOf('let pollTimer'))
  assert.match(submitBody, /if \(!wizard\.confirmed\) \{/)
  assert.match(submitBody, /if \(manifestState\.loading\) \{/)
  assert.match(submitBody, /const idempotencyKey = originalIdempotency\.keyFor\(batch\.id, payload\)/)
  assert.match(submitBody, /'Idempotency-Key': idempotencyKey/)
  assert.doesNotMatch(submitBody, /original-\$\{batch\.id\}-\$\{Date\.now\(\)\}/)
  // 清单改为分页加载更多，保留筛选与跨页选择上限，不再硬截断前 500 项或逐行扫全清单
  assert.match(page, /const MANIFEST_PAGE_SIZE = 200/)
  assert.match(page, /manifestVisibleLimit/)
  assert.match(page, /loadMoreManifest/)
  assert.match(page, /manifestHasMore/)
  assert.match(page, /manifestListLabelMap/)
  assert.match(page, /selectionAtLimit && !selectedPathSet\.has\(entry\.path\)/)
  assert.doesNotMatch(page, /slice\(0, 500\)/)
  assert.doesNotMatch(page, /manifestListTruncated/)
  assert.doesNotMatch(page, /manifestEntryLabel/)
  assert.match(page, /已选 \{\{ wizard\.paths\.length \}\} 个路径仍保留/)
  // 交叠统计与选择门槛进入界面
  assert.match(page, /canSubmitOriginal/)
  assert.match(page, /目录选择包含全部后代，交叠只计一次/)
  // 冲突/重名预检说明与恢复密钥说明
  assert.match(page, /重名冲突/)
  assert.match(page, /不覆盖、不自动改名/)
  assert.match(page, /恢复密钥/)
  // 状态错误与具体目录、失败路径与完成统计
  assert.match(page, /statusTextOf\(row\)/)
  assert.match(page, /directoryOf\(row\)/)
  assert.match(page, /originalFailedPaths\(selected\)/)
  assert.match(page, /originalRestoreResultSummary\(selected\)/)
  // 轮询覆盖原文件恢复的执行中状态
  assert.match(page, /'排队中', '下载中', '校验中', '恢复执行中', '等待节点受理'/)
  // 提交防重守卫保持不变（api-csrf 回归同样覆盖）
  const submit = page.slice(page.indexOf('async function submitDownload()'), page.indexOf('let pollTimer'))
  assert.match(submit, /if \(!batch \|\| !node \|\| wizardSubmitting\.value\) return/)
})

test('recovery page stays Chinese-only and mobile-friendly for the original restore flow', () => {
  const page = readFileSync(new URL('../src/views/workspace/RecoveryPage.vue', import.meta.url), 'utf8')
  // 中文状态与文案（不得出现英文状态词）
  for (const phrase of ['排队中', '恢复执行中', '恢复失败', '结果未知', '已完成', '确认恢复位置', '恢复子目录', '完成统计', '缺失或损坏项']) {
    assert.ok(page.includes(phrase), phrase)
  }
  // 移动端可用性：弹窗宽度、按钮高度与清单滚动区域沿用既有模式
  assert.match(page, /isMobile \? '94%' : '640px'/)
  assert.match(page, /\.manifest-list \{ max-height: 260px; \}/)
  assert.match(page, /min-height: 44px/)
})
