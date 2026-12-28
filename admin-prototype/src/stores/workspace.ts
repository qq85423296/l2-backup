import { reactive } from 'vue'

export type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral' | 'primary'

/** 节点资源采样：来自 Agent 随心跳上报的最新快照，无采样时字段可为空。 */
export interface NodeMetrics {
  sampledAt: string
  cpu?: { usagePercent?: number | null; model?: string | null; cores?: number | null } | null
  memory?: { usedBytes?: number | null; totalBytes?: number | null } | null
  system?: { platform?: string | null; arch?: string | null; uptimeSeconds?: number | null } | null
  disks?: Array<{ mount?: string | null; usedBytes?: number | null; totalBytes?: number | null } | null> | null
  network?: { rxBytesPerSecond?: number | null; txBytesPerSecond?: number | null } | null
}

export interface WorkspaceNode {
  id: string
  name: string
  host: string
  status: string
  tone: Tone
  version: string
  protocol: string
  configVersion: string
  appliedVersion: string
  roots: string[]
  cpu: string
  memory: string
  spool: number
  lastHeartbeat: string
  lastSuccess: string
  diagnosis: string
  ownerUserId?: string | null
  hostNote?: string | null
  metrics?: NodeMetrics | null
  downloadRoot?: string | null
  deletion?: { status?: string | null; statusCode?: string | null } | null
}

export interface StorageAccount {
  id: string
  name: string
  provider: string
  /** Provider 显示名（由服务端账号 DTO 提供时优先展示）。 */
  providerName?: string | null
  /** Provider 元数据（authMode 等，服务端可选提供；缺失时前端回退目录快照）。 */
  providerAuthMode?: string | null
  status: string
  tone: Tone
  root: string
  quota: string
  used: string
  lastCheck: string
  refresh: string
  sharedWith: string
  accountStatus?: string
  providerEnabled?: boolean
  authGeneration?: number
  authorizationId?: string | null
  namePath?: string | null
  keepLast?: number
  autoCleanup?: boolean
  fixedBackupDirectory?: string | null
  manualOnly?: boolean
  nodeIds?: string[]
}

export interface GatewayWorkspace {
  enabled: boolean
  localNodeId: string | null
  authorizedPaths: string[]
  storageAccountId: string | null
}

export interface BackupTaskFilters {
  include: string[]
  exclude: string[]
  maxFileSizeBytes: number
  stableWindowMs: number
  watchEnabled: boolean
  watchDebounceMs: number
}

export interface PackageNaming {
  nodeName: string
  accountName: string
  taskName: string
}

export interface PackageTargetDto {
  target?: string | null
  packagePath?: string | null
  packageNaming?: PackageNaming | null
  packageTimestampPlaceholder?: string | null
  targetStatus?: string | null
  targetUnknownReason?: string | null
}

export interface BackupTask extends PackageTargetDto {
  id: string
  name: string
  nodeId: string
  nodeName: string
  source: string
  sourcePaths: string[]
  targetAccountId: string
  schedule: string
  configStatus: '已应用' | '待应用'
  nextRun: string
  plannedNextRun: string
  lastResult: string
  lastTone: Tone
  lastSuccess: string
  enabled: boolean
  verification: string
  retention: string
  package: string
  encrypted?: boolean
  encryptionLegacy?: boolean
  timezone: string
  desiredVersion?: number
  appliedVersion?: number
  retentionPolicy?: { keepLast: number; minDays: number; protectLatest: boolean }
  scheduleConfig?: { frequency: 'daily' | 'weekly' | 'every6h'; time: string; weekday?: number }
  subdirectory?: string
  filters?: BackupTaskFilters
  manualOnly?: boolean
  provider?: string
  taskType?: string
}

export interface RunNote {
  id: string
  body: string
  author: string
  createdAt: string
  updatedAt: string
  canEdit: boolean
}

export interface RunItem extends PackageTargetDto {
  id: string
  taskId: string
  taskName: string
  nodeId: string
  nodeName: string
  startedAt: string
  plannedAt?: string
  finishedAt?: string
  duration: string
  stage: string
  status: string
  tone: Tone
  verification: string
  size: string
  files: string
  trigger: string
  message: string
  targetAccountId?: string
  provider?: string
  manualOnly?: boolean
  logs: string[]
}

export interface BackupVersion extends PackageTargetDto {
  id: string
  taskId: string
  taskName: string
  nodeId: string
  nodeName: string
  createdAt: string
  size: string
  files: string
  verification: string
  tone: Tone
  locked: boolean
  expires: string
  summary: string
  runId: string
  manifest: Array<{ path: string; files: string; size: string }>
  /** 批次加密快照（服务端 snapshotEncryptionDto）：true 加密，null/缺省为旧格式快照。 */
  encrypted?: boolean | null
  encryptionLegacy?: boolean
  /** 云端备份对象清单（严格白名单，非 manifest 源文件）：id/name/path 必含，sizeBytes/sha256/kind 可选。 */
  objects?: Array<{ id: string; name: string; path: string; sizeBytes?: number | null; sha256?: string | null; kind?: string | null }>
  objectPaths?: string[]
  objectsComplete?: boolean
  objectLocationReason?: string | null
}

export interface RecoveryItem {
  id: string
  versionId: string
  versionLabel: string
  taskName: string
  targetNodeId: string
  targetNode: string
  path: string
  status: string
  tone: Tone
  startedAt: string
  finishedAt: string
  operator: string
  reviewed: boolean
  operation?: string | null
  /** 只下载作业（下载备份包）为 true；原文件恢复作业为 false。 */
  downloadOnly?: boolean
  files?: string[]
  /** 机器状态码（协议字段）；服务端中文状态在 status。 */
  statusCode?: string | null
  /** 节点上报的备份下载根目录（绝对路径）。 */
  targetRoot?: string | null
  /** 成功回执（原文件恢复：fileCount/directoryCount/sizeBytes/targetDir/verified 等）。 */
  result?: Record<string, unknown> | null
  /** 失败回执（脱敏 error:{code,message,failedPaths}）。 */
  error?: { code?: string; message?: string; failedPaths?: string[]; [key: string]: unknown } | null
  progress?: Record<string, unknown> | null
  checks: Array<{ label: string; result: string; detail: string }>
  timeline: Array<{ time: string; title: string; detail: string; tone: Tone }>
}

export interface RetentionPolicy {
  taskId: string
  taskName: string
  keepLast: number
  minDays: number
  protectLatest: boolean
  lockedCount: number
  candidateCount: number
  updatedAt: string
  desiredVersion?: number
  appliedVersion?: number
  enabled?: boolean
  configStatus?: string
}

export interface AlertItem {
  id: string
  title: string
  source: string
  level: string
  tone: Tone
  time: string
  status: string
  route: string
  description: string
  silencedUntil: string
  silenceReason: string
  statusBeforeSilence: string
  channel: string
}

export interface SessionItem {
  id: string
  device: string
  ip: string
  lastActive: string
  current: boolean
}

export interface ActivityItem {
  id: string
  time: string
  action: string
  resource: string
  result: string
  requestId: string
}

export interface NotificationChannel {
  id: string
  name: string
  type: string
  target: string
  enabled: boolean
  status: string
  lastTest: string
  lastDeliveryStatus?: string
}

export const workspaceState = reactive({
  defaultBackupDirectory: '/L2云备份',
  gateway: null as GatewayWorkspace | null,
  profile: {
    name: '演示·周启',
    email: 'demo.zhouqi@example.cn',
    organization: '默认组织',
    role: '普通用户',
    scope: '华东生产节点组 · 4 个任务',
  },
  nodes: [
    { id: 'demo-node-hz-01', name: 'DEMO-杭州生产节点-01', host: '10.20.8.11 · 宝塔/Linux', status: '在线', tone: 'success', version: 'Agent 1.5.0', protocol: '1.0', configVersion: 'v18', appliedVersion: 'v18', roots: ['/www/backup', '/srv/files'], cpu: '24%', memory: '41%', spool: 38, lastHeartbeat: '2026-11-17 09:28:12', lastSuccess: '2026-11-17 09:20', diagnosis: '最近诊断通过；中心收报与节点采集时间均已记录。' },
    { id: 'demo-node-hz-02', name: 'DEMO-杭州数据库节点-02', host: '10.20.8.12 · 宝塔/Linux', status: '状态未知', tone: 'danger', version: 'Agent 1.5.0', protocol: '1.0', configVersion: 'v12', appliedVersion: 'v12', roots: ['/www/backup/database'], cpu: '未知', memory: '未知', spool: 64, lastHeartbeat: '2026-11-17 08:41:03', lastSuccess: '2026-11-17 08:30', diagnosis: '中心 47 分钟未收到心跳；租约内结果必须等待补报，不能判定成功或失败。' },
    { id: 'demo-node-sh-01', name: 'DEMO-上海文件节点-01', host: '10.20.9.21 · Linux', status: '配置待应用', tone: 'warning', version: 'Agent 1.4.2', protocol: '1.0', configVersion: 'v9', appliedVersion: 'v8', roots: ['/srv/exports'], cpu: '18%', memory: '36%', spool: 42, lastHeartbeat: '2026-11-17 09:27:48', lastSuccess: '2026-11-16 23:40', diagnosis: '节点在线；新目录尚未加入本机白名单，继续使用上一有效配置。' },
  ] as WorkspaceNode[],
  accounts: [
    { id: 'demo-storage-prod', name: 'DEMO-生产备份存储', provider: 'local-fs', providerName: '本地 / NAS 文件系统', status: '授权有效', tone: 'success', root: '/团队备份/华东生产', quota: 'Provider 暂未返回', used: '1.84 TiB（DEMO 汇总）', lastCheck: '2026-11-17 09:25', refresh: '下次刷新检查 10:25', sharedWith: '仅华东生产节点组' },
    { id: 'demo-storage-drill', name: 'DEMO-恢复演练存储', provider: 'demo-plugin-fs', providerName: '示例外部插件类型', status: '授权即将到期', tone: 'warning', root: '/团队备份/恢复演练', quota: 'Provider 暂未返回', used: '286 GiB（DEMO 汇总）', lastCheck: '2026-11-17 09:12', refresh: '剩余约 6 小时', sharedWith: '仅恢复演练资源组' },
  ] as StorageAccount[],
  tasks: [
    { id: 'demo-task-web', name: 'DEMO-网站归档每日备份', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', source: '宝塔网站归档产物', sourcePaths: ['/www/backup/site'], targetAccountId: 'demo-storage-prod', target: '生产备份存储 /华东生产/网站', schedule: '每天 02:30', configStatus: '已应用', nextRun: '2026-11-18 02:30', plannedNextRun: '2026-11-18 02:30', lastResult: '强核验', lastTone: 'success', lastSuccess: '2026-11-17 02:46', enabled: true, verification: '完整密文回读', retention: '最近 14 份，至少 14 天', package: '复用已有压缩包 · AES-256', timezone: 'Asia/Shanghai' },
    { id: 'demo-task-db', name: 'DEMO-订单库每小时备份', nodeId: 'demo-node-hz-02', nodeName: 'DEMO-杭州数据库节点-02', source: 'MySQL 导出产物', sourcePaths: ['/www/backup/database/orders'], targetAccountId: 'demo-storage-prod', target: '生产备份存储 /华东生产/订单库', schedule: '每小时第 10 分', configStatus: '已应用', nextRun: '等待节点状态确认', plannedNextRun: '2026-11-17 10:10', lastResult: '结果未知', lastTone: 'danger', lastSuccess: '2026-11-17 08:30', enabled: true, verification: '远端摘要 + 抽样回读', retention: '最近 48 份，至少 7 天', package: '复用 dump 压缩包 · AES-256', timezone: 'Asia/Shanghai' },
    { id: 'demo-task-files', name: 'DEMO-财务文件每周备份', nodeId: 'demo-node-sh-01', nodeName: 'DEMO-上海文件节点-01', source: '普通目录完整快照', sourcePaths: ['/srv/exports/finance'], targetAccountId: 'demo-storage-drill', target: '恢复演练存储 /恢复演练/财务文件', schedule: '每周日 23:00', configStatus: '待应用', nextRun: '配置应用后计算', plannedNextRun: '2026-11-22 23:00', lastResult: '配置待应用', lastTone: 'warning', lastSuccess: '2026-11-16 23:40', enabled: false, verification: '完整密文回读', retention: '最近 8 份，至少 30 天', package: '目录打包 · zstd 3 · AES-256', timezone: 'Asia/Shanghai' },
    { id: 'demo-task-legacy', name: 'DEMO-旧网站归档', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', source: '已有备份产物发现', sourcePaths: ['/www/backup/legacy'], targetAccountId: 'demo-storage-prod', target: '生产备份存储 /华东生产/旧站', schedule: '每天 03:00', configStatus: '已应用', nextRun: '已暂停，不自动调度', plannedNextRun: '2026-11-18 03:00', lastResult: '已暂停', lastTone: 'neutral', lastSuccess: '2026-11-10 03:12', enabled: false, verification: '仅元数据（弱核验）', retention: '最近 4 份，至少 30 天', package: '复用已有压缩包', timezone: 'Asia/Shanghai' },
  ] as BackupTask[],
  runs: [
    { id: 'DEMO-RUN-20261117-0910', taskId: 'demo-task-web', taskName: 'DEMO-网站归档每日备份', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', startedAt: '2026-11-17 09:10:04', duration: '18 分 26 秒', stage: '上传后核验', status: '运行中', tone: 'primary', verification: '等待完整回读', size: '已处理 18.6 GiB', files: '126 / 184', trigger: '手动执行', message: '当前阶段来自 DEMO 节点回执；上传完成前不会生成合格版本。', logs: ['09:10:04 创建运行租约', '09:10:07 本机白名单校验通过', '09:18:42 封存包准备完成', '09:25:16 上传会话进行中（DEMO）'] },
    { id: 'DEMO-RUN-20261117-0840', taskId: 'demo-task-db', taskName: 'DEMO-订单库每小时备份', nodeId: 'demo-node-hz-02', nodeName: 'DEMO-杭州数据库节点-02', startedAt: '2026-11-17 08:40:10', duration: '未知', stage: '等待离线补报', status: '结果未知', tone: 'danger', verification: '不能确认', size: '未知', files: '未知', trigger: '计划执行', message: '节点连接中断；中心没有最终对象证据，保留本地 intent 等待对账。', logs: ['08:40:10 创建运行租约', '08:40:14 本地扫描完成', '08:43:51 上传请求发出后连接中断', '中心未收到终态回执'] },
    { id: 'DEMO-RUN-20261117-0230', taskId: 'demo-task-web', taskName: 'DEMO-网站归档每日备份', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', startedAt: '2026-11-17 02:30:00', duration: '16 分 08 秒', stage: '已提交备份集', status: '成功', tone: 'success', verification: '强核验', size: '24.8 GiB', files: '184', trigger: '计划执行', message: '完整密文回读摘要匹配，备份集已提交；恢复可用性由独立演练证明。', logs: ['02:30:00 创建运行租约', '02:31:12 来源稳定点确认', '02:43:56 上传完成', '02:46:08 完整回读通过并提交版本'] },
    { id: 'DEMO-RUN-20261116-2300', taskId: 'demo-task-files', taskName: 'DEMO-财务文件每周备份', nodeId: 'demo-node-sh-01', nodeName: 'DEMO-上海文件节点-01', startedAt: '2026-11-16 23:00:00', duration: '40 分 21 秒', stage: '已提交备份集', status: '成功', tone: 'success', verification: '强核验', size: '86.2 GiB', files: '12,408', trigger: '计划执行', message: '任务使用节点当时已应用的 v8 配置，中心后续保存的 v9 未混入本次运行。', logs: ['23:00:00 使用配置 v8', '23:06:18 扫描 12,408 个文件', '23:34:02 上传完成', '23:40:21 完整回读通过'] },
    { id: 'DEMO-RUN-20261116-0310', taskId: 'demo-task-db', taskName: 'DEMO-订单库每小时备份', nodeId: 'demo-node-hz-02', nodeName: 'DEMO-杭州数据库节点-02', startedAt: '2026-11-16 03:10:00', duration: '4 分 51 秒', stage: '摘要核验不匹配', status: '失败', tone: 'danger', verification: '核验失败', size: '12.1 GiB', files: '6', trigger: '计划执行', message: '远端回读摘要不匹配，备份集未提交；旧合格版本仍受保护。', logs: ['03:10:00 创建运行租约', '03:13:42 上传完成', '03:14:51 远端摘要不匹配', '03:14:51 标记失败，未提交备份集'] },
  ] as RunItem[],
  versions: [
    { id: 'DEMO-VER-20261117-0246', taskId: 'demo-task-web', taskName: 'DEMO-网站归档每日备份', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', createdAt: '2026-11-17 02:46:08', size: '24.8 GiB', files: '184', verification: '强核验', tone: 'success', locked: true, expires: '锁定保护', summary: 'sha256:71c0…8f2a', runId: 'DEMO-RUN-20261117-0230', manifest: [{ path: '/www/backup/site/demo-shop', files: '96', size: '18.2 GiB' }, { path: '/www/backup/site/demo-blog', files: '88', size: '6.6 GiB' }] },
    { id: 'DEMO-VER-20261117-0830', taskId: 'demo-task-db', taskName: 'DEMO-订单库每小时备份', nodeId: 'demo-node-hz-02', nodeName: 'DEMO-杭州数据库节点-02', createdAt: '2026-11-17 08:30:42', size: '11.6 GiB', files: '6', verification: '强核验', tone: 'success', locked: false, expires: '2026-11-24 后可重新评估', summary: 'sha256:0a81…6bd4', runId: 'DEMO-RUN-20261116-0830', manifest: [{ path: '/www/backup/database/orders', files: '6', size: '11.6 GiB' }] },
    { id: 'DEMO-VER-20261116-2340', taskId: 'demo-task-files', taskName: 'DEMO-财务文件每周备份', nodeId: 'demo-node-sh-01', nodeName: 'DEMO-上海文件节点-01', createdAt: '2026-11-16 23:40:21', size: '86.2 GiB', files: '12,408', verification: '强核验', tone: 'success', locked: true, expires: '人工锁定', summary: 'sha256:9d22…a811', runId: 'DEMO-RUN-20261116-2300', manifest: [{ path: '/srv/exports/finance/2026', files: '12,408', size: '86.2 GiB' }] },
    { id: 'DEMO-VER-20261116-0244', taskId: 'demo-task-web', taskName: 'DEMO-网站归档每日备份', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', createdAt: '2026-11-16 02:44:16', size: '24.5 GiB', files: '181', verification: '弱核验', tone: 'warning', locked: false, expires: '2026-11-30 后可重新评估', summary: '仅远端元数据；未完成完整回读', runId: 'DEMO-RUN-20261116-0244', manifest: [{ path: '/www/backup/site', files: '181', size: '24.5 GiB' }] },
    { id: 'DEMO-VER-20261110-0312', taskId: 'demo-task-legacy', taskName: 'DEMO-旧网站归档', nodeId: 'demo-node-hz-01', nodeName: 'DEMO-杭州生产节点-01', createdAt: '2026-11-10 03:12:09', size: '8.4 GiB', files: '42', verification: '弱核验', tone: 'warning', locked: false, expires: '按保留策略重新评估', summary: '历史导入版本；恢复前需重新校验', runId: 'DEMO-RUN-20261110-0312', manifest: [{ path: '/www/backup/legacy', files: '42', size: '8.4 GiB' }] },
  ] as BackupVersion[],
  recovery: [
    { id: 'DEMO-REC-20261116-01', versionId: 'DEMO-VER-20261116-2340', versionLabel: '2026-11-16 23:40 · 强核验', taskName: 'DEMO-财务文件每周备份', targetNodeId: 'demo-node-sh-01', targetNode: 'DEMO-上海文件节点-01', path: '/mnt/backup-restore/DEMO-REC-20261116-01', status: '待人工复核', tone: 'warning', startedAt: '2026-11-16 23:52', finishedAt: '2026-11-17 00:18', operator: '演示·周启', reviewed: false, checks: [{ label: '密文下载与摘要', result: '通过', detail: 'DEMO 全量字节摘要匹配' }, { label: '解密与解包', result: '通过', detail: '仅写入独立暂存目录' }, { label: '业务可用性', result: '待确认', detail: '需要业务人员核对文件与权限，不直接执行 SQL' }], timeline: [{ time: '23:52', title: '创建独立暂存目录', detail: '未覆盖任何生产路径', tone: 'info' }, { time: '00:12', title: '下载与解密完成', detail: '密钥仅用于本次 DEMO 语义展示', tone: 'primary' }, { time: '00:18', title: '完整性检查通过', detail: '等待人工业务复核', tone: 'success' }] },
    { id: 'DEMO-REC-20261112-01', versionId: 'DEMO-VER-20261110-0312', versionLabel: '2026-11-10 03:12 · 弱核验', taskName: 'DEMO-旧网站归档', targetNodeId: 'demo-node-hz-01', targetNode: 'DEMO-杭州生产节点-01', path: '/mnt/backup-restore/DEMO-REC-20261112-01', status: '已完成', tone: 'success', startedAt: '2026-11-12 10:20', finishedAt: '2026-11-12 10:48', operator: '演示·许宁', reviewed: true, checks: [{ label: '密文下载与摘要', result: '通过', detail: '恢复前重新计算完整摘要' }, { label: '解密与解包', result: '通过', detail: '暂存目录权限已核查' }, { label: '业务可用性', result: '人工确认', detail: '仅核对静态文件，未启动网站服务' }], timeline: [{ time: '10:20', title: '创建恢复演练', detail: '使用历史导入版本', tone: 'info' }, { time: '10:41', title: '暂存恢复完成', detail: '独立目录，不覆盖源路径', tone: 'success' }, { time: '10:48', title: '人工复核已记录', detail: '形成 DEMO 演练报告', tone: 'success' }] },
  ] as RecoveryItem[],
  retention: [
    { taskId: 'demo-task-web', taskName: 'DEMO-网站归档每日备份', keepLast: 14, minDays: 14, protectLatest: true, lockedCount: 1, candidateCount: 2, updatedAt: '2026-11-16 18:20' },
    { taskId: 'demo-task-db', taskName: 'DEMO-订单库每小时备份', keepLast: 48, minDays: 7, protectLatest: true, lockedCount: 0, candidateCount: 3, updatedAt: '2026-11-15 11:08' },
    { taskId: 'demo-task-files', taskName: 'DEMO-财务文件每周备份', keepLast: 8, minDays: 30, protectLatest: true, lockedCount: 1, candidateCount: 0, updatedAt: '2026-11-16 09:42' },
    { taskId: 'demo-task-legacy', taskName: 'DEMO-旧网站归档', keepLast: 4, minDays: 30, protectLatest: true, lockedCount: 0, candidateCount: 1, updatedAt: '2026-11-10 03:20' },
  ] as RetentionPolicy[],
  alerts: [
    { id: 'DEMO-ALERT-01', title: '数据库节点结果等待补报', source: 'DEMO-杭州数据库节点-02', level: '高', tone: 'danger', time: '2026-11-17 08:44', status: '未处理', route: '/app/runs', description: '上传请求后连接中断，不能将未知结果显示为成功或失败。', silencedUntil: '', silenceReason: '', statusBeforeSilence: '', channel: '邮件 + Webhook（DEMO）' },
    { id: 'DEMO-ALERT-02', title: '恢复演练账号授权即将到期', source: 'DEMO-恢复演练云盘', level: '中', tone: 'warning', time: '2026-11-17 09:12', status: '未处理', route: '/app/storage', description: '授权剩余约 6 小时；自动刷新能力仍需真实 Provider 验证。', silencedUntil: '', silenceReason: '', statusBeforeSilence: '', channel: '邮件（DEMO）' },
    { id: 'DEMO-ALERT-03', title: '财务文件任务配置待应用', source: 'DEMO-上海文件节点-01', level: '中', tone: 'warning', time: '2026-11-17 09:20', status: '跟进中', route: '/app/nodes', description: '新增来源不在本机白名单，需要源服务器管理员处理。', silencedUntil: '', silenceReason: '', statusBeforeSilence: '', channel: 'Webhook（DEMO）' },
    { id: 'DEMO-ALERT-04', title: '网站归档备份已完成强核验', source: 'DEMO-网站归档每日备份', level: '信息', tone: 'success', time: '2026-11-17 02:46', status: '已通知', route: '/app/tasks', description: '完整密文回读通过，新版本已提交。', silencedUntil: '', silenceReason: '', statusBeforeSilence: '', channel: '邮件（DEMO）' },
  ] as AlertItem[],
  sessions: [
    { id: 'demo-session-current', device: '当前浏览器 · Chromium / Linux', ip: '192.168.0.24（DEMO）', lastActive: '当前会话', current: true },
    { id: 'demo-session-mobile', device: '手机 · Safari / iOS', ip: '192.168.0.36（DEMO）', lastActive: '2026-11-17 08:52', current: false },
    { id: 'demo-session-old', device: '旧电脑 · Edge / Windows', ip: '10.20.8.50（DEMO）', lastActive: '2026-11-15 18:20', current: false },
  ] as SessionItem[],
  activities: [
    { id: 'DEMO-ACT-01', time: '2026-11-17 09:10', action: '手动执行备份', resource: 'DEMO-网站归档每日备份', result: '已受理', requestId: 'demo-req-a910' },
    { id: 'DEMO-ACT-02', time: '2026-11-17 08:52', action: '查看备份版本', resource: 'DEMO-VER-20261117-0830', result: '成功', requestId: 'demo-req-a852' },
    { id: 'DEMO-ACT-03', time: '2026-11-16 23:52', action: '发起暂存恢复', resource: 'DEMO-REC-20261116-01', result: '待复核', requestId: 'demo-req-a752' },
    { id: 'DEMO-ACT-04', time: '2026-11-16 18:20', action: '修改保留策略', resource: 'DEMO-网站归档每日备份', result: '已保存 DEMO 配置', requestId: 'demo-req-a620' },
  ] as ActivityItem[],
  channels: [
    { id: 'demo-channel-mail', name: '内部邮件通知', type: 'email', target: 'demo.zhouqi@example.cn', enabled: true, status: '已启用', lastTest: '2026-11-16 16:20（DEMO）' },
    { id: 'demo-channel-hook', name: '团队 Webhook', type: 'webhook', target: 'https://ops.example.cn/hooks/backup（脱敏）', enabled: true, status: '已启用', lastTest: '尚未测试' },
  ] as NotificationChannel[],
  subscriptions: { success: false, failure: true, unknown: true, storage: true, recovery: true, quietStart: '22:00', quietEnd: '08:00' },
})

export function getWorkspaceTask(taskId: string) {
  return workspaceState.tasks.find((task) => task.id === taskId)
}

export function getWorkspaceNode(nodeId: string) {
  return workspaceState.nodes.find((node) => node.id === nodeId)
}

export function createDemoRun(task: BackupTask) {
  const sequence = workspaceState.runs.length + 1
  const run: RunItem = {
    id: `DEMO-RUN-MANUAL-${String(sequence).padStart(3, '0')}`,
    taskId: task.id,
    taskName: task.name,
    nodeId: task.nodeId,
    nodeName: task.nodeName,
    startedAt: '2026-11-17 09:30:00',
    duration: '等待回执',
    stage: '等待节点受理',
    status: '排队中',
    tone: 'info',
    verification: '尚未开始',
    size: '未知',
    files: '未知',
    trigger: '手动执行',
    message: '这是前端 DEMO 运行请求，没有向真实 Agent 发送命令，也不会自动生成成功结果。',
    logs: ['09:30:00 创建 DEMO 运行请求', '等待模拟节点回执；没有真实任务被执行'],
  }
  workspaceState.runs.unshift(run)
  task.lastResult = '排队中'
  task.lastTone = 'info'
  return run
}
