/**
 * 内嵌目录选择器公共入口（平台中立）。
 *
 * 宿主包装方在 Vue 启动前向全局 `window` 注册唯一桥接对象：
 * `window.l2DirectoryPicker.pickDirectory(): Promise<'granted' | 'cancelled'>`。
 * 本模块只依赖这份中立契约：
 * - 不识别、不输出任何具体平台名称、请求或路径；
 * - 桥接失败（缺失、reject 或返回非法结果）只产生固定中文指引，
 *   绝不透出原始错误文本或客户端路径；
 * - 授权结果一律以服务器为准：选择成功后仅同步目录授权并刷新工作区快照，
 *   本模块自身不缓存、不注入任何授权数据，撤权或账号切换后不留旧状态。
 */

/** 桥接对象在 window 上的属性名，由公开前端与宿主包装方共同遵守。 */
export const DIRECTORY_PICKER_BRIDGE_KEY = 'l2DirectoryPicker'

/** 桥接契约允许的两种结果：已授权 / 用户取消。 */
export type DirectoryPickerOutcome = 'granted' | 'cancelled'

export interface DirectoryPickerBridge {
  pickDirectory: () => Promise<DirectoryPickerOutcome>
}

export type DirectoryPickerFlowResult =
  | { kind: 'granted' }
  | { kind: 'cancelled' }
  | { kind: 'busy' }
  | { kind: 'unavailable'; message: string }
  | { kind: 'failed'; message: string }

export interface DirectoryPickerFlowOptions {
  /**
   * 桥接查找范围。缺省时在每次发起选择的那一刻读取全局 `window`；
   * 宿主承诺在 Vue 启动前完成注册，这里不做任何缓存以便晚注册也能被发现。
   */
  scope?: unknown
  /** 选择成功后同步服务端目录授权状态（POST /api/v1/gateway/directories）。 */
  syncDirectories: () => Promise<unknown>
  /** 重新拉取工作区快照；界面展示的授权目录只以该结果为准。 */
  refreshWorkspace: () => Promise<void>
}

export interface DirectoryPickerFlow {
  /** 是否有一次选择流程正在进行（单飞窗口，防双击）。 */
  isBusy(): boolean
  /**
   * 发起一次目录选择。`pickDirectory` 在本调用链内同步发起，因此必须由
   * 用户手势处理器直接调用；进行中时再次调用返回 busy，不会再次弹出选择。
   */
  start(): Promise<DirectoryPickerFlowResult>
}

const PICK_UNAVAILABLE_MESSAGE = '目录选择入口暂不可用，请在应用设置中完成目录授权后刷新。'
const PICK_FAILED_MESSAGE = '目录选择未完成，请重试，或在应用设置中完成目录授权后刷新。'
const SYNC_FAILED_MESSAGE = '同步目录授权失败，请稍后重试。'
const REFRESH_FAILED_MESSAGE = '目录授权已更新，但刷新工作区失败，请稍后重试或点击刷新目录授权。'

function isRecord(value: unknown): value is Record<PropertyKey, unknown> {
  return typeof value === 'object' && value !== null
}

/** 解析宿主注册的目录选择桥接；结构不符或缺失时返回 null，绝不抛错。 */
export function resolveDirectoryPickerBridge(scope: unknown = window): DirectoryPickerBridge | null {
  if (!isRecord(scope)) return null
  const candidate = scope[DIRECTORY_PICKER_BRIDGE_KEY]
  if (!isRecord(candidate)) return null
  if (typeof candidate.pickDirectory !== 'function') return null
  return candidate as unknown as DirectoryPickerBridge
}

/** 真实网关界面当前是否可以提供内嵌目录选择入口。 */
export function directoryPickerBridgeAvailable(scope: unknown = window): boolean {
  return resolveDirectoryPickerBridge(scope) !== null
}

/**
 * 仅信任服务端返回的中文错误文案；其余原始异常（可能含英文堆栈或路径）
 * 一律回落为固定指引，保证任何异常都有中文提示且不泄漏细节。
 */
function chineseErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof Error) {
    const message = error.message.trim()
    if (message && /[\u4e00-\u9fff]/.test(message)) return message
  }
  return fallback
}

export function createDirectoryPickerFlow(options: DirectoryPickerFlowOptions): DirectoryPickerFlow {
  let busy = false

  async function start(): Promise<DirectoryPickerFlowResult> {
    if (busy) return { kind: 'busy' }
    const bridge = resolveDirectoryPickerBridge(options.scope === undefined ? window : options.scope)
    if (!bridge) return { kind: 'unavailable', message: PICK_UNAVAILABLE_MESSAGE }
    busy = true
    try {
      let outcome: unknown
      try {
        // 同步发起：本函数在用户手势调用链内被调用时，这里立即触发桥接。
        outcome = await bridge.pickDirectory()
      } catch {
        return { kind: 'failed', message: PICK_FAILED_MESSAGE }
      }
      if (outcome !== 'granted' && outcome !== 'cancelled') {
        return { kind: 'failed', message: PICK_FAILED_MESSAGE }
      }
      if (outcome === 'cancelled') return { kind: 'cancelled' }
      try {
        await options.syncDirectories()
      } catch (error) {
        return { kind: 'failed', message: chineseErrorMessage(error, SYNC_FAILED_MESSAGE) }
      }
      try {
        await options.refreshWorkspace()
      } catch (error) {
        return { kind: 'failed', message: chineseErrorMessage(error, REFRESH_FAILED_MESSAGE) }
      }
      return { kind: 'granted' }
    } finally {
      busy = false
    }
  }

  return { isBusy: () => busy, start }
}
