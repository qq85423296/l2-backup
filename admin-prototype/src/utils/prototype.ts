import { ElMessage } from 'element-plus'

export function mockSuccess(message: string) {
  ElMessage({ type: 'success', message: `${message}（原型模拟）`, duration: 2400 })
}

export function mockInfo(message: string) {
  ElMessage({ type: 'info', message, duration: 2800 })
}

export async function copyText(text: string, label = '内容'): Promise<boolean> {
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard API unavailable')
    await navigator.clipboard.writeText(text)
    ElMessage({ type: 'success', message: `${label}已复制`, duration: 1800 })
    return true
  } catch {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.readOnly = true
    textarea.setAttribute('aria-hidden', 'true')
    textarea.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0'
    document.body.appendChild(textarea)
    textarea.focus()
    textarea.select()
    textarea.setSelectionRange(0, text.length)
    let copied = false
    try { copied = typeof document.execCommand === 'function' && document.execCommand('copy') } catch { copied = false }
    textarea.remove()
    if (copied) {
      ElMessage({ type: 'success', message: `${label}已复制`, duration: 1800 })
      return true
    }
    ElMessage({ type: 'warning', message: `已选中${label}，请按 Ctrl+C 或 Command+C 复制`, duration: 4000 })
    return false
  }
}

export function downloadCsv(filename: string, headers: string[], rows: Array<Array<string | number>>) {
  const escape = (value: string | number) => `"${String(value).replaceAll('"', '""')}"`
  const content = [headers, ...rows].map((row) => row.map(escape).join(',')).join('\n')
  const blob = new Blob([`\uFEFF${content}`], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
  mockSuccess('已导出脱敏文件')
}
