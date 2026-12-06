export const DEFAULT_BACKUP_DIRECTORY = '/L2云备份'
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/

/** Client-side feedback only; the control plane repeats the same allowlist. */
export function backupDirectoryError(value: string): string {
  if (!value || value.length > 1024 || value === '/' || !value.startsWith('/')
    || value.includes('\\') || CONTROL_CHARACTERS.test(value)) {
    return '请输入非根目录的 POSIX 绝对路径，且不要包含控制字符或反斜杠。'
  }
  if (value.slice(1).split('/').some(segment => !segment || segment === '.' || segment === '..')) {
    return '路径不能包含 .、..、重复斜杠或末尾斜杠。'
  }
  return ''
}
