import {
  Bell, FolderOpened, List, Monitor, Odometer,
  Setting, VideoPlay,
} from '@element-plus/icons-vue'
import type { MenuItem } from './menu'

export const workspaceMenuItems: MenuItem[] = [
  { path: '/app/overview', label: '总览', icon: Odometer, section: '工作台' },
  { path: '/app/nodes', label: '我的节点', icon: Monitor, section: '工作台' },
  { path: '/app/storage', label: '存储空间', icon: FolderOpened, section: '工作台' },
  { path: '/app/tasks', label: '任务管理', icon: List, section: '备份与恢复' },
  { path: '/app/runs', label: '调度监控', icon: VideoPlay, section: '备份与恢复' },
  { path: '/app/recovery', label: '恢复中心', icon: Setting, section: '备份与恢复' },
  { path: '/app/alerts', label: '告警通知', icon: Bell, section: '账号' },
  { path: '/app/settings', label: '个人设置', icon: Setting, section: '账号' },
]

export const workspaceMenuSections = ['工作台', '备份与恢复', '账号']
