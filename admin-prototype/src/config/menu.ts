import type { Component } from 'vue'
import {
  Odometer, UserFilled, Monitor, Coin, FolderOpened,
  Document, DataAnalysis,
} from '@element-plus/icons-vue'

export interface MenuItem {
  path: string
  label: string
  icon: Component
  section: string
}

export const menuItems: MenuItem[] = [
  { path: '/admin/overview', label: '平台总览', icon: Odometer, section: '工作台' },
  { path: '/admin/users', label: '用户管理', icon: UserFilled, section: '资源管理' },
  { path: '/admin/nodes', label: '节点管理', icon: Monitor, section: '资源管理' },
  { path: '/admin/providers', label: '存储类型', icon: Coin, section: '资源管理' },
  { path: '/admin/storage-accounts', label: '存储账号', icon: FolderOpened, section: '资源管理' },
  { path: '/admin/audit', label: '安全审计', icon: Document, section: '平台运维' },
  { path: '/admin/system', label: '系统运行', icon: DataAnalysis, section: '平台运维' },
]

export const menuSections = ['工作台', '资源管理', '平台运维']
