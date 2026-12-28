import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const projectRoot = fileURLToPath(new URL('./', import.meta.url))
const packageVersion = JSON.parse(readFileSync(join(projectRoot, 'package.json'), 'utf8')).version
const appMode = process.env.VITE_APP_MODE === 'real' ? 'real' : 'demo'

/** 真实模式页面描述：构建产物不得携带原型或模拟数据说明。 */
const REAL_MODE_DESCRIPTION = 'L2云备份平台管理端，提供节点接入、存储空间、备份任务与恢复的统一管理。'

/** 真实模式下移除 index.html 的原型说明；无法完整移除时构建立即失败。 */
function realModeIndexHtml(html: string): string {
  const transformed = html.replace(
    /(<meta\b[^>]*\bname="description"[^>]*\bcontent=")([^"]*)("[^>]*>)/,
    (match, prefix: string, content: string, suffix: string) =>
      content.includes('原型') ? `${prefix}${REAL_MODE_DESCRIPTION}${suffix}` : match,
  )
  if (/原型|模拟数据/.test(transformed)) {
    throw new Error('真实模式构建的 index.html 仍包含原型或模拟数据说明，已中止构建。')
  }
  return transformed
}

let stampRoot = projectRoot
let stampOutDir = 'dist'

export default defineConfig({
  plugins: [
    vue(),
    {
      name: 'l2-build-stamp',
      configResolved(config) {
        stampRoot = config.root ?? projectRoot
        stampOutDir = config.build?.outDir ?? 'dist'
      },
      transformIndexHtml(html) {
        return appMode === 'real' ? realModeIndexHtml(html) : html
      },
      closeBundle() {
        // 与 Vite 的输出目录解析保持一致：--outDir 外置构建时把 .build-mode
        // 写入外部产物目录，绝不回落到源码 dist。
        const outDir = resolve(stampRoot, stampOutDir)
        mkdirSync(outDir, { recursive: true })
        writeFileSync(join(outDir, '.build-mode'), `${appMode}\n${packageVersion}\n`)
      },
    },
  ],
  define: {
    __APP_VERSION__: JSON.stringify(packageVersion),
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
  },
  build: {
    target: 'es2022',
    sourcemap: true,
  },
})
