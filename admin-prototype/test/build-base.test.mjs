import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

// 必须在导入 vite.config.ts 之前设置：本文件按真实模式验证构建行为。
process.env.VITE_APP_MODE = 'real'

const { default: viteConfig } = await import('../vite.config.ts')
const stampPlugin = viteConfig.plugins.find(plugin => plugin?.name === 'l2-build-stamp')

const adminRoot = fileURLToPath(new URL('..', import.meta.url))
const indexHtml = readFileSync(join(adminRoot, 'index.html'), 'utf8')
const packageVersion = JSON.parse(readFileSync(join(adminRoot, 'package.json'), 'utf8')).version

test('real mode replaces the prototype description of index.html', () => {
  const transformed = stampPlugin.transformIndexHtml(indexHtml)
  assert.match(transformed, /name="description" content="L2云备份平台管理端，/)
  assert.doesNotMatch(transformed, /原型|模拟数据/)
  // 源文件保留原型说明，供默认演示模式使用
  assert.match(indexHtml, /原型/)
})

test('real mode fails closed when a prototype description cannot be removed', () => {
  const hostile = '<!doctype html><head><meta content="高保真原型说明" name="description"></head>'
  assert.throws(() => stampPlugin.transformIndexHtml(hostile), /原型|模拟数据/)
})

test('demo mode keeps the prototype description untouched', () => {
  const script = `
import { readFileSync } from 'node:fs'
const { default: config } = await import(${JSON.stringify(pathToFileURL(join(adminRoot, 'vite.config.ts')).href)})
const stamp = config.plugins.find(plugin => plugin?.name === 'l2-build-stamp')
const html = readFileSync(${JSON.stringify(join(adminRoot, 'index.html'))}, 'utf8')
process.exit(stamp.transformIndexHtml(html) === html ? 0 : 1)
`
  execFileSync(process.execPath, ['--input-type=module', '-e', script], {
    env: { ...process.env, VITE_APP_MODE: 'demo' },
  })
})

test('the build stamp writes .build-mode into an external --outDir, never the source dist', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'l2-stamp-'))
  const externalOutDir = join(workDir, 'bundle')
  const sourceMarker = join(adminRoot, 'dist', '.build-mode')
  const before = existsSync(sourceMarker)
    ? { content: readFileSync(sourceMarker, 'utf8'), mtimeMs: statSync(sourceMarker).mtimeMs }
    : null

  stampPlugin.configResolved({ root: adminRoot, build: { outDir: externalOutDir } })
  stampPlugin.closeBundle()

  assert.equal(readFileSync(join(externalOutDir, '.build-mode'), 'utf8'), `real\n${packageVersion}\n`)
  if (before) {
    assert.equal(readFileSync(sourceMarker, 'utf8'), before.content)
    assert.equal(statSync(sourceMarker).mtimeMs, before.mtimeMs)
  } else {
    assert.equal(existsSync(sourceMarker), false)
  }
})

test('a relative --outDir resolves against the build root', () => {
  const fakeRoot = mkdtempSync(join(tmpdir(), 'l2-relroot-'))
  stampPlugin.configResolved({ root: fakeRoot, build: { outDir: 'web-dist' } })
  stampPlugin.closeBundle()
  assert.equal(readFileSync(join(fakeRoot, 'web-dist', '.build-mode'), 'utf8'), `real\n${packageVersion}\n`)
})

test('a sub-path real build inlines the base into assets, routing and API paths', async () => {
  const { build } = await import('vite')
  const workDir = mkdtempSync(join(tmpdir(), 'l2-subpath-build-'))
  const outDir = join(workDir, 'web')
  const sourceMarker = join(adminRoot, 'dist', '.build-mode')
  const markerBefore = existsSync(sourceMarker) ? readFileSync(sourceMarker, 'utf8') : null
  const subPathBase = '/l2-sub-path-test/'

  // 直接传入已导入配置的真实插件与选项：隔离环境下源码树与依赖区只读，
  // 不能让 Vite 的配置装载器向 node_modules/.vite-temp 写入临时打包文件。
  await build({
    root: adminRoot,
    base: subPathBase,
    configFile: false,
    plugins: viteConfig.plugins,
    define: viteConfig.define,
    cacheDir: join(workDir, 'vite-cache'),
    logLevel: 'warn',
    build: { ...viteConfig.build, outDir, emptyOutDir: true },
  })

  const html = readFileSync(join(outDir, 'index.html'), 'utf8')
  assert.match(html, /src="\/l2-sub-path-test\/assets\//)
  assert.match(html, /href="\/l2-sub-path-test\/assets\//)
  assert.doesNotMatch(html, /原型|模拟数据/)

  // 构建期静态注入：路由与 API 基路径必须是内联字面量，而不是运行时读取
  const scripts = readdirSync(join(outDir, 'assets')).filter(name => name.endsWith('.js'))
  const bundle = scripts.map(name => readFileSync(join(outDir, 'assets', name), 'utf8')).join('\n')
  assert.ok(bundle.includes(`"${subPathBase}"`), 'import.meta.env.BASE_URL 必须被内联为构建期字面量')

  // 构建标记写入外置产物目录，源码 dist 保持原状
  assert.equal(readFileSync(join(outDir, '.build-mode'), 'utf8'), `real\n${packageVersion}\n`)
  if (markerBefore !== null) assert.equal(readFileSync(sourceMarker, 'utf8'), markerBefore)
  else assert.equal(existsSync(sourceMarker), false)
})
