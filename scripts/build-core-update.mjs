#!/usr/bin/env node

import fs from 'node:fs/promises'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { createHash, createPrivateKey, createPublicKey, randomUUID, sign, verify } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { canonicalize } from '../server/src/lib/json.js'
import {
  UPDATE_APP, currentNodeArch, inspectCorePackage, manifestPayload, releasePayload,
} from '../server/src/services/updates.js'
import { CORE_PLUGIN_API_VERSION, SEMVER_PATTERN } from '../server/src/services/plugin-compatibility.js'

const WORKSPACE = fileURLToPath(new URL('..', import.meta.url))
const DEFAULT_CORE = path.join(WORKSPACE, 'repositories/open/l2-backup')
const DEFAULT_OUTPUT = path.join(WORKSPACE, 'artifacts/core-update-build')
const SAFE_KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/
const MAX_FILE_BYTES = 64 * 1024 * 1024
const MAX_TOTAL_BYTES = 128 * 1024 * 1024
const MAX_FILES = 4096
const sha256 = value => createHash('sha256').update(value).digest('hex')

class BuildError extends Error {
  constructor(code, message, options = {}) {
    super(message, options)
    this.code = code
  }
}

function usage() {
  return `Usage:
  node scripts/build-core-update.mjs --private-key /secure/ed25519-private.pem --key-id release-id [options]

Options:
  --core-root PATH       Sanitized core source root (default: repositories/open/l2-backup)
  --output PATH          Private artifact directory (default: artifacts/core-update-build)
  --arch ARCH            Target Node/CPU architecture (default: ${currentNodeArch()})
  --download-url URL     Real published package URL; emits a signed release JSON only when supplied
  --no-frontend-build    Use an existing core-root/public instead of building admin-prototype

The package is always Ed25519-signed. No signing key, .env, Gitee release, upload,
or production claim is generated. Existing versioned packages are never overwritten.`
}

function parseArgs(argv) {
  const options = { frontendBuild: true }
  const names = new Map([
    ['--private-key', 'privateKey'], ['--key-id', 'keyId'], ['--core-root', 'coreRoot'],
    ['--output', 'output'], ['--arch', 'arch'], ['--download-url', 'downloadUrl'],
  ])
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]
    if (argument === '--help' || argument === '-h') return { help: true }
    if (argument === '--no-frontend-build') { options.frontendBuild = false; continue }
    const key = names.get(argument)
    if (!key || !argv[index + 1] || argv[index + 1].startsWith('--')) {
      throw new BuildError('BUILD_ARGUMENT_INVALID', `Unknown or incomplete argument: ${argument}`)
    }
    options[key] = argv[++index]
  }
  return options
}

async function regularFile(filename, maximum = MAX_FILE_BYTES) {
  const stat = await fs.lstat(filename)
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > maximum) {
    throw new BuildError('BUILD_INPUT_INVALID', `Not a bounded regular file: ${filename}`)
  }
  return stat
}

async function run(command, args, options = {}) {
  await new Promise((resolve, reject) => {
    const child = spawn(command, args, { ...options, shell: false, stdio: 'inherit' })
    child.once('error', reject)
    child.once('close', code => code === 0 ? resolve() : reject(new BuildError('BUILD_COMMAND_FAILED', `${command} exited with ${code}`)))
  })
}

const PERSISTENT_CORE_PATHS = Object.freeze([
  'data', 'plugins', 'plugin-archives',
  'server/data', 'server/plugins', 'server/plugin-archives',
  'agent/data', 'agent/plugins', 'agent/plugin-archives',
])

function persistentCorePath(relative) {
  const value = relative.split(path.sep).join('/').toLowerCase()
  return PERSISTENT_CORE_PATHS.some(root => value === root || value.startsWith(`${root}/`))
}

function safeRelative(relative) {
  const value = relative.split(path.sep).join('/')
  const segments = value.split('/')
  if (!value || value.startsWith('/') || value.includes('\0') || value.includes('\\')
    || segments.some(segment => !segment || segment === '.' || segment === '..')) {
    throw new BuildError('CORE_PATH_BLOCKED', `Unsafe core path: ${value}`)
  }
  if (persistentCorePath(value)
    || segments.some(segment => ['node_modules', '.git'].includes(segment.toLowerCase()))
    || segments.some(segment => segment.toLowerCase() === '.env' || segment.toLowerCase().startsWith('.env.'))) {
    throw new BuildError('CORE_PATH_BLOCKED', `Persistent or sensitive path denied: ${value}`)
  }
  return value
}

async function collectTree(root, relative, output) {
  const absolute = path.join(root, relative)
  const entries = await fs.readdir(absolute, { withFileTypes: true })
  for (const entry of entries) {
    const relativeName = path.join(relative, entry.name)
    // Source/systemd defaults live under server/. Skip those persistent trees
    // without deleting or rewriting them; agent/src/plugins remains buildable
    // framework source because only the exact persistent roots are excluded.
    if (entry.isDirectory() && persistentCorePath(relativeName)) continue
    const childRelative = safeRelative(relativeName)
    const childAbsolute = path.join(root, childRelative)
    if (entry.isSymbolicLink()) throw new BuildError('BUILD_INPUT_INVALID', `Source symlink denied: ${childRelative}`)
    if (entry.isDirectory()) {
      if (['node_modules', '.git', 'dist', 'coverage', 'artifacts'].includes(entry.name)) continue
      if (['server/test', 'agent/test', 'agent/fixtures'].includes(childRelative)) continue
      await collectTree(root, childRelative, output)
    } else if (entry.isFile()) {
      const stat = await regularFile(childAbsolute)
      output.set(childRelative, { data: await fs.readFile(childAbsolute), mode: stat.mode & 0o777 })
    } else throw new BuildError('BUILD_INPUT_INVALID', `Special source file denied: ${childRelative}`)
  }
}

async function copyBuiltFrontend(coreRoot, staging) {
  const source = path.join(coreRoot, 'public')
  const target = path.join(staging, 'public')
  await fs.cp(source, target, { recursive: true, dereference: false, verbatimSymlinks: true, force: false })
}

function octal(value, length) {
  if (!Number.isSafeInteger(value) || value < 0) throw new BuildError('BUILD_PACKAGE_INVALID', 'Invalid tar numeric field')
  return `${value.toString(8).padStart(length - 1, '0')}\0`
}

function tarEntry(name, data, mode = 0o644, directory = false) {
  const safeName = safeRelative(name)
  const header = Buffer.alloc(512)
  let prefix = ''
  let basename = safeName
  if (Buffer.byteLength(safeName) > 100) {
    const segments = safeName.split('/')
    while (segments.length > 1 && Buffer.byteLength(segments.join('/')) > 100) {
      prefix = prefix ? `${prefix}/${segments.shift()}` : segments.shift()
    }
    basename = segments.join('/')
    if (Buffer.byteLength(prefix) > 155 || Buffer.byteLength(basename) > 100) {
      throw new BuildError('BUILD_PACKAGE_INVALID', `Tar path is too long: ${safeName}`)
    }
  }
  header.write(basename, 0, 100, 'utf8')
  header.write(octal(directory ? 0o755 : (mode & 0o111 ? 0o755 : 0o644), 8), 100)
  header.write(octal(0, 8), 108)
  header.write(octal(0, 8), 116)
  header.write(octal(directory ? 0 : data.length, 12), 124)
  header.write(octal(0, 12), 136)
  header.write('        ', 148)
  header.write(directory ? '5' : '0', 156)
  header.write('ustar\0', 257)
  header.write('00', 263)
  if (prefix) header.write(prefix, 345, 155, 'utf8')
  let checksum = 0
  for (const byte of header) checksum += byte
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148)
  const payload = directory ? Buffer.alloc(0) : data
  return Buffer.concat([header, payload, Buffer.alloc(Math.ceil(payload.length / 512) * 512 - payload.length)])
}

function tarGz(files) {
  const entries = []
  const directories = new Set()
  for (const name of [...files.keys()].sort()) {
    const segments = name.split('/')
    for (let index = 1; index < segments.length; index += 1) directories.add(segments.slice(0, index).join('/'))
  }
  for (const directory of [...directories].sort()) entries.push(tarEntry(directory, Buffer.alloc(0), 0o755, true))
  for (const [name, entry] of [...files.entries()].sort(([left], [right]) => left.localeCompare(right))) {
    entries.push(tarEntry(name, entry.data, entry.mode))
  }
  return gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)]), { level: 9, mtime: 0 })
}

async function loadSigningKey(filename, keyId) {
  if (!filename || !SAFE_KEY_ID.test(keyId || '')) throw new BuildError('BUILD_KEY_REQUIRED', '--private-key and a safe --key-id are required')
  const resolved = path.resolve(filename)
  await regularFile(resolved, 64 * 1024)
  const privateKey = createPrivateKey(await fs.readFile(resolved))
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new BuildError('BUILD_KEY_INVALID', 'Core updates require Ed25519')
  return { privateKey, publicKey: createPublicKey(privateKey), keyId }
}

export async function buildCoreUpdate(options) {
  const coreRoot = path.resolve(options.coreRoot || DEFAULT_CORE)
  const output = path.resolve(options.output || DEFAULT_OUTPUT)
  const arch = options.arch || currentNodeArch()
  const key = await loadSigningKey(options.privateKey, options.keyId)
  const packageDocument = JSON.parse(await fs.readFile(path.join(coreRoot, 'package.json'), 'utf8'))
  const version = packageDocument.version
  if (!SEMVER_PATTERN.test(version || '')) throw new BuildError('BUILD_VERSION_INVALID', 'Core package.json must contain a semantic version')
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(arch)) throw new BuildError('BUILD_ARCH_INVALID', 'Invalid target architecture')
  if (options.downloadUrl) {
    const url = new URL(options.downloadUrl)
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '::1'].includes(url.hostname))) {
      throw new BuildError('BUILD_URL_INVALID', 'Release URLs require HTTPS (loopback fixtures excepted)')
    }
    if (url.username || url.password || url.hash) throw new BuildError('BUILD_URL_INVALID', 'Release URL must not contain credentials or a fragment')
  }

  const boundary = path.join(coreRoot, 'scripts/check-open-boundary.mjs')
  if (await fs.lstat(boundary).catch(() => null)) await run(process.execPath, [boundary], { cwd: coreRoot })
  if (options.frontendBuild !== false) {
    await run('npm', ['ci', '--no-audit', '--no-fund'], { cwd: path.join(coreRoot, 'admin-prototype') })
    await run('npm', ['run', 'build'], {
      cwd: path.join(coreRoot, 'admin-prototype'), env: { ...process.env, VITE_APP_MODE: 'real' },
    })
    await fs.rm(path.join(coreRoot, 'public'), { recursive: true, force: true })
    await fs.cp(path.join(coreRoot, 'admin-prototype/dist'), path.join(coreRoot, 'public'), { recursive: true })
  }

  const staging = path.join(output, `.staging-${randomUUID()}`)
  await fs.mkdir(staging, { recursive: true, mode: 0o700 })
  try {
    if (options.frontendBuild !== false) await copyBuiltFrontend(coreRoot, staging)
    const files = new Map()
    for (const name of ['package.json', 'package-lock.json', 'npm-shrinkwrap.json']) {
      const filename = path.join(coreRoot, name)
      if (!await fs.lstat(filename).catch(() => null)) continue
      const stat = await regularFile(filename)
      files.set(name, { data: await fs.readFile(filename), mode: stat.mode & 0o777 })
    }
    for (const root of ['server', 'agent', 'scripts']) await collectTree(coreRoot, root, files)
    const publicRoot = options.frontendBuild === false ? path.join(coreRoot, 'public') : path.join(staging, 'public')
    const publicFiles = new Map()
    await collectTree(publicRoot, '', publicFiles)
    for (const [name, entry] of publicFiles) files.set(safeRelative(path.join('public', name)), entry)
    if (!files.has('package.json') || !files.has('server/src/services/updates.js') || !files.has('scripts/apply-core-update.mjs')) {
      throw new BuildError('BUILD_CORE_INCOMPLETE', 'Core package lacks the root manifest, updater, or update service')
    }
    if (files.size > MAX_FILES || [...files.values()].reduce((sum, entry) => sum + entry.data.length, 0) > MAX_TOTAL_BYTES) {
      throw new BuildError('BUILD_PACKAGE_TOO_LARGE', 'Core package exceeds file/count limits')
    }
    const manifest = {
      app: UPDATE_APP, version, arch, pluginApiVersion: CORE_PLUGIN_API_VERSION,
      files: Object.fromEntries([...files].map(([name, entry]) => [name, sha256(entry.data)])),
    }
    manifest.signature = sign(null, Buffer.from(canonicalize(manifestPayload(manifest))), key.privateKey).toString('base64')
    files.set('update-manifest.json', { data: Buffer.from(JSON.stringify(manifest)), mode: 0o600 })
    const compressed = tarGz(files)
    const release = {
      app: UPDATE_APP, version, arch, url: options.downloadUrl || 'https://localhost.invalid/core.tar.gz',
      sha256: sha256(compressed), pluginApiVersion: CORE_PLUGIN_API_VERSION,
    }
    const inspected = inspectCorePackage(compressed, {
      release: { ...release, signatureVerified: false }, publicKey: key.publicKey,
      limits: { maxUnpackedBytes: MAX_TOTAL_BYTES, maxFiles: MAX_FILES },
    })
    if (inspected.manifest.pluginApiVersion !== CORE_PLUGIN_API_VERSION) throw new BuildError('BUILD_SELFTEST_FAILED', 'Plugin API self-check failed')

    await fs.mkdir(output, { recursive: true, mode: 0o700 })
    const basename = `l2-backup-${version}-${arch}`
    const packagePath = path.join(output, `${basename}.tar.gz`)
    const reportPath = path.join(output, `${basename}.build.json`)
    for (const filename of [packagePath, reportPath]) {
      if (await fs.lstat(filename).catch(() => null)) throw new BuildError('BUILD_OUTPUT_EXISTS', `Refusing to overwrite ${path.basename(filename)}`)
    }
    await fs.writeFile(packagePath, compressed, { flag: 'wx', mode: 0o600 })
    let releasePath = null
    if (options.downloadUrl) {
      release.signature = sign(null, Buffer.from(canonicalize(releasePayload(release))), key.privateKey).toString('base64')
      if (!verify(null, Buffer.from(canonicalize(releasePayload(release))), key.publicKey, Buffer.from(release.signature, 'base64'))) {
        throw new BuildError('BUILD_SIGNATURE_SELFTEST_FAILED', 'Release signature self-check failed')
      }
      releasePath = path.join(output, `${basename}.release.json`)
      if (await fs.lstat(releasePath).catch(() => null)) throw new BuildError('BUILD_OUTPUT_EXISTS', 'Release metadata already exists')
      await fs.writeFile(releasePath, `${JSON.stringify(release, null, 2)}\n`, { flag: 'wx', mode: 0o600 })
    }
    const report = {
      schema: 'l2-backup-core-build/v1', app: UPDATE_APP, version, arch,
      package: path.basename(packagePath), bytes: compressed.length, sha256: release.sha256,
      files: manifest.files, pluginApiVersion: CORE_PLUGIN_API_VERSION,
      keyId: key.keyId, publicKeyPem: key.publicKey.export({ type: 'spki', format: 'pem' }),
      release: releasePath ? path.basename(releasePath) : null,
      persistentExcluded: [...PERSISTENT_CORE_PATHS, '.env', 'node_modules'],
      productionReleasePublished: false,
    }
    await fs.writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`, { flag: 'wx', mode: 0o600 })
    return { ...report, packagePath, releasePath, reportPath }
  } finally {
    await fs.rm(staging, { recursive: true, force: true })
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (options.help) { process.stdout.write(`${usage()}\n`); return }
  const result = await buildCoreUpdate(options)
  process.stdout.write(`OK ${result.package} ${result.bytes} bytes ${result.sha256}\n`)
  process.stdout.write(`REPORT ${result.reportPath}\n`)
  if (!result.releasePath) process.stdout.write('NO_RELEASE_METADATA: supply the real --download-url after publication\n')
}

if (import.meta.main) {
  main().catch(error => {
    process.stderr.write(`${error?.code || 'BUILD_FAILED'}: ${error?.message || String(error)}\n`)
    process.exitCode = 1
  })
}
