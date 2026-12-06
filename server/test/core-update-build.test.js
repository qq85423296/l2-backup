import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { generateKeyPairSync } from 'node:crypto'
import { buildCoreUpdate } from '../../scripts/build-core-update.mjs'
import {
  inspectCorePackage, releasePayload, verifySignedPayload,
} from '../src/services/updates.js'

function write(root, relative, content) {
  const filename = path.join(root, relative)
  fs.mkdirSync(path.dirname(filename), { recursive: true })
  fs.writeFileSync(filename, content)
}

test('core builder emits a real versioned signed package without runtime plugins/data', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'core-update-build-'))
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }))
  const coreRoot = path.join(directory, 'core')
  write(coreRoot, 'package.json', `${JSON.stringify({ name: 'l2-backup', version: '0.2.5', type: 'module' })}\n`)
  write(coreRoot, 'server/src/services/updates.js', '// update service fixture\n')
  write(coreRoot, 'agent/src/plugins/framework.js', '// generic framework fixture\n')
  write(coreRoot, 'scripts/apply-core-update.mjs', '// updater fixture\n')
  write(coreRoot, 'public/index.html', '<title>real built frontend fixture</title>\n')
  write(coreRoot, 'data/control.db', 'runtime database must not ship\n')
  write(coreRoot, 'plugins/private-drive/1.0.0/current.json', '{"enabled":true}\n')
  write(coreRoot, 'server/data/control.db', 'source-install database must not ship\n')
  write(coreRoot, 'server/plugins/generic/1.0.0/current.json', '{"enabled":true}\n')
  write(coreRoot, 'server/plugin-archives/generic/1.0.0.zip', 'PK\u0005\u0006generic-original-archive\n')
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const keyPath = path.join(directory, 'test-signing-key.pem')
  fs.writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
  const output = path.join(directory, 'artifacts')
  const options = {
    coreRoot, output, privateKey: keyPath, keyId: 'core-test', frontendBuild: false,
    downloadUrl: 'http://127.0.0.1:37000/l2-backup-0.2.5.tar.gz',
  }
  const built = await buildCoreUpdate(options)
  assert.equal(path.basename(built.packagePath), `l2-backup-0.2.5-${built.arch}.tar.gz`)
  assert.equal(fs.existsSync(built.releasePath), true)
  const release = JSON.parse(fs.readFileSync(built.releasePath, 'utf8'))
  verifySignedPayload(releasePayload(release), release.signature, publicKey)
  const inspected = inspectCorePackage(fs.readFileSync(built.packagePath), {
    release: { ...release, signatureVerified: true }, publicKey,
  })
  assert.equal(inspected.manifest.version, '0.2.5')
  assert.equal(inspected.manifest.pluginApiVersion, 1)
  assert.equal(inspected.files.has('agent/src/plugins/framework.js'), true)
  assert.equal(inspected.files.has('public/index.html'), true)
  assert.equal(inspected.files.has('data/control.db'), false)
  assert.equal([...inspected.files.keys()].some(name => name.startsWith('plugins/')), false)
  for (const prefix of ['server/data/', 'server/plugins/', 'server/plugin-archives/']) {
    assert.equal([...inspected.files.keys()].some(name => name.startsWith(prefix)), false, `${prefix} 不得进入核心包`)
  }
  assert.ok(built.persistentExcluded.includes('server/plugin-archives'))
  const before = fs.readFileSync(built.packagePath)
  await assert.rejects(buildCoreUpdate(options), error => error.code === 'BUILD_OUTPUT_EXISTS')
  assert.deepEqual(fs.readFileSync(built.packagePath), before)
})
