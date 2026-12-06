import test from 'node:test'
import assert from 'node:assert/strict'
import {
  buildNodeInstallCommand,
  parseInstallationLogs,
  sanitizeInstallationLogText,
  shellQuote,
  validateNodeInstallPath,
  validateNodeInstallPaths,
} from '../src/utils/node-installer.ts'

const paths = {
  allowRoot: '/www/backup',
  installDir: '/opt/l2-cloud-backup-agent',
  dataDir: '/var/lib/l2-cloud-backup-agent',
}

test('node installer defaults are safe absolute paths', () => {
  assert.deepEqual(validateNodeInstallPaths(paths), {})
  assert.equal(validateNodeInstallPath(' /srv/backup data '), '')
  assert.equal(validateNodeInstallPath("/srv/O'Reilly/$backup;done"), '')
})

test('node installer rejects relative, root, traversal and control-character paths', () => {
  for (const path of ['', 'www/backup', '../backup', '/', '/www/../etc', '/www/./backup', '/www\\backup', '/www/backup\nwhoami', '/www/\0']) {
    assert.notEqual(validateNodeInstallPath(path), '', `expected unsafe path to fail: ${JSON.stringify(path)}`)
  }
  assert.match(validateNodeInstallPaths({ ...paths, installDir: 'opt/agent' }).installDir, /绝对路径/)
})

test('install command is one shell command with every dynamic value quoted', () => {
  const command = buildNodeInstallCommand('https://backup.example.test', {
    nodeId: 'node-123',
    name: "O'Reilly",
    allowRoot: '/srv/backup data',
    installDir: paths.installDir,
    dataDir: paths.dataDir,
    token: "tok'en",
  })
  const expected = String.raw`curl -fsSL 'https://backup.example.test/api/agent-installer/install.sh' | sudo bash -s -- --server 'https://backup.example.test' --node-id 'node-123' --name 'O'\''Reilly' --allow-root '/srv/backup data' --install-dir '/opt/l2-cloud-backup-agent' --data-dir '/var/lib/l2-cloud-backup-agent' --token 'tok'\''en'`
  assert.equal(command, expected)
  assert.equal(shellQuote("a'b"), String.raw`'a'\''b'`)
  assert.doesNotMatch(command, /token-file|\n/)
})

test('installation log parser preserves HTML as text and strips terminal controls', () => {
  const html = '<img src=x onerror=alert(1)> installed'
  const result = parseInstallationLogs({
    registered: false,
    items: [{ createdAt: '2026-12-01T04:00:00.000Z', message: `\u001b[31m${html}\u001b[0m\0` }],
  })
  assert.equal(result.registered, false)
  assert.equal(result.items[0].message, html)
  assert.equal(sanitizeInstallationLogText('ok\u0000\u0007'), 'ok')
})

test('installation log parser rejects malformed responses and entries', () => {
  assert.throws(() => parseInstallationLogs({ items: [] }), /registered/)
  assert.throws(() => parseInstallationLogs({ items: [{ time: 'now' }], registered: false }), /message/)
  assert.deepEqual(parseInstallationLogs({ items: [], registered: true }), { items: [], registered: true })
})
