import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

test('external storage commands do not require the node global Provider to match the account', () => {
  for (const relative of [
    'storage-browser.js', 'storage-preview.js', 'control.js', 'backup-delete.js',
  ]) {
    const source = readFileSync(new URL(`../src/services/${relative}`, import.meta.url), 'utf8')
    if (relative === 'storage-browser.js') assert.match(source, /browseExternalStorageDirect\(/, relative)
    else assert.match(source, /selectOnlineNode\(/, relative)
    assert.doesNotMatch(source, /requiredProvider:\s*account\.provider/, relative)
    assert.doesNotMatch(source, /providerStatus:\s*'可用'/, relative)
  }
})
