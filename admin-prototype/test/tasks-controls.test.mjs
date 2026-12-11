import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const source = await readFile(new URL('../src/views/workspace/TasksPage.vue', import.meta.url), 'utf8')

test('task rows expose a real enable/pause button bound to toggleTask', () => {
  assert.match(source, /v-if="isRealMode && !row\.manualOnly"/)
  assert.match(source, /@click="toggleTask\(row, !row\.enabled\)"/)
  assert.match(source, /row\.enabled \? '暂停' : '启用'/)
  assert.match(source, /:loading="changingTaskIds\.includes\(row\.id\)"/)
})

test('run action remains separate from the enable/pause control', () => {
  assert.match(source, /@click="runTask\(row\)">立即执行/)
  assert.doesNotMatch(source, /@click="runTask\(row\)"[^>]*toggleTask/)
  assert.match(source, /const enabled = Boolean\(value\)/)
})
