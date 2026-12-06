import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const packageVersion = JSON.parse(readFileSync(fileURLToPath(new URL('./package.json', import.meta.url)), 'utf8')).version
const appMode = process.env.VITE_APP_MODE === 'real' ? 'real' : 'demo'

export default defineConfig({
  plugins: [
    vue(),
    {
      name: 'l2-build-stamp',
      closeBundle() {
        writeFileSync(fileURLToPath(new URL('./dist/.build-mode', import.meta.url)), `${appMode}\n${packageVersion}\n`)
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
