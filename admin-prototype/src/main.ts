import { createApp } from 'vue'
import ElementPlus from 'element-plus'
import '@fontsource/geist/400.css'
import '@fontsource/geist/500.css'
import '@fontsource/geist/600.css'
import '@fontsource/geist-mono/400.css'
import 'element-plus/dist/index.css'
import App from './App.vue'
import router from './router'
import './styles/main.css'

const app = createApp(App).use(router).use(ElementPlus)

// Async first-run and session guards must settle before any application shell mounts.
void router.isReady().then(() => app.mount('#app'))
