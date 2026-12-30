import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        // Libraries change less often than the app: their own long-cached files
        manualChunks: {
          react: ['react', 'react-dom', 'react-router-dom', 'react-i18next', 'i18next'],
          charts: ['recharts'],
        },
      },
    },
  },
  server: {
    port: 5173,
    allowedHosts: ['.trycloudflare.com'],
    headers: {
      'Cache-Control': 'no-store, no-cache, must-revalidate',
    },
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
      '/health': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
})
