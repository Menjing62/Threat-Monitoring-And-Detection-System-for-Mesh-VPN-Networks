import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The dashboard calls /api/... on its own address. Vite forwards those
// requests to the FastAPI backend, so the browser never talks to port 8000
// directly and no CORS settings are needed on the backend.
const backend = process.env.BACKEND_URL || 'http://localhost:8000'

export default defineConfig({
  plugins: [react()],
  server: { host: true, port: 5173, proxy: { '/api': backend } },
  preview: { host: true, port: 4173, proxy: { '/api': backend } },
})
