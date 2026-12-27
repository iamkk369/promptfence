import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Vite only exposes variables prefixed with VITE_ to client code.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
  },
})