import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The backend only accepts this address, so fail loudly rather than move to another port
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
  preview: { port: 5173, strictPort: true },
});
