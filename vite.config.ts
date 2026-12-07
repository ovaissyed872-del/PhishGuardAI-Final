import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, type Plugin } from 'vite'

const reactRefreshPreambleHash = "'sha256-Z2/iFzh9VMlVkEOar1f/oSHWwQk3ve1qk/C2WdsC4Xk='"

function securityHeaders(allowDevRefresh: boolean) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': `default-src 'self'; script-src 'self'${allowDevRefresh ? ` ${reactRefreshPreambleHash}` : ''}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' http://127.0.0.1:8000 http://localhost:8000 ws://127.0.0.1:5173 ws://localhost:5173 ws://127.0.0.1:5174 ws://localhost:5174; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`,
  }
}

const devReactRefreshCsp: Plugin = {
  name: 'phishguard-dev-react-refresh-csp',
  transformIndexHtml: {
    order: 'post',
    handler(html, context) {
      if (!context.server) return html
      return html.replace("script-src 'self';", `script-src 'self' ${reactRefreshPreambleHash};`)
    },
  },
}

export default defineConfig({
  plugins: [react(), tailwindcss(), devReactRefreshCsp],
  server: {
    headers: securityHeaders(true),
    fs: {
      deny: [
        '**/.env',
        '**/.env.*',
        '**/*.db',
        '**/*.db-*',
        '**/*.sqlite*',
        '**/*.joblib',
        '**/models/**',
        '**/datasets/**',
        '**/research/**',
        '**/backend/phishguard.db',
      ],
    },
  },
  preview: {
    headers: securityHeaders(false),
  },
})
