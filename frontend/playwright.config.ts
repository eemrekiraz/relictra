import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { defineConfig } from '@playwright/test'

// Real backend, real browser, throwaway data folder. Run `npm run build` first.
process.env.E2E_DATA ??= mkdtempSync(join(tmpdir(), 'relictra-e2e-'))
const python =
  process.platform === 'win32' ? '..\\.venv\\Scripts\\python.exe' : (process.env.PYTHON ?? '../.venv/bin/python')

export default defineConfig({
  testDir: 'e2e',
  workers: 1,
  use: {
    baseURL: 'http://127.0.0.1:8799',
    channel: 'chrome',
    viewport: { width: 1440, height: 900 },
    screenshot: 'only-on-failure',
  },
  webServer: {
    command: `${python} -m relictra`,
    cwd: '../backend',
    url: 'http://127.0.0.1:8799/api/health',
    env: { RELICTRA_DATA_DIR: process.env.E2E_DATA, RELICTRA_PORT: '8799', RELICTRA_OLLAMA_URL: 'http://127.0.0.1:8797' },
  },
})
