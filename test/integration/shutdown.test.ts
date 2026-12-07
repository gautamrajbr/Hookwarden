import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createTestDb } from '../helpers/pg.ts';

const MAIN = fileURLToPath(new URL('../../src/main.ts', import.meta.url));

// Windows cannot deliver SIGTERM to a child process (it is a hard kill), so this runs on Linux/macOS (CI).
describe.skipIf(process.platform === 'win32')('graceful shutdown', () => {
  it('stops cleanly with exit code 0 on SIGTERM', async () => {
    const { url } = await createTestDb();
    const child = spawn(process.execPath, [MAIN], {
      env: {
        ...process.env,
        DATABASE_URL: url,
        PORT: '0',
        LOG_LEVEL: 'info',
        HOOKWARDEN_ROLE: 'api',
        HOOKWARDEN_MASTER_KEY: randomBytes(32).toString('base64'),
        METRICS_PORT: '0',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (d: Buffer) => (out += d.toString()));
    child.stderr.on('data', (d: Buffer) => (out += d.toString()));

    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => {
        reject(new Error(`did not start:\n${out}`));
      }, 15_000);
      child.stdout.on('data', () => {
        if (out.includes('hookwarden started')) {
          clearTimeout(t);
          resolve();
        }
      });
    });

    const code = await new Promise<number | null>((resolve) => {
      child.on('exit', (c) => {
        resolve(c);
      });
      child.kill('SIGTERM');
    });
    expect(code).toBe(0);
    expect(out).toContain('shutdown complete');
  });
});
