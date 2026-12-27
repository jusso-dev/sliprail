// Starts the real server for a browser test, with throwaway data.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import path from 'node:path';

export const freePort = () =>
  new Promise((resolve, reject) => {
    const s = createServer().once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

export async function startServer(binary, args, dir, url, env) {
  let log = '';
  const server = spawn(binary, args, {
    cwd: dir,
    env: {
      PATH: process.env.PATH,
      SLIPRAIL_LISTEN_ADDR: new URL(url).host,
      SLIPRAIL_BASE_URL: url,
      SLIPRAIL_DB_PATH: path.join(dir, 'sliprail.db'),
      SLIPRAIL_RECORDINGS_DIR: path.join(dir, 'recordings'),
      ...env,
    },
  });
  server.stderr.on('data', (d) => (log += d));
  server.on('error', (err) => (log += err));
  for (let tries = 0; ; tries++) {
    if (await fetch(`${url}/readyz`).then((r) => r.ok, () => false)) return server;
    if (tries === 100 || server.exitCode !== null) {
      server.kill();
      assert.fail(`the server did not start:\n${log}`);
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}
