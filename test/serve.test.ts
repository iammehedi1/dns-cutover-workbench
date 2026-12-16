// The dev server must reject malformed URI encoding without crashing the process.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer, connect } from 'node:net';
import { join } from 'node:path';
import { test } from 'node:test';

const root = process.cwd();

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

function request(port: number, path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1', () => {
      socket.write(`GET ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`);
    });
    let out = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('timed out waiting for the dev server response'));
    }, 3000);
    socket.on('data', (chunk) => {
      out += chunk.toString('utf8');
    });
    socket.on('end', () => {
      clearTimeout(timer);
      resolve(out);
    });
    socket.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}

test('dev server answers malformed URI encoding with 400 and keeps serving', async () => {
  const port = await freePort();
  const child = spawn(process.execPath, [join(root, 'scripts/serve.mjs')], {
    cwd: root,
    env: { ...process.env, PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const stdout = child.stdout!;
  const stderrStream = child.stderr!;
  let stderr = '';
  stderrStream.on('data', (chunk) => {
    stderr += chunk.toString('utf8');
  });
  let exited: number | null = null;
  child.on('exit', (code) => {
    exited = code;
  });
  try {
    await new Promise<void>((resolve, reject) => {
      let out = '';
      const timer = setTimeout(() => reject(new Error(`dev server did not start: ${stderr}`)), 3000);
      stdout.on('data', (chunk) => {
        out += chunk.toString('utf8');
        if (out.includes(`http://127.0.0.1:${port}/dns-cutover-workbench/`)) {
          clearTimeout(timer);
          resolve();
        }
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`dev server exited early with ${code}: ${stderr}`));
      });
    });
    const bad = await request(port, '/dns-cutover-workbench/%zz');
    assert.match(bad, /^HTTP\/1\.1 400/);
    assert.equal(child.exitCode, null);
    assert.equal(exited, null);
    const missing = await request(port, '/dns-cutover-workbench/missing.txt');
    assert.match(missing, /^HTTP\/1\.1 404/);
  } finally {
    child.kill();
    await new Promise<void>((resolve) => {
      if (child.exitCode !== null || exited !== null) return resolve();
      child.once('exit', () => resolve());
    });
  }
});
