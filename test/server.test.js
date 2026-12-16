import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';

const root = fileURLToPath(new URL('../', import.meta.url));

test('fresh install starts the native monitor and isolates private data', { timeout: 45000 }, async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), 'egress lens '));
  let child;
  let closed;
  t.after(async () => {
    if (child?.exitCode === null) child.kill();
    await closed;
    await rm(cwd, { recursive: true, force: true, maxRetries: 4 });
  });
  for (const name of ['server.js', 'package.json', 'live', 'web']) {
    await cp(join(root, name), join(cwd, name), {
      recursive: true,
      filter: (path) => path !== join(root, 'web', 'reputation-data.js'),
    });
  }
  child = spawn(process.execPath, ['server.js'], {
    cwd, env: { ...process.env, PASEO_PORT: '', PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout });
  const [line] = await Promise.race([
    once(lines, 'line', { signal: AbortSignal.timeout(30000) }),
    closed.then(() => { throw Error('Dashboard exited during startup'); }),
  ]);
  const home = line.match(/http:\/\/127\.0\.0\.1:\d+$/)?.[0];
  assert.ok(home);
  const get = (path, headers) => fetch(home + path, { headers, signal: AbortSignal.timeout(6000) });
  assert.match(await (await get('/')).text(), /Egress Lens/);
  assert.equal((await get('/live')).status, 403);
  assert.equal((await get('/live', { 'X-Egress-Lens': '1', Origin: 'https://example.org' })).status, 403);
  const snapshot = await (await get('/live', { 'X-Egress-Lens': '1' })).json();
  assert.equal(snapshot.platform, process.platform);
  assert.equal(snapshot.localOk, true, 'Native socket reader must work');
  assert.equal((await get('/reputation-data.js')).status, 204);
  await mkdir(join(cwd, 'private'), { recursive: true });
  await writeFile(join(cwd, 'private', 'networks.js'), '"fixture"');
  assert.equal(await (await get('/reputation-data.js')).json(), 'fixture');
  assert.equal((await get('/private/networks.js')).status, 404);
  assert.equal((await get('/private/live.json')).status, 404);
  assert.equal((await get('/demo.js')).status, 404);
  assert.equal((await get('/gateway')).status, 404);
});
