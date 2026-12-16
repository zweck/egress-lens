import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { Sharing } from '../live/sharing.js';

const info = { key: 'current', address: '10.42.7.2', router: '10.42.7.1' };
const enable = { action: 'enable', key: info.key };
function fixture() {
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
  });
  const sharing = new Sharing(
    async () => info,
    (key) => {
      assert.equal(key, info.key);
      return child;
    },
  );
  const emit = (event) => child.stdout.write(JSON.stringify(event) + '\n');
  return { child, sharing, emit };
}

test('sharing rejects a stale network and simultaneous activation', async () => {
  const { sharing } = fixture();
  await assert.rejects(sharing.change({ action: 'enable', key: 'stale' }));
  assert.equal((await sharing.status()).phase, 'off');
  const results = await Promise.allSettled([sharing.change(enable), sharing.change(enable)]);
  assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  assert.equal((await sharing.status()).phase, 'starting');
});

test('sharing emits only public destinations, expires samples and stops via EOF', async () => {
  const { child, sharing, emit } = fixture();
  await sharing.change(enable);
  emit({
    changes: [
      ['10.42.7.33', '1.1.1.1', 84],
      ['10.42.7.33', '10.42.7.1', 84],
      ['10.42.7.33', '8.8.4.4', -12],
    ],
  });
  assert.equal((await sharing.status()).phase, 'on');
  const feed = sharing.snapshot(Date.now());
  assert.equal(feed.flows.length, 1);
  assert.equal(feed.flows[0].bytes, 84);
  assert.equal(feed.flows[0].device, '10.42.7.33');
  assert.equal(sharing.snapshot(feed.last + 900000).flows.length, 0);
  await sharing.change({ action: 'disable' });
  assert.equal(child.stdin.writableEnded, true);
  assert.equal((await sharing.status()).phase, 'stopping');
  emit({ stopped: true });
  child.emit('close', 0);
  const status = await sharing.status();
  assert.equal(status.phase, 'off');
  assert.equal(status.message, '');
});

test('cancelled administrator prompt and changed network both leave gateway off', async () => {
  for (const reason of ['', 'Wi-Fi changed']) {
    const { child, sharing, emit } = fixture();
    await sharing.change(enable);
    if (reason) emit({ error: reason });
    child.emit('close', 1);
    const status = await sharing.status();
    assert.equal(status.phase, 'off');
    assert.ok(status.message.includes(reason || 'administrator'));
  }
});
