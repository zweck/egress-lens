import test from 'node:test';
import assert from 'node:assert/strict';
import { gunzipSync } from 'node:zlib';
import { readSockets, sockets } from '../live/platform.js';
import { encodeLive } from '../live/http.js';

test('ss output without sk parses with the local-peer key and sent minus retransmits', () => {
  const text = [
    '0 0 10.1.1.3:4212 203.0.113.7:443 bbr wscale:7,7 bytes_sent:1200 bytes_retrans:200',
    '0 0 10.1.1.3:5212 203.0.113.8:443 bbr bytes_sent:500',
  ].join('\n');
  const vals = sockets('linux', text);
  assert.deepEqual(
    [...vals.entries()],
    [
      ['10.1.1.3:4212-203.0.113.7:443', { host: '203.0.113.7', port: 443, sent: 1000 }],
      ['10.1.1.3:5212-203.0.113.8:443', { host: '203.0.113.8', port: 443, sent: 500 }],
    ],
  );
  // Duplicate local-peers with distinct local ports stay distinct keys.
  assert.equal(vals.size, 2);
});

test('live readSockets returns sockets with byte counts on Linux', { skip: process.platform !== 'linux' }, async () => {
  const vals = await readSockets();
  assert.ok(vals instanceof Map);
  for (const [key, value] of vals) {
    assert.ok(typeof key === 'string' && key.includes(':') && key.includes('-'), key);
    assert.ok(typeof value.host === 'string' && value.host.length > 0);
    assert.ok(Number.isFinite(value.sent) && value.sent >= 0);
  }
});

test('encodeLive gzips larger /live payloads only when gzip is accepted', () => {
  const big = JSON.stringify({
    flows: Array.from({ length: 200 }, (_, i) => ({ i, host: '203.0.113.' + (i % 255) })),
  });
  const gz = encodeLive(big, 'gzip, deflate, br');
  assert.equal(gz.headers['Content-Encoding'], 'gzip');
  assert.equal(gz.headers.Vary, 'Accept-Encoding');
  assert.equal(gz.headers['Content-Length'], String(gz.body.length));
  assert.ok(gz.body.length < Buffer.byteLength(big));
  assert.equal(gunzipSync(gz.body).toString('utf8'), big);

  const plain = encodeLive(big, '');
  assert.equal(plain.headers['Content-Encoding'], undefined);
  assert.equal(plain.body, big);
  assert.equal(plain.headers['Content-Length'], String(Buffer.byteLength(big)));

  const other = encodeLive(big, 'br');
  assert.equal(other.headers['Content-Encoding'], undefined);
  assert.equal(other.body, big);

  const small = JSON.stringify({ flows: [] });
  const smallGz = encodeLive(small, 'gzip');
  assert.equal(smallGz.headers['Content-Encoding'], undefined);
  assert.equal(smallGz.body, small);

  // Threshold: 1024 bytes stays raw, 1025 bytes is compressed.
  assert.equal(encodeLive('x'.repeat(1024), 'gzip').headers['Content-Encoding'], undefined);
  assert.equal(encodeLive('x'.repeat(1025), 'gzip').headers['Content-Encoding'], 'gzip');
});
