import test from 'node:test';
import assert from 'node:assert/strict';
import { accessList, permitted } from '../live/mesh.js';
const output = `This device:
Hostname: example-node.nord
IP: 100.75.0.2
Local Peers:
Hostname: allowed.nord
IP: 100.75.0.3
Public Key: first
Allow Incoming Traffic: enabled
Hostname: other.nord
IP: 100.75.0.4
Public Key: second
Allow Incoming Traffic: disabled
Allows Incoming Traffic: enabled
External Peers:
Hostname: guest.nord
IP: 100.75.0.5
Public Key: guest
Allow Incoming Traffic: enabled`;
const pins = accessList(output, ['100.75.0.2']).eligible;
const acl = accessList(output, ['100.75.0.2'], pins);
const req = {
  socket: { remoteAddress: '100.75.0.3' },
  method: 'GET',
  url: '/live',
  headers: { host: 'example-node.nord:8472', 'x-egress-lens': '1', 'sec-fetch-site': 'same-origin' },
};
test('Meshnet listener requires its own address on nordlynx', () => {
  assert.throws(() => accessList(output, []));
  assert.throws(() => accessList(output.replace('100.75.0.2', '0.0.0.0'), ['0.0.0.0']));
  assert.throws(() => accessList('', []));
  assert.equal(permitted(null, req), false);
});
test('only direct permitted own-account peers can read the dashboard', () => {
  assert.equal(permitted(acl, req), true);
  assert.equal(permitted(acl, { ...req, url: '/', headers: { host: '100.75.0.2:8472' } }), true);
  for (const remoteAddress of ['100.75.0.4', '100.75.0.5', '192.168.0.4', '100.75.3.1'])
    assert.equal(permitted(acl, { ...req, socket: { remoteAddress } }), false);
});
test('read-only exact paths, origin checks and live header are mandatory', () => {
  for (const override of [
    { url: '/private/live.json' },
    { url: '/gateway' },
    { url: '/demo.js' },
    { method: 'POST' },
    { url: 'http://example.org/' },
  ])
    assert.equal(permitted(acl, { ...req, ...override }), false);
  for (const change of [
    { host: 'other:8472' },
    { origin: 'https://example.org' },
    { 'sec-fetch-site': 'cross-site' },
    { 'x-egress-lens': undefined },
  ])
    assert.equal(permitted(acl, { ...req, headers: { ...req.headers, ...change } }), false);
});
test('a new device at an approved address gets no access', () => {
  assert.equal(pins.size, 1);
  assert.equal(permitted(accessList(output, ['100.75.0.2']), req), false);
  assert.equal(
    permitted(
      accessList(output.replace('Public Key: first', 'Public Key: replacement'), ['100.75.0.2'], pins),
      req,
    ),
    false,
  );
  const moved = accessList(output.replace('100.75.0.3', '100.75.0.9'), ['100.75.0.2'], pins);
  assert.equal(permitted(moved, { ...req, socket: { remoteAddress: '100.75.0.9' } }), true);
});
