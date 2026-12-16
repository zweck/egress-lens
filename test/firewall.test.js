import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventEmitter, once } from 'node:events';
import { PassThrough } from 'node:stream';
import { request } from 'node:http';
import { compile, makeRule, normalize, deviceAllowed, directory } from '../live/firewall-rules.js';
import { Firewall } from '../live/firewall-controller.js';
import { consoleServer } from '../live/firewall.js';
import { Pairing } from '../live/pairing.js';
const info = { key: 'home', network: '10.12.0.0/24', address: '10.12.0.2', router: '10.12.0.1', phase: 'on' };
const input = { kind: 'domain', target: 'Example.ORG.', device: '10.12.0.5', minutes: 15 };
test('strict destinations, IDNA and gateway scope', () => {
  assert.equal(normalize('domain', 'BÜCHER.example.'), 'xn--bcher-kva.example');
  for (const name of [
    '127.0.0.1',
    '*.example.org',
    'x.local',
    'bad..example',
    'https://example.org',
    'x.org/test',
    'x.org:80',
    '-foo.example',
    'x.org%00',
  ])
    assert.throws(() => normalize('domain', name));
  for (const ip of ['127.0.0.1', '10.1.1.1', '0.0.0.0', '224.0.0.1', '1.1.1.1;', '192.0.2.4', '::1'])
    assert.throws(() => normalize('ip', ip));
  for (const device of ['10.12.0.0', '10.12.0.1', '10.12.0.2', '10.12.0.255', '10.12.1.2', 'anything'])
    assert.equal(deviceAllowed(device, info), false);
  assert.throws(() => makeRule({ ...input, minutes: -1 }, info));
  const r = makeRule(input, info, 200);
  assert.equal(r.expires, 900200);
  assert.equal(r.target, 'example.org');
  assert.deepEqual(compile([r], { ...info, key: 'away' }), []);
  assert.equal(compile([r], info)[0].ranges, undefined);
});
test('network directory boundaries, missing operators and rule limits', () => {
  const words = [24, 0, 16843008, 1, 16843012, 0, 16843020, 2];
  const buf = Buffer.alloc(words.length * 4);
  words.forEach((n, i) => buf.writeUInt32BE(n, i * 4));
  const resolve = directory(
    Buffer.concat([buf, Buffer.from(JSON.stringify({ owners: [null, [64500], [64501]] }))]),
  );
  const r = makeRule({ ...input, kind: 'asn', target: 'as64500' }, info);
  assert.deepEqual(compile([r], info, resolve)[0].ranges, [[16843008, 16843011]]);
  assert.throws(() => compile([{ ...r, target: 'AS64499' }], info, resolve));
  assert.throws(() => compile(Array(129).fill(r), info, resolve));
  assert.throws(() => normalize('asn', 'AS4294967296'));
});
test('saved rules, worker acknowledgments, bounded events, removal and expiry', (t) => {
  const tmp = mkdtempSync(join(tmpdir(), 'lens-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  const file = join(tmp, 'firewall.json');
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
  });
  const c = new Firewall(file, () => child);
  c.info = info;
  c.profile = 'current';
  const add = { ...input, action: 'add', profile: c.profile };
  assert.throws(() => c.change({ ...add, profile: 'other' }, true));
  c.change(add, false);
  assert.throws(() => c.change(add, false));
  assert.equal(c.state().rules[0].active, false);
  assert.deepEqual(new Firewall(file).rules, c.rules);
  assert.throws(() => c.change({ action: 'start', profile: c.profile }, false));
  c.change({ action: 'start', profile: c.profile, dns: true }, true);
  const send = (version, dns) =>
    child.stdout.write(
      JSON.stringify({
        version,
        dns,
        events: Array(201).fill(['domain', input.device, 'a.example.org', 1]),
      }) + '\n',
    );
  send(1, true);
  assert.equal(c.state().rules[0].active, true);
  assert.equal(c.state().events.length, 200);
  c.change({ ...add, kind: 'ip', target: '1.1.1.1' }, false);
  send(1, true);
  assert.equal(c.phase, 'syncing');
  send(2, false);
  assert.equal(c.state().rules[1].active, false);
  assert.equal(c.state().rules[0].active, true);
  c.change({ action: 'remove', id: c.rules[0].id }, false);
  c.rules[0].expires = 1;
  c.maintain();
  assert.deepEqual(new Firewall(file).rules, []);
  c.change({ action: 'stop' }, true);
  assert(child.stdin.writableEnded);
});
test('single-use codes, guess limit, peer identity, expiration and revocation', () => {
  const p = new Pairing();
  const code = p.generate(0);
  for (let i = 0; i < 5; i++) assert.equal(p.exchange('a', 'invalid', 10), null);
  assert.equal(p.exchange('a', code, 10), null);
  assert.equal(p.exchange('a', p.generate(0), 120001), null);
  const fresh = p.generate(0);
  const token = p.exchange('a', fresh, 500);
  assert.equal(p.exchange('a', fresh, 600), null);
  assert.ok(p.expires('a', token, 700));
  assert.ok(!p.expires('b', token, 700));
  assert.ok(!p.expires('a', token, 500 + 30 * 86400000));
  p.revoke();
  assert.ok(!p.expires('a', token, 700));
});
test('Mesh API restricts origins, sessions and desktop-only controls', async (t) => {
  const p = new Pairing();
  const host = 'test.nord:8473';
  const acl = { identities: new Map([['127.0.0.1', 'a']]), hosts: new Set(['test.nord:8472']) };
  const server = consoleServer(
    { state: () => ({}), refresh: async () => {}, change: () => {} },
    p,
    () => acl,
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  function api(action, headers = {}) {
    return new Promise((resolve, reject) => {
      const req = request(
        {
          hostname: '127.0.0.1',
          port: server.address().port,
          method: 'POST',
          path: '/egress-lens/api',
          headers: {
            host,
            origin: 'http://' + host,
            'Content-Type': 'application/json',
            'X-Egress-Lens': '1',
            ...headers,
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on('error', reject);
      req.end(JSON.stringify({ action }));
    });
  }
  assert.equal(await api('state'), 401);
  const auth = { cookie: 'el_session=' + p.exchange('a', p.generate()) };
  assert.equal(await api('state', auth), 200);
  for (const action of ['start', 'stop', 'pair', 'revoke']) assert.equal(await api(action, auth), 403);
  assert.equal(await api('add', { ...auth, origin: 'http://other.example' }), 403);
  assert.equal(await api('remove', { ...auth, 'X-Egress-Lens': '0' }), 403);
  assert.equal(await api('add', auth), 200);
  acl.identities.clear();
  assert.equal(await api('state', auth), 403);
});
