import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:http';
import { once } from 'node:events';
import { Pairing, lifetime } from '../live/pairing.js';
import { bridge } from '../live/mesh.js';
import { consoleServer } from '../live/firewall.js';

function storage(t, cleanup = () => {}) {
  const dir = mkdtempSync(join(tmpdir(), 'egress-pair-'));
  t.after(() => {
    // Close every SQLite handle before removing the file on Windows.
    cleanup();
    rmSync(dir, { recursive: true, force: true });
  });
  return join(dir, 'access.sqlite');
}
test('pairing survives service and browser restarts for exactly 30 days', (t) => {
  const file = storage(t);
  const pc = new Pairing(file);
  const dashboard = new Pairing(file);
  const code = pc.generate(0);
  const token = dashboard.exchange('phone', code, 1000);
  assert.equal(pc.exchange('phone', code, 1010), null);
  assert.equal(pc.expires('phone', token, 1001), 1000 + 30 * 86400000);
  pc.db.close();
  dashboard.db.close();
  assert.equal(readFileSync(file).includes(token), false);
  const reopened = new Pairing(file);
  assert.ok(reopened.expires('phone', token, 1000 + 30 * 86400000 - 1));
  assert.equal(reopened.expires('phone', token, 1000 + 30 * 86400000), 0);
  assert.equal(reopened.expires('other', token, 1002), 0);
  const next = reopened.exchange('phone', reopened.generate(1200), 1250);
  assert.equal(reopened.expires('phone', token, 1300), 0);
  reopened.logout('phone', token);
  assert.ok(reopened.expires('phone', next, 1300));
  reopened.db.close();
});
test('shared Meshnet guard locks both apps, protects live data and revokes both ports', async (t) => {
  const file = storage(t, () => {
    for (const s of Object.values(servers)) s.close();
    authority.db.close();
    secondary.db.close();
  });
  const authority = new Pairing(file);
  const secondary = new Pairing(file);
  const acl = {
    peers: new Set(['127.0.0.1']),
    identities: new Map([['127.0.0.1', 'phone']]),
    hosts: new Set(['test.nord:8472']),
  };
  const servers = {
    8472: bridge(() => acl, authority),
    8473: consoleServer({ state: () => ({}) }, secondary, () => acl),
  };
  for (const s of Object.values(servers)) {
    s.listen(0, '127.0.0.1');
    await once(s, 'listening');
  }
  function call(port, path, body, cookie, headers = {}) {
    const host = 'test.nord:' + port;
    return new Promise((resolve, reject) => {
      const req = request(
        {
          hostname: '127.0.0.1',
          port: servers[port].address().port,
          path,
          method: body ? 'POST' : 'GET',
          headers: {
            host,
            origin: 'http://' + host,
            'content-type': 'application/json',
            'x-egress-lens': '1',
            ...(cookie ? { cookie } : {}),
            ...headers,
          },
        },
        (res) => {
          let data = '';
          res.on('data', (chunk) => (data += chunk));
          res.on('end', () =>
            resolve({ status: res.statusCode, data, cookie: res.headers['set-cookie']?.[0] }),
          );
        },
      );
      req.on('error', reject);
      req.end(body ? JSON.stringify(body) : undefined);
    });
  }
  const root = '/egress-lens/',
    session = root + 'session',
    state = { action: 'state' };
  for (const port of [8472, 8473]) {
    assert.equal((await call(port, '/')).status, 302);
    assert.match((await call(port, root)).data, /Pair this browser/);
    assert.equal((await call(port, root + 'app.js')).status, 401);
  }
  assert.equal((await call(8472, '/live')).status, 403);
  assert.equal((await call(8472, root + 'live')).status, 401);
  assert.equal((await call(8473, root + 'api', state)).status, 401);
  const login = { action: 'login', code: secondary.generate() };
  assert.equal((await call(8472, session, login, null, { origin: 'http://other.nord:8472' })).status, 403);
  const signed = await call(8472, session, login);
  assert.equal(signed.status, 200);
  assert.match(signed.cookie, /Path=\/egress-lens\/; Max-Age=2592000; HttpOnly; SameSite=Lax/);
  assert.equal(lifetime, 2592000);
  const cookie = signed.cookie.split(';')[0];
  assert.ok(!signed.data.includes(cookie.split('=')[1]));
  assert.equal((await call(8473, session, login)).status, 401);
  assert.equal((await call(8473, root + 'api', state, cookie)).status, 200);
  assert.equal((await call(8472, session, { action: 'status' }, cookie)).status, 200);
  assert.equal((await call(8472, root + 'gateway', null, cookie)).status, 403);
  acl.identities.set('127.0.0.1', 'other');
  assert.equal((await call(8473, root + 'api', state, cookie)).status, 401);
  acl.identities.set('127.0.0.1', 'phone');
  const logout = await call(8473, session, { action: 'logout' }, cookie);
  assert.match(logout.cookie, /Max-Age=0/);
  assert.equal((await call(8472, root + 'live', null, cookie)).status, 401);
  const again = await call(8473, session, { action: 'login', code: authority.generate() });
  const otherCookie = again.cookie.split(';')[0];
  assert.equal((await call(8472, session, { action: 'status' }, otherCookie)).status, 200);
  secondary.revoke();
  assert.equal((await call(8472, session, { action: 'status' }, otherCookie)).status, 401);
  assert.equal((await call(8473, root + 'api', state, otherCookie)).status, 401);
});
