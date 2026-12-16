// Both Linux listeners use the same on-disk authority. A transaction serializes
// guesses, one-time code use and revocation across the two processes.
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const lifetime = 30 * 24 * 60 * 60;
const digest = (value) => createHash('sha256').update(value).digest('hex');
const appPath = '/egress-lens/';
const cookie = (token) =>
  `el_session=${token}; Path=${appPath}; Max-Age=${token ? lifetime : 0}; HttpOnly; SameSite=Lax`;
function sessionToken(headers) {
  return headers.cookie
    ?.split(';')
    .map((x) => x.trim())
    .find((x) => /^el_session=[a-f0-9]{64}$/.test(x))
    ?.slice(11);
}
const files = new Map(
  ['pair.html', 'pair.css', 'session.js'].map((name) => [
    name,
    readFileSync(new URL('../web/' + name, import.meta.url)),
  ]),
);

export class Pairing {
  constructor(file = ':memory:') {
    const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite');
    this.db = new DatabaseSync(file);
    if (file !== ':memory:') chmodSync(file, 0o600);
    this.db.exec(`PRAGMA busy_timeout = 2000;
      CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY, code TEXT, expires INTEGER, tries INTEGER);
      CREATE TABLE IF NOT EXISTS sessions(peer TEXT PRIMARY KEY, digest TEXT, expires INTEGER);`);
  }
  static open() {
    const dir = new URL('../private/', import.meta.url);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    return new Pairing(fileURLToPath(new URL('mesh-access.sqlite', dir)));
  }
  transaction(work) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      this.db.exec('COMMIT');
      return result;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }
  generate(now = Date.now()) {
    const code = String(randomInt(100000000)).padStart(8, '0');
    this.db.prepare('INSERT OR REPLACE INTO pending VALUES(1,?,?,5)').run(digest(code), now + 120000);
    return code;
  }
  exchange(peer, code, now = Date.now()) {
    if (!peer) return null;
    return this.transaction(() => {
      const p = this.db.prepare('SELECT * FROM pending WHERE id=1').get();
      if (!p || now >= p.expires || p.tries <= 0) return null;
      if (typeof code !== 'string' || !/^\d{8}$/.test(code) || digest(code) !== p.code) {
        this.db.exec('UPDATE pending SET tries=tries-1 WHERE id=1');
        return null;
      }
      this.db.exec('DELETE FROM pending');
      const token = randomBytes(32).toString('hex');
      this.db.prepare('DELETE FROM sessions WHERE expires<=?').run(now);
      this.db
        .prepare('INSERT OR REPLACE INTO sessions VALUES(?,?,?)')
        .run(peer, digest(token), now + lifetime * 1000);
      return token;
    });
  }
  expires(peer, token, now = Date.now()) {
    if (!peer || !token) return 0;
    return (
      this.db
        .prepare('SELECT expires FROM sessions WHERE peer=? AND digest=? AND expires>?')
        .get(peer, digest(token), now)?.expires ?? 0
    );
  }
  logout(peer, token) {
    this.db.prepare('DELETE FROM sessions WHERE peer=? AND digest=?').run(peer, digest(token));
  }
  summary(now = Date.now()) {
    const { count, expires } = this.db
      .prepare('SELECT COUNT(*) AS count, MIN(expires) AS expires FROM sessions WHERE expires>?')
      .get(now);
    const pending = !!this.db.prepare('SELECT 1 FROM pending WHERE expires>? AND tries>0').get(now);
    return { count, expires, pending };
  }
  revoke() {
    this.transaction(() => this.db.exec('DELETE FROM sessions; DELETE FROM pending'));
  }
}

export function protect(current, port, pairing, handler) {
  return async (req, res) => {
    const h = req.headers;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    const json = (status, data) =>
      res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(data));
    const deny = () => json(403, { error: 'Meshnet access denied.' });
    const unauthorized = () => json(401, { error: 'Pair this browser on the PC.' });
    const identity = () => current()?.identities.get(req.socket.remoteAddress);
    const peer = identity();
    const origin = 'http://' + h.host;
    if (
      !peer ||
      !h.host?.endsWith(':' + port) ||
      !current().hosts.has(h.host.slice(0, -4) + '8472') ||
      (h.origin && h.origin !== origin)
    )
      return deny();
    const read = req.method === 'GET' || req.method === 'HEAD';
    if (read && req.url === '/') return res.writeHead(302, { Location: appPath }).end();
    if (!req.url.startsWith(appPath)) return deny();
    const path = req.url.slice(appPath.length);
    const asset = (file, type) =>
      res.writeHead(200, { 'Content-Type': type + '; charset=utf-8' }).end(files.get(file));
    if (read && path === 'session.js') return asset(path, 'text/javascript');
    if (read && path === 'pair.css') return asset(path, 'text/css');
    try {
      const token = sessionToken(h);
      if (path === 'session') {
        if (
          req.method !== 'POST' ||
          h.origin !== origin ||
          h['x-egress-lens'] !== '1' ||
          h['content-type'] !== 'application/json' ||
          (h['sec-fetch-site'] && h['sec-fetch-site'] !== 'same-origin')
        )
          return deny();
        let body = '';
        for await (const chunk of req) {
          body += chunk;
          if (body.length > 512) return deny();
        }
        if (peer !== identity()) return deny();
        let data;
        try {
          data = JSON.parse(body);
        } catch {
          return deny();
        }
        if (data?.action === 'login') {
          const next = pairing.exchange(peer, data.code);
          if (!next) return json(401, { error: 'Invalid or expired code. Request a new code on the PC.' });
          res.setHeader('Set-Cookie', cookie(next));
          return json(200, { ok: true });
        }
        const expires = pairing.expires(peer, token);
        if (!expires) return unauthorized();
        if (data?.action === 'logout') {
          pairing.logout(peer, token);
          res.setHeader('Set-Cookie', cookie(''));
          return json(200, { ok: true });
        }
        if (data?.action === 'status') return json(200, { expires });
        return deny();
      }
      const authorized = () => identity() === peer && pairing.expires(peer, token) > 0;
      if (!authorized()) return read && path === '' ? asset('pair.html', 'text/html') : unauthorized();
      req.url = '/' + path;
      return await handler(req, res, authorized);
    } catch {
      if (!res.headersSent) return json(503, { error: 'Pairing service unavailable.' });
      res.destroy();
    }
  };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const p = Pairing.open();
  if (process.argv[2] === 'revoke') p.revoke();
  else console.log('Egress Lens · single-use pairing code valid for two minutes · ' + p.generate());
  p.db.close();
}
