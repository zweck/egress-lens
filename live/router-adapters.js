// Router feed adapters: OpenWrt (SSH + softflowd) and OPNsense (REST API).
// Node-only, zero dependencies. Pure planners + apply functions.
// Secrets are read only from environment variables and are never printed,
// stored or logged. Callers must pass --confirm before any apply runs.
import { spawn as nodeSpawn } from 'node:child_process';
import { mkdir, writeFile, chmod } from 'node:fs/promises';
import { createSocket } from 'node:dgram';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateGateway, collectorAddress } from './router.js';
import { netflow5 } from './feed.js';

const USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/i;
const IFACE_RE = /^[a-z0-9._-]{1,32}$/i;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_NETFLOW_PORT = 2055;

export const OPNSENSE_KEY_ENV = 'OPNSENSE_API_KEY';
export const OPNSENSE_SECRET_ENV = 'OPNSENSE_API_SECRET';

function intIn(value, lo, hi, fallback) {
  const n = value === undefined || value === null || value === '' ? fallback : Number(value);
  return Number.isInteger(n) && n >= lo && n <= hi ? n : null;
}

function toList(value) {
  if (value === undefined || value === null) return [];
  const raw = Array.isArray(value) ? value : String(value).split(',');
  const out = [];
  for (const item of raw) {
    const s = String(item ?? '').trim();
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}

function truncate(text, max = 400) {
  const s = String(text ?? '');
  return s.length > max ? s.slice(0, max) + '…' : s;
}

function tail(text, max = 500) {
  const s = String(text ?? '');
  return s.length > max ? '…' + s.slice(-max) : s;
}

// ---------------------------------------------------------------------------
// OpenWrt (SSH + softflowd)
// ---------------------------------------------------------------------------

export function buildOpenWrtScript({ collector, interface: iface = 'br-lan', port = DEFAULT_NETFLOW_PORT } = {}) {
  const col = validateGateway(String(collector ?? ''));
  if (!col) throw Error('Collector must be a private LAN IPv4 address (not loopback).');
  if (!IFACE_RE.test(String(iface ?? ''))) throw Error('Invalid interface name.');
  const p = intIn(port, 1, 65535, DEFAULT_NETFLOW_PORT);
  if (!p) throw Error('Invalid NetFlow port (1-65535).');
  return [
    '#!/bin/sh',
    'set -e',
    'ts=$(date +%Y%m%d%H%M%S)',
    'BAK="/etc/config/softflowd.egress-bak.$ts"',
    'if [ -f /etc/config/softflowd ]; then',
    '  cp -a /etc/config/softflowd "$BAK"',
    'fi',
    'if ! command -v softflowd >/dev/null 2>&1; then',
    '  opkg update >/dev/null 2>&1 || true',
    '  opkg install softflowd || true',
    'fi',
    'if ! command -v softflowd >/dev/null 2>&1; then',
    '  echo "Egress Lens: softflowd package is not installed" >&2',
    '  exit 1',
    'fi',
    "cat > /etc/config/softflowd <<'EGRESS_SOFTFLOWD'",
    'config softflowd',
    "\toption enabled '1'",
    `\toption interface '${iface}'`,
    `\toption host_port '${col}:${p}'`,
    "\toption export_version '5'",
    "\toption max_flows '8192'",
    "\toption tracking_level 'full'",
    'EGRESS_SOFTFLOWD',
    '/etc/init.d/softflowd enable',
    '/etc/init.d/softflowd restart',
    `echo "Egress Lens: softflowd enabled, exporting NetFlow v5 to ${col}:${p}"`,
    `echo "Egress Lens rollback: if [ -f $BAK ]; then cp -a $BAK /etc/config/softflowd; else rm -f /etc/config/softflowd; fi; /etc/init.d/softflowd restart"`,
    '',
  ].join('\n');
}

function openWrtArgs(plan) {
  return [
    '-o',
    'BatchMode=yes',
    '-o',
    'ConnectTimeout=8',
    '-o',
    'StrictHostKeyChecking=accept-new',
    '-p',
    String(plan.sshPort),
    `${plan.user}@${plan.host}`,
    'sh -s',
  ];
}

export function planOpenWrt(options = {}) {
  const host = validateGateway(String(options.host ?? ''));
  if (!host) throw Error('Host must be a private LAN IPv4 address (not loopback).');
  const user = String(options.user ?? '');
  if (!USER_RE.test(user)) throw Error('Invalid SSH user name.');
  const iface = options.interface ?? 'br-lan';
  if (!IFACE_RE.test(String(iface))) throw Error('Invalid interface name.');
  const sshPort = intIn(options.sshPort, 1, 65535, 22);
  if (!sshPort) throw Error('Invalid SSH port (1-65535).');
  const port = intIn(options.port, 1, 65535, DEFAULT_NETFLOW_PORT);
  if (!port) throw Error('Invalid NetFlow port (1-65535).');
  const collectorRaw = options.collector ?? collectorAddress(host);
  if (!collectorRaw) throw Error('Could not determine collector address; pass --collector=<ip>.');
  const collector = validateGateway(String(collectorRaw));
  if (!collector) throw Error('Collector must be a private LAN IPv4 address (not loopback).');
  const script = buildOpenWrtScript({ collector, interface: iface, port });
  const args = openWrtArgs({ host, user, sshPort });
  return {
    adapter: 'openwrt',
    host,
    user,
    sshPort,
    collector,
    port,
    interface: iface,
    script,
    commandSummary: `ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new -p ${sshPort} ${user}@${host} 'sh -s' < softflowd-setup.sh`,
    rollback:
      `On the router: if [ -f /etc/config/softflowd.egress-bak.<ts> ]; then ` +
      `cp -a /etc/config/softflowd.egress-bak.<ts> /etc/config/softflowd; ` +
      `else rm -f /etc/config/softflowd; fi; /etc/init.d/softflowd restart ` +
      `(the script prints the exact backup path).`,
  };
}

function runSpawn(spawnFn, cmd, args, stdinText, { timeoutMs }) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawnFn(cmd, args, { shell: false, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    } catch (e) {
      resolve({ code: null, error: e, stdoutTail: '', stderrTail: '' });
      return;
    }
    let stdout = '';
    let stderr = '';
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const timer = setTimeout(() => {
      try {
        child.kill?.('SIGKILL');
      } catch {}
      finish({
        code: null,
        error: Error(`SSH timed out after ${Math.round(timeoutMs / 1000)} s`),
        stdoutTail: tail(stdout),
        stderrTail: tail(stderr),
      });
    }, timeoutMs);
    child.on?.('error', (e) => finish({ code: null, error: e, stdoutTail: tail(stdout), stderrTail: tail(stderr) }));
    child.stdout?.on?.('data', (d) => {
      stdout += d.toString();
    });
    child.stderr?.on?.('data', (d) => {
      stderr += d.toString();
    });
    child.on?.('close', (code) => finish({ code, stdoutTail: tail(stdout), stderrTail: tail(stderr) }));
    try {
      child.stdin?.on?.('error', () => {});
      child.stdin?.end?.(stdinText);
    } catch {}
  });
}

export function verifyNetflowArrival({ port = DEFAULT_NETFLOW_PORT, from, timeoutMs = 10000, bind = '0.0.0.0' } = {}) {
  return new Promise((resolve) => {
    let sock;
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        sock?.close();
      } catch {}
      resolve(value);
    };
    const timer = setTimeout(() => finish({ verified: false }), timeoutMs);
    try {
      sock = createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', (e) => {
        if (e?.code === 'EADDRINUSE')
          finish({ verified: null, note: `UDP port ${port} is already in use; NetFlow arrival could not be verified.` });
        else finish({ verified: null, note: 'UDP verification listener error: ' + (e?.code || 'error') });
      });
      sock.on('message', (buf, peer) => {
        if (from && peer?.address !== from) return;
        if (!netflow5(buf, Date.now())) return;
        finish({ verified: true });
      });
      sock.bind(port, bind);
    } catch {
      finish({ verified: null, note: 'UDP verification listener unavailable.' });
    }
  });
}

export async function applyOpenWrt(plan, { sshBin = 'ssh', spawn = nodeSpawn, verifyMs = 10000 } = {}) {
  if (!plan || plan.adapter !== 'openwrt' || typeof plan.script !== 'string') throw Error('Invalid OpenWrt plan.');
  const args = openWrtArgs(plan);
  const outcome = await runSpawn(spawn, sshBin, args, plan.script, { timeoutMs: 30000 });
  if (outcome.error || outcome.code !== 0) {
    const detail = outcome.error
      ? outcome.error.message || String(outcome.error)
      : `SSH command exited with code ${outcome.code}${outcome.stderrTail ? ': ' + outcome.stderrTail : ''}`;
    return {
      ok: false,
      error: detail,
      stderrTail: outcome.stderrTail,
      stdoutTail: outcome.stdoutTail,
      rollback: plan.rollback,
    };
  }
  let verified = null;
  let note;
  if (verifyMs > 0) {
    const v = await verifyNetflowArrival({ port: plan.port, from: plan.host, timeoutMs: verifyMs });
    verified = v.verified;
    note = v.note;
  } else {
    note = 'NetFlow arrival verification skipped.';
  }
  return {
    ok: true,
    verified,
    ...(note ? { note } : {}),
    rollback: plan.rollback,
    stdoutTail: outcome.stdoutTail,
  };
}

// ---------------------------------------------------------------------------
// OPNsense (REST API)
// ---------------------------------------------------------------------------

export function opnsenseAuth(env = process.env) {
  const key = env?.[OPNSENSE_KEY_ENV];
  const secret = env?.[OPNSENSE_SECRET_ENV];
  if (!key || !secret)
    throw Error(
      `Set ${OPNSENSE_KEY_ENV} (API key as username) and ${OPNSENSE_SECRET_ENV} (API secret as password) environment variables.`,
    );
  return { key: String(key), secret: String(secret) };
}

function redact(text, auth) {
  let s = String(text ?? '');
  for (const secret of [auth?.secret, auth?.key]) {
    if (secret && secret.length >= 3) s = s.split(secret).join('***');
  }
  return s;
}

function parseNetflowModel(raw) {
  const nf = raw?.netflow;
  if (!nf || typeof nf !== 'object') throw Error('Unexpected OPNsense getconfig response (missing netflow model).');
  const cap = nf.capture && typeof nf.capture === 'object' ? nf.capture : {};
  const collect = nf.collect && typeof nf.collect === 'object' ? nf.collect : {};
  const asInt = (v, d) => {
    const n = Number(v);
    return Number.isInteger(n) ? n : d;
  };
  return {
    capture: {
      interfaces: toList(cap.interfaces),
      egress_only: toList(cap.egress_only),
      version: String(cap.version ?? 'v9'),
      targets: toList(cap.targets),
    },
    collect: { enable: String(collect.enable ?? '0') },
    activeTimeout: asInt(nf.activeTimeout, 1800),
    inactiveTimeout: asInt(nf.inactiveTimeout, 15),
  };
}

export function parseOpnsenseConfig(raw) {
  return parseNetflowModel(raw);
}

export function encodeNetflowForm(model) {
  const pairs = [];
  const add = (k, v) => pairs.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v)));
  add('netflow[capture][version]', model.capture.version);
  if (model.capture.targets.length) for (const t of model.capture.targets) add('netflow[capture][targets][]', t);
  else add('netflow[capture][targets]', '');
  if (model.capture.interfaces.length)
    for (const i of model.capture.interfaces) add('netflow[capture][interfaces][]', i);
  else add('netflow[capture][interfaces]', '');
  if (model.capture.egress_only.length)
    for (const i of model.capture.egress_only) add('netflow[capture][egress_only][]', i);
  else add('netflow[capture][egress_only]', '');
  add('netflow[collect][enable]', model.collect.enable);
  add('netflow[activeTimeout]', model.activeTimeout);
  add('netflow[inactiveTimeout]', model.inactiveTimeout);
  return pairs.join('&');
}

async function apiRequest(fetchImpl, base, auth, method, path, { body, contentType } = {}) {
  const headers = {
    Authorization: 'Basic ' + Buffer.from(`${auth.key}:${auth.secret}`).toString('base64'),
    Accept: 'application/json',
  };
  if (contentType) headers['Content-Type'] = contentType;
  let res;
  try {
    res = await fetchImpl(base + path, {
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
      signal: AbortSignal.timeout(15000),
    });
  } catch (e) {
    throw Error(`OPNsense request failed (${method} ${path}): ${truncate(redact(e?.message || e, auth), 200)}`);
  }
  let text = '';
  try {
    text = await res.text();
  } catch {}
  if (!res.ok)
    throw Error(`OPNsense ${method} ${path} failed: HTTP ${res.status} ${truncate(redact(text, auth), 300)}`.trim());
  let json;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    throw Error(`OPNsense ${method} ${path} returned non-JSON: ${truncate(redact(text, auth), 200)}`);
  }
  return json;
}

function discoverInterfaces(raw) {
  const list = Array.isArray(raw)
    ? raw
    : Array.isArray(raw?.rows)
      ? raw.rows
      : Array.isArray(raw?.interfaces)
        ? raw.interfaces
        : Array.isArray(raw?.data)
          ? raw.data
          : [];
  const out = [];
  for (const item of list) {
    const id =
      typeof item === 'string'
        ? item
        : item?.identifier ?? item?.value ?? item?.id ?? item?.name ?? item?.if ?? undefined;
    if (typeof id !== 'string') continue;
    const s = id.trim();
    if (!IFACE_RE.test(s) || s === 'lo' || out.includes(s)) continue;
    out.push(s);
  }
  return out;
}

export async function planOpnsense(options = {}, fetchImpl = globalThis.fetch) {
  const hostRaw = String(options.host ?? '');
  const scheme = options.scheme ?? 'https';
  if (!['http', 'https'].includes(scheme)) throw Error('Scheme must be http or https.');
  const apiPort = intIn(options.port, 1, 65535, 443);
  if (!apiPort) throw Error('Invalid API port (1-65535).');
  let host = hostRaw;
  let base;
  if (options.baseUrl) {
    let url;
    try {
      url = new URL(String(options.baseUrl));
    } catch {
      throw Error('Invalid baseUrl.');
    }
    if (!['http:', 'https:'].includes(url.protocol)) throw Error('Invalid baseUrl scheme.');
    base = String(options.baseUrl).replace(/\/+$/, '');
    host = hostRaw || url.hostname;
  } else {
    const valid = validateGateway(hostRaw);
    if (!valid) throw Error('Host must be a private LAN IPv4 address (not loopback).');
    host = valid;
    base = `${scheme}://${host}:${apiPort}`;
  }
  const ctxHost = validateGateway(hostRaw) || hostRaw;
  const netflowPort = intIn(options.netflowPort, 1, 65535, DEFAULT_NETFLOW_PORT);
  if (!netflowPort) throw Error('Invalid NetFlow port (1-65535).');
  const collectorRaw = options.collector ?? (validateGateway(hostRaw) ? collectorAddress(hostRaw) : null);
  if (!collectorRaw) throw Error('Could not determine collector address; pass --collector=<ip>.');
  const collector = validateGateway(String(collectorRaw));
  if (!collector) throw Error('Collector must be a private LAN IPv4 address (not loopback).');

  let suppliedInterfaces = null;
  if (options.interfaces !== undefined && options.interfaces !== null && options.interfaces !== '') {
    suppliedInterfaces = toList(options.interfaces);
    for (const i of suppliedInterfaces) if (!IFACE_RE.test(i)) throw Error('Invalid interface name: ' + truncate(i, 40));
    if (!suppliedInterfaces.length) suppliedInterfaces = null;
  }
  if (options.verify !== undefined && options.verify !== false && typeof options.verify !== 'object')
    throw Error('verify option must be false or an object.');
  const auth = opnsenseAuth(options.env ?? process.env);

  const rawConfig = await apiRequest(fetchImpl, base, auth, 'GET', '/api/diagnostics/netflow/getconfig');
  const model = parseNetflowModel(rawConfig);
  const current = {
    capture: {
      interfaces: [...model.capture.interfaces],
      egress_only: [...model.capture.egress_only],
      version: model.capture.version,
      targets: [...model.capture.targets],
    },
    collect: { enable: model.collect.enable },
    activeTimeout: model.activeTimeout,
    inactiveTimeout: model.inactiveTimeout,
  };

  let interfaces = suppliedInterfaces;
  if (!interfaces?.length && model.capture.interfaces.length) interfaces = [...model.capture.interfaces];
  if (!interfaces?.length) {
    const exported = await apiRequest(fetchImpl, base, auth, 'GET', '/api/interfaces/overview/export');
    interfaces = discoverInterfaces(exported);
    if (!interfaces.length) throw Error('No NetFlow interfaces configured; pass --interfaces=lan,wan.');
  }

  const target = `${collector}:${netflowPort}`;
  const targetsAfter = model.capture.targets.includes(target)
    ? [...model.capture.targets]
    : [...model.capture.targets, target];
  const nextModel = {
    capture: {
      interfaces: [...interfaces],
      egress_only: [...model.capture.egress_only],
      version: 'v5',
      targets: targetsAfter,
    },
    collect: { enable: model.collect.enable },
    activeTimeout: model.activeTimeout,
    inactiveTimeout: model.inactiveTimeout,
  };
  const changes = {
    version: 'v5',
    targetsBefore: [...model.capture.targets],
    targetsAfter: [...targetsAfter],
    interfaces: [...interfaces],
  };

  if (!options.apply) {
    return { adapter: 'opnsense', host: ctxHost, changes, current, apply: false };
  }
  if (options.confirm !== true) throw Error('Refusing to apply without confirm (--apply --confirm).');

  const backupDir = options.backupDir ? String(options.backupDir) : join(ROOT, 'private');
  const backupHost = /^[0-9.]+$/.test(host) ? host : host.replace(/[^a-z0-9.-]/gi, '_');
  await mkdir(backupDir, { recursive: true, mode: 0o700 });
  try {
    await chmod(backupDir, 0o700);
  } catch {}
  const backupPath = join(backupDir, `router-backup-opnsense-${backupHost}.json`);
  await writeFile(backupPath, JSON.stringify(current, null, 2) + '\n', { mode: 0o600 });
  try {
    await chmod(backupPath, 0o600);
  } catch {}

  const saveRes = await apiRequest(fetchImpl, base, auth, 'POST', '/api/diagnostics/netflow/setconfig', {
    body: encodeNetflowForm(nextModel),
    contentType: 'application/x-www-form-urlencoded',
  });
  const validations = saveRes?.validations;
  if (validations && typeof validations === 'object' && Object.keys(validations).length)
    throw Error('OPNsense setconfig validation failed: ' + Object.keys(validations).join(', '));
  if (saveRes?.result !== 'saved')
    throw Error('OPNsense setconfig failed: ' + truncate(JSON.stringify(saveRes), 200));

  const reconfRes = await apiRequest(fetchImpl, base, auth, 'POST', '/api/diagnostics/netflow/reconfigure', {
    body: '',
  });
  if (reconfRes?.status !== 'ok')
    throw Error('OPNsense reconfigure failed: ' + truncate(JSON.stringify(reconfRes), 200));

  let verified = null;
  let note;
  const verifyMs = options.verify && typeof options.verify === 'object' ? options.verify.timeoutMs : options.verify === false ? 0 : 10000;
  if (verifyMs > 0) {
    const v = await verifyNetflowArrival({ port: netflowPort, from: host, timeoutMs: verifyMs });
    verified = v.verified;
    note = v.note;
  } else {
    note = 'NetFlow arrival verification skipped.';
  }
  return {
    ok: true,
    adapter: 'opnsense',
    host: ctxHost,
    changes,
    backupPath,
    verified,
    ...(note ? { note } : {}),
    rollbackHint:
      `Restore the previous NetFlow model from ${backupPath}: POST it to /api/diagnostics/netflow/setconfig ` +
      `(netflow fields, application/x-www-form-urlencoded), then POST /api/diagnostics/netflow/reconfigure.`,
  };
}
