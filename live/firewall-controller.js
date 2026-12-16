import { spawn } from 'node:child_process';
import { readFileSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { compile, deviceAllowed, makeRule, RuleError } from './firewall-rules.js';

const source = ['gateway', 'firewall']
  .map((name) => readFileSync(new URL(name + '.py', import.meta.url), 'utf8'))
  .join('\n');
function launch(key, dns) {
  return spawn('/usr/bin/systemd-run', [
    '--system',
    '--quiet',
    '--wait',
    '--pipe',
    '--collect',
    '--expand-environment=no',
    '--unit=egress-lens-firewall-worker',
    '--description=Egress Lens gateway firewall',
    '--property=NoNewPrivileges=yes',
    '--property=ProtectHome=yes',
    '--property=ProtectSystem=strict',
    '--property=PrivateTmp=yes',
    '--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE',
    '--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6',
    '--',
    '/usr/bin/python3',
    '-ISu',
    '-c',
    source,
    'filter',
    key,
    dns ? 'dns' : 'off',
  ]);
}

async function monitor(path) {
  const response = await fetch('http://127.0.0.1:8472/' + path, {
    headers: { 'X-Egress-Lens': '1', 'Sec-Fetch-Site': 'same-origin' },
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw Error('Monitor unavailable');
  return response.json();
}
export class Firewall {
  constructor(file = fileURLToPath(new URL('../private/firewall.json', import.meta.url)), start = launch) {
    this.file = file;
    this.start = start;
    this.rules = [];
    try {
      this.rules = JSON.parse(readFileSync(file, 'utf8'));
      if (!Array.isArray(this.rules)) throw Error('Invalid firewall settings');
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
    }
    this.phase = 'off';
    this.message = '';
    this.events = [];
    this.devices = [];
    this.version = 0;
    this.config = '';
    this.profile = '';
  }
  async refresh() {
    if (this.checking) return this.checking;
    this.checking = monitor('gateway')
      .catch(() => ({ phase: 'unavailable' }))
      .then((info) => {
        this.checking = null;
        if (info.key !== this.info?.key) {
          this.profile = randomUUID();
          this.devices = [];
          this.events = [];
        }
        this.info = info;
        if (this.child && (this.key !== info.key || info.phase !== 'on')) this.stop();
        if (info.key && (!this.updated || Date.now() - this.updated > 15000)) {
          this.updated = Date.now();
          monitor('live')
            .then(({ covered, neighbours }) => {
              if (this.info.key === info.key)
                this.devices = [...new Set([...covered, ...neighbours])].filter((d) =>
                  deviceAllowed(d, info),
                );
            })
            .catch(() => {});
        }
      });
    return this.checking;
  }
  save(rules) {
    const temp = this.file + '.' + randomUUID();
    mkdirSync(dirname(this.file), { mode: 0o700, recursive: true });
    writeFileSync(temp, JSON.stringify(rules) + '\n', { flag: 'wx', mode: 0o600 });
    renameSync(temp, this.file);
    this.rules = rules;
  }
  maintain() {
    const now = Date.now();
    const rules = this.rules.filter((r) => !r.expires || r.expires > now);
    if (rules.length !== this.rules.length) this.save(rules);
    if (
      this.child &&
      this.phase !== 'stopping' &&
      (this.lastCheck + 60000 < now || rules.length !== this.sentCount)
    ) {
      this.send(compile(rules, this.info));
    }
  }
  send(rules) {
    this.lastCheck = Date.now();
    this.sentCount = this.rules.length;
    const config = JSON.stringify(rules);
    if (config === this.config) return;
    this.config = config;
    if (this.phase !== 'starting') this.phase = 'syncing';
    this.child.stdin.write(JSON.stringify({ version: ++this.version, rules }) + '\n');
  }
  enable(dns) {
    if (this.child || this.info?.phase !== 'on' || !this.info.key)
      throw new RuleError('Start the Wi-Fi gateway on the PC first.');
    const rules = compile(this.rules, this.info);
    this.key = this.info.key;
    this.message = '';
    this.phase = 'starting';
    this.config = '';
    const child = (this.child = this.start(this.key, dns));
    child.stderr.resume();
    child.stdin.on('error', () => {});
    child.on('error', () => {
      this.message = 'Unable to launch the firewall worker.';
    });
    let stopped = false;
    createInterface({ input: child.stdout }).on('line', (line) => {
      try {
        const event = JSON.parse(line);
        if (event.error) {
          this.message = event.error;
          return;
        }
        if (event.stopped) {
          stopped = true;
          return;
        }
        if (this.phase === 'stopping') return;
        const at = Date.now();
        const entries = event.events.map(([kind, device, target, count]) => ({
          kind,
          device,
          target,
          count,
          at,
        }));
        this.events = entries.concat(this.events).slice(0, 200);
        if (event.version === this.version) {
          this.phase = 'on';
          this.dns = event.dns;
          this.last = at;
        }
      } catch {
        this.message = 'Invalid response from firewall worker.';
        this.stop();
      }
    });
    child.on('close', () => {
      if (!stopped && !this.message)
        this.message =
          this.phase === 'starting'
            ? 'Firewall did not start. Approve the administrator prompt on the PC.'
            : 'Firewall interrupted. Check the gateway and restore client DNS if needed.';
      this.phase = 'off';
      this.dns = false;
      this.child = null;
    });
    this.send(rules);
  }
  stop() {
    if (this.child && this.phase !== 'stopping') {
      this.phase = 'stopping';
      this.child.stdin.end();
    }
  }
  change(body, local) {
    const { action } = body;
    if (local && action === 'stop') return this.stop();
    if (action === 'remove') {
      const rules = this.rules.filter((r) => r.id !== body.id);
      if (rules.length === this.rules.length) throw new RuleError('Rule no longer exists.');
      this.save(rules);
      // Removing a rule must still work if the ASN directory has gone offline.
      if (this.child && this.phase !== 'stopping') {
        const kept = JSON.parse(this.config).filter((item) =>
          rules.some(
            (r) =>
              r.profile === this.key &&
              r.device === item.device &&
              r.kind === item.kind &&
              r.target === item.target,
          ),
        );
        this.send(kept);
      }
      return;
    }
    if (!this.profile || body.profile !== this.profile || !this.info?.key)
      throw new RuleError('Network changed. Refresh the page.');
    if (local && action === 'start') return this.enable(body.dns === true);
    if (action !== 'add') throw new RuleError('This action requires the local console.');
    const rule = makeRule(body, this.info);
    if (
      this.rules.some(
        (r) =>
          r.profile === rule.profile &&
          r.kind === rule.kind &&
          r.device === rule.device &&
          r.target === rule.target,
      )
    )
      throw new RuleError('This rule already exists.');
    const next = [rule, ...this.rules];
    const config = compile(next, this.info);
    this.save(next);
    if (this.child && this.phase !== 'stopping') this.send(config);
  }
  state() {
    const { phase: gateway, address, network, key } = this.info || {};
    const phase = this.phase === 'on' && Date.now() - this.last > 10000 ? 'unconfirmed' : this.phase;
    const dns = phase === 'on' && this.dns;
    const rules = this.rules.map(({ profile, ...r }) => ({
      ...r,
      current: profile === key,
      active:
        profile === key &&
        phase === 'on' &&
        (r.kind !== 'domain' || dns) &&
        (!r.expires || r.expires > Date.now()),
    }));
    return {
      phase,
      dns,
      gateway,
      address,
      network,
      profile: this.profile,
      message: this.message,
      rules,
      events: this.events,
      devices: this.devices,
    };
  }
}
