import { execFile, spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { createInterface } from 'node:readline';
import { promisify } from 'node:util';
import { internal } from '../web/parse.js';

const run = promisify(execFile);
const helper = readFileSync(new URL('./gateway.py', import.meta.url), 'utf8');

async function inspect() {
  const { stdout } = await run('/usr/bin/python3', ['-IS', '-c', helper, 'inspect'], { timeout: 8000 });
  return JSON.parse(stdout);
}

function launch(key) {
  // The browser cannot supply a command, path, interface or address. The system
  // manager prompts on the desktop. The unit inherits the monitor's lifetime via stdin.
  return spawn('/usr/bin/systemd-run', [
    '--system',
    '--quiet',
    '--wait',
    '--pipe',
    '--collect',
    '--expand-environment=no',
    '--unit=egress-lens-gateway',
    '--description=Egress Lens Wi-Fi gateway',
    '--property=NoNewPrivileges=yes',
    '--property=ProtectHome=yes',
    '--property=ProtectSystem=strict',
    '--property=PrivateTmp=yes',
    '--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW',
    '--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6',
    '--',
    '/usr/bin/python3',
    '-ISu',
    '-c',
    helper,
    'share',
    key,
  ]);
}

export class Sharing {
  constructor(check = inspect, start = launch) {
    this.check = check;
    this.start = start;
    this.phase = 'off';
    this.flows = [];
    this.last = null;
    this.error = '';
  }

  async status() {
    if (this.phase === 'off' && (!this.checked || Date.now() - this.checked > 10000)) {
      this.checking ??= this.check()
        .catch(() => ({ error: 'Wi-Fi gateway checks unavailable. Check NetworkManager and Python 3.' }))
        .then((info) => {
          this.checked = Date.now();
          this.checking = null;
          this.info = info;
        });
      await this.checking;
    }
    return { ...this.info, phase: this.phase, message: this.error };
  }

  async change(request) {
    if (request?.action === 'disable') {
      if (this.child) {
        this.phase = 'stopping';
        this.child.stdin.end();
      }
      return this.status();
    }
    const state = await this.status();
    if (this.phase !== 'off' || !state.key || request?.key !== state.key)
      throw Error('Gateway status changed. Refresh and try again.');
    this.phase = 'starting';
    this.error = '';
    this.last = null;
    this.flows = [];
    const child = (this.child = this.start(state.key));
    child.stdin.on('error', () => {}); // Authentication can be cancelled while stopping.
    child.stderr.resume();
    let stopped = false;
    const lines = createInterface({ input: child.stdout });
    lines.on('line', (line) => {
      try {
        const event = JSON.parse(line);
        if (event.error) this.error = event.error;
        else if (event.stopped) stopped = true;
        else if (this.phase !== 'stopping' && Array.isArray(event.changes)) {
          this.phase = 'on';
          this.last = Date.now();
          for (const [device, host, bytes, type] of event.changes) {
            if (isIPv4(device) && isIPv4(host) && !internal(host) && Number.isSafeInteger(bytes) && bytes > 0)
              this.flows.push({
                device,
                host,
                bytes,
                ts: this.last,
                tag: '',
                hints: [],
                ...(type === 'mail'
                  ? { port: 25, proto: 'tcp' }
                  : type === 'outbound'
                    ? { mailChecked: true }
                    : {}),
              });
          }
          this.flows = this.flows.slice(-20000);
        }
      } catch {
        this.error = 'Invalid gateway data. Stopping sharing.';
        child.stdin.end();
      }
    });
    child.on('error', () => {
      this.error = 'Unable to start the gateway service.';
    });
    child.on('close', () => {
      if (!stopped && !this.error)
        this.error =
          this.phase === 'starting'
            ? 'Gateway did not start. Approve the administrator prompt on this PC.'
            : 'Gateway service interrupted. Check network settings before reconnecting.';
      this.child = null;
      this.phase = 'off';
      this.checked = 0;
    });
    return this.status();
  }

  snapshot(now) {
    this.flows = this.flows.filter((flow) => now - flow.ts < 900000);
    return {
      flows: this.flows,
      last: this.phase === 'on' ? this.last : null,
      status: this.phase === 'on' ? 'Wi-Fi gateway' : 'No router feed',
    };
  }
}
