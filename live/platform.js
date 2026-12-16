import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { networkInterfaces } from 'node:os';
import { isIP } from 'node:net';
import { hostName, internal } from '../web/parse.js';

const exec = promisify(execFile);
const run = async (name, args) =>
  (await exec(name, args, { timeout: 8000, maxBuffer: 8 * 1024 * 1024, windowsHide: true })).stdout;
const ps = (code) => run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', code]);

// Only previously learned neighbours. No discovery packets or name lookups.
export function lanAddresses() {
  return Object.entries(networkInterfaces())
    .filter(
      ([dev]) =>
        !/^(lo$|br-|docker|veth|virbr|utun|tailscale|wg\d|nordlynx|tun\d|vmnet|vEthernet)/i.test(dev),
    )
    .flatMap(([, list]) =>
      list
        .filter((x) => !x.internal && x.family === 'IPv4' && internal(x.address))
        .map(({ address, netmask }) => ({ address, netmask })),
    );
}
const ipv4 = (s) => s.split('.').reduce((n, v) => (n << 8) | Number(v), 0);
export function neighbours(os, text, local) {
  const candidates =
    os === 'linux'
      ? JSON.parse(text)
          .filter((r) => r.lladdr && !r.state?.some((s) => ['FAILED', 'INCOMPLETE', 'NOARP'].includes(s)))
          .map((r) => r.dst)
      : os === 'darwin'
        ? text
            .split('\n')
            .filter((l) => !l.includes('incomplete'))
            .map((l) => l.match(/\(([\d.]+)\) at /)?.[1])
        : text.split(/\s+/);
  return [
    ...new Set(
      candidates.filter(
        (ip) =>
          isIP(ip) === 4 &&
          internal(ip) &&
          !local.some((r) => r.address === ip) &&
          local.some(({ address, netmask }) => {
            const mask = ipv4(netmask),
              host = ipv4(ip) & ~mask;
            return ((ipv4(address) ^ ipv4(ip)) & mask) === 0 && host !== 0 && host !== ~mask;
          }),
      ),
    ),
  ].sort((a, b) => ipv4(a) - ipv4(b));
}
export async function readNeighbours() {
  const os = process.platform;
  const text =
    os === 'linux'
      ? await run('ip', ['-j', '-4', 'neigh', 'show'])
      : os === 'darwin'
        ? await run('/usr/sbin/arp', ['-an'])
        : await ps(
            "Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.State -in 'Reachable','Stale','Delay','Probe','Permanent' } | Select-Object -ExpandProperty IPAddress",
          );
  return neighbours(os, text, lanAddresses());
}

function endpoint(s, sep) {
  const i = s.lastIndexOf(sep);
  return [s.slice(0, i), Number(s.slice(i + 1))];
}
export function sockets(os, text) {
  const results = new Map();
  for (const line of text.trim().split(/\r?\n/)) {
    const fields = line.trim().split(/\s+/);
    let remote,
      port,
      key,
      sent = null;
    if (os === 'linux') {
      if (fields.length < 4) continue;
      [remote, port] = endpoint(fields[3], ':');
      key = line.match(/\bsk:([a-f\d]+)/i)?.[1] || fields[2] + '-' + fields[3];
      const value = line.match(/\bbytes_sent:(\d+)/);
      sent = value
        ? Math.max(0, Number(value[1]) - Number(line.match(/\bbytes_retrans:(\d+)/)?.[1] || 0))
        : 0;
    } else if (os === 'darwin') {
      if (!fields[0].startsWith('tcp') || fields[5] !== 'ESTABLISHED') continue;
      [remote, port] = endpoint(fields[4], '.');
      key = fields[3] + '-' + fields[4];
    } else {
      if (fields.length !== 4) continue;
      remote = fields[2];
      port = Number(fields[3]);
      key = fields.join('-');
    }
    const host = hostName(remote);
    if (!host || !isIP(host.replace(/[\[\]]/g, '')) || internal(host)) continue;
    results.set(key, { host, sent, port });
  }
  return results;
}
export async function readSockets() {
  const os = process.platform;
  if (!['linux', 'darwin', 'win32'].includes(os)) throw Error('Unsupported OS');
  const data =
    os === 'linux'
      ? await run('ss', ['-HtinO', 'state', 'established'])
      : os === 'darwin'
        ? await run('/usr/sbin/netstat', ['-an', '-p', 'tcp'])
        : await ps(
            `Get-NetTCPConnection -ErrorAction Stop | Where-Object State -eq 'Established' | ForEach-Object { "$($_.LocalAddress) $($_.LocalPort) $($_.RemoteAddress) $($_.RemotePort)" }`,
          );
  return sockets(os, data);
}

// A long-lived socket is one connection. Never treat sampling ticks as beacons.
export class LocalTraffic {
  previous;
  samples = [];
  sample(current, now) {
    for (const [key, { sent, host, port }] of current) {
      const old = this.previous?.get(key);
      if (!this.previous) {
        if (sent === null) this.samples.push({ key, host, port, ts: now, bytes: null });
        continue;
      }
      if (sent === null) {
        if (!old) this.samples.push({ key, host, port, ts: now, bytes: null });
      } else {
        const delta = sent - (old?.sent ?? 0);
        if (delta > 0) this.samples.push({ key, host, port, ts: now, bytes: delta });
      }
    }
    this.previous = current;
  }
  flows(since) {
    this.samples = this.samples.filter((s) => s.ts >= since).slice(-50000);
    const grouped = new Map();
    for (const { key, host, port, ts, bytes } of this.samples) {
      if (!grouped.has(key))
        grouped.set(key, {
          device: 'This computer',
          host,
          port,
          proto: 'tcp',
          ts,
          bytes,
          hints: [],
          tag: '',
        });
      else grouped.get(key).bytes += bytes;
    }
    return [...grouped.values()];
  }
}

// Fixed command names, separate arguments and no packet content in notifications.
export async function notify(count) {
  const title = 'Egress Lens';
  const body =
    count + ' new network ' + (count === 1 ? 'warning' : 'warnings') + '. Review the local dashboard.';
  if (process.platform === 'linux') return run('notify-send', ['-a', title, '-u', 'normal', title, body]);
  if (process.platform === 'darwin')
    return run('/usr/bin/osascript', ['-e', 'display notification "' + body + '" with title "Egress Lens"']);
  return ps(
    "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[Drawing.SystemIcons]::Warning; $n.Visible=$true; $n.ShowBalloonTip(6000,'Egress Lens','" +
      body +
      "',[Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Seconds 6; $n.Dispose()",
  );
}
