import { isIPv4 } from 'node:net';
import { createSocket } from 'node:dgram';
import { readFile, stat } from 'node:fs/promises';
import { parse, internal } from '../web/parse.js';

const privateIp = (ip) => isIPv4(ip) && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
export function netflow5(buf, now) {
  if (buf.length < 24 || buf.readUInt16BE(0) !== 5) return null;
  const n = buf.readUInt16BE(2);
  if (!n || n > 30 || buf.length !== 24 + n * 48) return null;
  const uptime = buf.readUInt32BE(4);
  const rows = [];
  for (let offset = 24; offset < buf.length; offset += 48) {
    const device = buf.subarray(offset, offset + 4).join('.');
    const host = buf.subarray(offset + 4, offset + 8).join('.');
    const bytes = buf.readUInt32BE(offset + 20);
    const age = (uptime - buf.readUInt32BE(offset + 28)) >>> 0;
    if (!privateIp(device) || internal(host) || !bytes || age > 900000) continue;
    const port = buf.readUInt16BE(offset + 34);
    const proto = { 6: 'tcp', 17: 'udp' }[buf[offset + 38]];
    rows.push({
      device,
      host,
      bytes,
      ts: now - age,
      tag: '',
      hints: [],
      ...(port && proto ? { port, proto } : {}),
    });
  }
  return rows;
}
export class Gateway {
  rows = [];
  last = 0;
  status = 'No router feed';
  seen = new Map();
  start(config) {
    if (!config) return;
    const { bind, exporter, port = 2055 } = config;
    if (!privateIp(bind) || !privateIp(exporter) || !Number.isInteger(port) || port < 1024 || port > 65535)
      throw Error('Set private LAN IPv4 bind and exporter addresses and a valid non-privileged port.');
    this.status = 'Waiting for NetFlow v5';
    const socket = createSocket('udp4');
    socket.on('error', () => {
      this.status = 'NetFlow listener error';
      socket.close();
    });
    socket.on('message', (data, peer) => {
      if (peer.address !== exporter) return;
      const now = Date.now(),
        rows = netflow5(data, now);
      if (!rows) return;
      const key = data.subarray(4, 24).toString('hex');
      if (this.seen.has(key)) return;
      this.seen.set(key, now);
      if (this.seen.size > 4096) this.seen.delete(this.seen.keys().next().value);
      this.last = now;
      this.status = 'NetFlow v5';
      this.rows.push(...rows);
      if (this.rows.length > 22000) this.rows = this.rows.slice(-20000);
    });
    socket.bind(port, bind);
  }
  snapshot(now) {
    this.rows = this.rows.filter((r) => r.ts >= now - 900000);
    return { flows: this.rows, status: this.status, last: this.last };
  }
}

export class LogFeed {
  constructor(paths) {
    this.paths = paths;
    this.flows = [];
    this.status = 'Waiting for sensor logs';
    this.last = 0;
  }
  async snapshot(now) {
    try {
      const files = await Promise.all(this.paths.map((p) => stat(p)));
      if (files.some((f) => !f.isFile()) || files.reduce((n, f) => n + f.size, 0) > 33554432) throw Error();
      const stamp = files.map((f) => [f.ino, f.size, f.mtimeMs].join(':')).join(',');
      if (stamp !== this.stamp) {
        const result = parse(await Promise.all(this.paths.map((p) => readFile(p, 'utf8'))));
        this.flows = result.flows.filter((f) => f.ts <= now + 30000);
        this.last = this.flows.reduce((t, f) => Math.max(t, f.ts), 0);
        this.status = result.stats.invalid
          ? 'Sensor logs · invalid rows skipped'
          : this.last
            ? 'Sensor logs'
            : 'Waiting for valid flows';
        this.stamp = stamp;
      }
    } catch {
      this.stamp = null;
      this.status = 'Sensor files unreadable or over 32 MiB';
    }
    this.flows = this.flows.filter((r) => r.ts >= now - 900000);
    return { flows: this.flows, status: this.status, last: this.last };
  }
}
