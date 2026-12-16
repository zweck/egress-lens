import { isIPv4 } from 'node:net';
import { domainToASCII } from 'node:url';
import { randomUUID } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { readFileSync, statSync } from 'node:fs';
import { basicAddress } from '../web/reputation.js';

export class RuleError extends Error {}
const number = (ip) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
export function deviceAllowed(device, info) {
  if (!isIPv4(device) || !info?.network || [info.address, info.router].includes(device)) return false;
  const [ip, bits] = info.network.split('/');
  const offset = number(device) - number(ip);
  return offset > 0 && offset < 2 ** (32 - Number(bits)) - 1;
}

export function normalize(kind, value) {
  if (typeof value !== 'string') throw new RuleError('Enter a destination.');
  const target = value.trim();
  if (kind === 'ip' && isIPv4(target) && !basicAddress(target)?.special) return target;
  if (kind === 'asn' && /^(AS)?[1-9]\d{0,9}$/i.test(target)) {
    const n = Number(target.replace(/^AS/i, ''));
    if (n < 2 ** 32) return 'AS' + n;
  }
  if (kind === 'domain' && !/[\s\\/@:#?%]/.test(target)) {
    const domain = domainToASCII(target).replace(/\.$/, '');
    const labels = domain.split('.');
    if (
      domain.length <= 253 &&
      labels.length > 1 &&
      !isIPv4(domain) &&
      !['local', 'localhost', 'internal', 'lan', 'arpa'].includes(labels.at(-1)) &&
      labels.every((label) => /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/.test(label))
    )
      return domain;
  }
  throw new RuleError(
    'Enter a public IPv4 address, a plain domain or an AS number matching the selected type.',
  );
}

export function makeRule({ device, kind, target, minutes }, info, now = Date.now()) {
  if (!info?.key) throw new RuleError('The gateway profile is unavailable.');
  if (device !== '*' && !deviceAllowed(device, info))
    throw new RuleError('Choose a client on the gateway network.');
  if (![0, 15, 60, 1440].includes(minutes)) throw new RuleError('Choose a valid duration.');
  return {
    id: randomUUID(),
    profile: info.key,
    device,
    kind,
    target: normalize(kind, target),
    created: now,
    expires: minutes ? now + minutes * 60000 : 0,
  };
}

// Same compact IPtoASN directory as the inspector. Never query external services for an address.
export function directory(data) {
  const end = 8 + data.readUInt32BE(0);
  const { owners } = JSON.parse(data.subarray(end + data.readUInt32BE(4)).toString());
  if (end < 16 || end % 8) throw Error('Invalid directory');
  const cache = new Map();
  return (target) => {
    if (!cache.has(target)) {
      const result = [];
      for (let i = 8; i < end; i += 8) {
        const owner = owners[data.readUInt32BE(i + 4)];
        if (owner && 'AS' + owner[0] === target) {
          const start = data.readUInt32BE(i),
            last = i + 8 < end ? data.readUInt32BE(i + 8) - 1 : 0xffffffff;
          if (last < start) throw Error('Invalid range');
          result.push([start, last]);
        }
      }
      cache.set(target, result);
    }
    return cache.get(target);
  };
}
const db = new URL('../private/networks.js', import.meta.url);
let revision, lookup;
function networks(target) {
  try {
    const stamp = statSync(db).mtimeMs;
    if (revision !== stamp) {
      lookup = directory(
        gunzipSync(Buffer.from(JSON.parse(readFileSync(db, 'utf8')), 'base64'), {
          maxOutputLength: 64000000,
        }),
      );
      revision = stamp;
    }
    return lookup(target);
  } catch {
    throw new RuleError('Network directory unavailable. Run npm run networks on the PC.');
  }
}
export function compile(rules, info, resolve = networks) {
  if (rules.length > 128) throw new RuleError('Remove a rule first. The limit is 128.');
  let count = 0;
  return rules
    .filter((r) => r.profile === info.key)
    .map(({ kind, device, target, expires }) => {
      if (
        normalize(kind, target) !== target ||
        (device !== '*' && !deviceAllowed(device, info)) ||
        !Number.isSafeInteger(expires) ||
        expires < 0
      )
        throw new RuleError('Invalid saved rule.');
      const r = { kind, device, target, expires };
      if (kind === 'domain') return r;
      const n = kind === 'ip' ? number(target) : null;
      r.ranges = kind === 'ip' ? [[n, n]] : resolve(target);
      if (!r.ranges.length) throw new RuleError('No IPv4 ranges found for ' + target + '.');
      count += r.ranges.length;
      if (count > 65536) throw new RuleError('The selected operators cover too many ranges.');
      return r;
    });
}
