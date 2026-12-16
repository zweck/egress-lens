import { probeRouter, feedFor } from './live/router.js';
import { planOpenWrt, applyOpenWrt, planOpnsense } from './live/router-adapters.js';

const args = process.argv.slice(2);
const option = (name) => args.find((s) => s.startsWith('--' + name + '='))?.slice(name.length + 3);
const usage =
  'Usage: node router.js probe [--gateway=<ip>] [--json]\n' +
  '       node router.js configure openwrt --host=<gw> --user=<user> [--interface=br-lan]\n' +
  '           [--collector=<ip>] [--ssh-port=22] [--port=2055] [--apply --confirm] [--json]\n' +
  '       node router.js configure opnsense --host=<gw> [--port=443] [--scheme=https]\n' +
  '           [--interfaces=lan,wan] [--collector=<ip>] [--json] [--apply --confirm]\n' +
  '           (OPNsense credentials come from OPNSENSE_API_KEY / OPNSENSE_API_SECRET env vars)\n' +
  '       node router.js configure pfsense|unifi|tplink|generic\n' +
  '       node router.js --help\n\n' +
  'Read-only router probe: finds the default gateway, fingerprints the admin UI\n' +
  'and UPnP description, and reports NetFlow export options. No settings change.\n' +
  'The configure command is a dry-run by default and prints the exact plan; pass\n' +
  '--apply --confirm to change the router.';

if (args.includes('--help') || args.includes('-h')) {
  console.log(usage);
  process.exit(0);
}
const command = args.find((s) => !s.startsWith('--'));

function parseConfigureArgs(rest, { values, flags }) {
  const out = {};
  for (let i = 0; i < rest.length; i++) {
    const s = rest[i];
    if (!s.startsWith('--')) throw Error('Unexpected argument: ' + s);
    const body = s.slice(2);
    const eq = body.indexOf('=');
    if (eq === -1) {
      if (flags.includes(body)) {
        out[body] = true;
        continue;
      }
      throw Error('Unknown option: ' + s);
    }
    const name = body.slice(0, eq);
    const value = body.slice(eq + 1);
    if (!values.includes(name)) throw Error('Unknown option: --' + name);
    out[name] = value;
  }
  return out;
}

async function configure(adapter, rest) {
  const print = (obj) => console.log(JSON.stringify(obj, null, 2));
  if (['pfsense', 'unifi', 'tplink', 'generic'].includes(adapter)) {
    const feed = feedFor(adapter, { ip: null, port: 2055 }, null);
    console.log(feed.label);
    for (const step of feed.steps) console.log('  - ' + step);
    console.error('No automatic adapter for ' + adapter + '.');
    process.exit(1);
  }
  if (!['openwrt', 'opnsense'].includes(adapter)) {
    console.error('Unknown configure adapter: ' + (adapter || '(none)') + '\n\n' + usage);
    process.exit(1);
  }
  let opts;
  try {
    opts =
      adapter === 'openwrt'
        ? parseConfigureArgs(rest, {
            values: ['host', 'user', 'interface', 'collector', 'ssh-port', 'port'],
            flags: ['json', 'apply', 'confirm'],
          })
        : parseConfigureArgs(rest, {
            values: ['host', 'port', 'scheme', 'interfaces', 'collector'],
            flags: ['json', 'apply', 'confirm'],
          });
  } catch (e) {
    console.error(e.message + '\n\n' + usage);
    process.exit(1);
  }
  // Refuse --apply without --confirm before any spawn/network activity.
  if (opts.apply && !opts.confirm) {
    console.error('Refusing to apply without --confirm. Re-run with --apply --confirm to change the router.');
    process.exit(1);
  }
  if (!opts.host) {
    console.error('Missing required option: --host=<gateway IP>');
    process.exit(1);
  }

  if (adapter === 'openwrt') {
    let plan;
    try {
      plan = planOpenWrt({
        host: opts.host,
        user: opts.user,
        interface: opts.interface,
        collector: opts.collector,
        sshPort: opts['ssh-port'],
        port: opts.port,
      });
    } catch (e) {
      console.error('OpenWrt configure failed: ' + (e?.message || e));
      process.exit(1);
    }
    if (!opts.apply) {
      if (opts.json) print(plan);
      else {
        console.log('OpenWrt dry run — no changes made, nothing was sent to the router.');
        console.log('Gateway:   ' + plan.host + ' (ssh port ' + plan.sshPort + ', user ' + plan.user + ')');
        console.log('Collector: ' + plan.collector + ':' + plan.port + ' on ' + plan.interface);
        console.log('Command:   ' + plan.commandSummary);
        console.log('\n--- script (stdin to: ssh ... sh -s) ---');
        console.log(plan.script);
        console.log('Rollback: ' + plan.rollback);
        console.log('Dry run only. Re-run with --apply --confirm to apply.');
      }
      process.exit(0);
    }
    const result = await applyOpenWrt(plan);
    const output = { adapter: 'openwrt', host: plan.host, ...result };
    if (opts.json) {
      print(output);
    } else if (!result.ok) {
      console.error('OpenWrt apply failed: ' + result.error);
      if (result.stderrTail) console.error('stderr: ' + result.stderrTail);
      console.error('Rollback: ' + result.rollback);
    } else {
      console.log('OpenWrt configured on ' + plan.host + ' (NetFlow v5 to ' + plan.collector + ':' + plan.port + ')');
      console.log('verified: ' + result.verified);
      if (result.note) console.log('note: ' + result.note);
      if (result.verified === false) {
        console.error('No NetFlow v5 packet arrived from ' + plan.host + ' within the check window.');
        console.error('Rollback: ' + result.rollback);
      } else if (result.verified === null) {
        console.log('Verification could not run (see note). Rollback if needed: ' + result.rollback);
      }
    }
    process.exit(result.ok ? 0 : 1);
  }

  // OPNsense
  let plan;
  try {
    plan = await planOpnsense({
      host: opts.host,
      port: opts.port,
      scheme: opts.scheme,
      interfaces: opts.interfaces,
      collector: opts.collector,
      apply: Boolean(opts.apply),
      confirm: Boolean(opts.confirm),
    });
  } catch (e) {
    console.error('OPNsense configure failed: ' + (e?.message || e));
    process.exit(1);
  }
  if (!opts.apply) {
    if (opts.json) print(plan);
    else {
      console.log('OPNsense dry run on ' + plan.host + ' — no changes made (GET only).');
      console.log('NetFlow version: ' + plan.current.capture.version + ' → ' + plan.changes.version);
      console.log('Interfaces:      ' + (plan.changes.interfaces.join(', ') || '(none)'));
      console.log(
        'Targets:         ' +
          (plan.changes.targetsBefore.join(', ') || '(none)') +
          ' → ' +
          plan.changes.targetsAfter.join(', '),
      );
      console.log(
        'Collector local: enable=' + plan.current.collect.enable + ' timeouts=' +
          plan.current.activeTimeout + '/' + plan.current.inactiveTimeout,
      );
      console.log('Dry run only. Re-run with --apply --confirm to apply.');
    }
    process.exit(0);
  }
  if (opts.json) print(plan);
  else {
    console.log('OPNsense configured on ' + plan.host + ': version ' + plan.changes.version +
      ', targets ' + plan.changes.targetsAfter.join(', '));
    console.log('Backup: ' + plan.backupPath);
    console.log('verified: ' + plan.verified);
    if (plan.note) console.log('note: ' + plan.note);
    if (plan.verified === false) {
      console.error('No NetFlow v5 packet arrived from ' + plan.host + ' within the check window.');
      console.error('Rollback: ' + plan.rollbackHint);
    } else if (plan.verified === null) {
      console.log('Verification could not run (see note). Rollback if needed: ' + plan.rollbackHint);
    }
  }
  process.exit(0);
}

if (command === 'probe') {
  const gateway = option('gateway');
  let report;
  try {
    report = await probeRouter(gateway ? { gateway } : {});
  } catch (e) {
    console.error('Router probe failed: ' + (e?.message || e));
    process.exit(2);
  }

  if (args.includes('--json')) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    const rows = [
      ['Gateway', report.gateway],
      ['Collector', (report.collector.ip ?? 'unknown') + ':' + report.collector.port],
      ['Platform', report.fingerprint.platform + ' (' + report.fingerprint.confidence + ')'],
      ['Feed', report.feed.label + ' · ' + report.feed.configurable],
    ];
    for (const r of rows) console.log(r[0].padEnd(10) + r[1]);
    if (report.fingerprint.evidence.length) {
      console.log('\nEvidence:');
      for (const e of report.fingerprint.evidence) console.log('  - ' + e);
    }
    console.log('\nAdmin UI:');
    for (const h of report.http) {
      console.log(
        '  ' +
          h.scheme +
          '://' +
          report.gateway +
          ':' +
          h.port +
          '  ' +
          (h.reachable
            ? 'HTTP ' +
              h.status +
              (h.title ? '  “' + h.title + '”' : '') +
              (h.server ? '  server=' + h.server : '') +
              (h.poweredBy ? '  x-powered-by=' + h.poweredBy : '') +
              (h.certCN ? '  cert=' + h.certCN : '') +
              (h.location ? '  location=' + h.location : '')
            : 'unreachable'),
      );
    }
    console.log('\nUPnP:');
    if (!report.upnp.found) console.log('  No UPnP/SSDP response');
    for (const d of report.upnp.devices)
      console.log(
        '  ' +
          [d.friendlyName, d.manufacturer, d.modelName, d.modelNumber, d.deviceType]
            .filter(Boolean)
            .join(' · ') +
          (d.location ? '  @ ' + d.location : ''),
      );
    console.log('\nFeed (' + report.feed.label + '):');
    for (const s of report.feed.steps) console.log('  - ' + s);
    if (report.feed.command) console.log('  Command: ' + report.feed.command);
    console.log('\nNotes:');
    for (const n of report.notes) console.log('  - ' + n);
  }
  process.exit(0);
}

if (command === 'configure') {
  const adapterIdx = args.indexOf('configure');
  const adapter = args.slice(adapterIdx + 1).find((s) => !s.startsWith('--'));
  const rest = args.slice(adapterIdx + 1);
  const idx = adapter ? rest.indexOf(adapter) : -1;
  const remainder = idx >= 0 ? rest.slice(idx + 1) : rest;
  await configure(adapter, remainder);
}

console.error(usage);
process.exit(command ? 1 : 2);
