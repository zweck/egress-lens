"""Local IPv4 gateway. Inspection is unprivileged, sharing runs in a transient unit."""
import hashlib
import ipaddress
import json
import os
import re
import select
import signal
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

CONF = Path('/proc/sys/net/ipv4/conf')
PRIVATE = [ipaddress.ip_network(s) for s in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]


class Unavailable(Exception):
    pass


def command(name, *args, data=None):
    return subprocess.run(['/usr/bin/' + name, *args], input=data, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=5, check=True, env={'LC_ALL': 'C', 'PATH': '/usr/bin'}).stdout


def profile(dev):
    if not Path('/sys/class/net', dev, 'wireless').exists():
        raise Unavailable('Connect this PC to a trusted Wi-Fi network first.')
    return command('nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', dev).strip()


def inspect():
    routes = json.loads(command('ip', '-j', '-4', 'route', 'show', 'default'))
    if len(routes) != 1 or not routes[0].get('gateway'):
        raise Unavailable('A single Wi-Fi default route is required.')
    route = routes[0]
    dev = route['dev']
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,15}', dev):
        raise Unavailable('Unsupported Wi-Fi interface.')
    connection = profile(dev)
    if not re.fullmatch('[a-f0-9-]{36}', connection):
        raise Unavailable('Wi-Fi must be connected through NetworkManager.')
    link, = json.loads(command('ip', '-j', '-4', 'addr', 'show', 'dev', dev))
    addrs = [a for a in link['addr_info'] if a['scope'] == 'global']
    if len(addrs) != 1 or 'LOWER_UP' not in link['flags']:
        raise Unavailable('Wi-Fi needs one active IPv4 address.')
    addr = ipaddress.ip_interface(f"{addrs[0]['local']}/{addrs[0]['prefixlen']}")
    router = ipaddress.ip_address(route['gateway'])
    if (not any(addr.network.subnet_of(n) for n in PRIVATE) or router not in addr.network
            or addr.ip == router or not 16 <= addr.network.prefixlen <= 29):
        raise Unavailable('Use a private home Wi-Fi network with a local router.')
    # This is a local routing lookup. No packet is sent.
    path, = json.loads(command('ip', '-j', '-4', 'route', 'get', '1.1.1.1'))
    if (path.get('dev'), path.get('gateway'), path.get('prefsrc')) != (dev, str(router), str(addr.ip)):
        raise Unavailable('A VPN or another route is handling internet traffic.')
    if (CONF / 'all/send_redirects').read_text().strip() != '0':
        raise Unavailable('Global IPv4 redirects are enabled. No global settings were changed.')
    if (CONF / dev / 'forwarding').read_text().strip() != '1':
        raise Unavailable('IPv4 forwarding is disabled on Wi-Fi.')
    for tool in ['systemd-run', 'nft', 'iptables']:
        if not os.access('/usr/bin/' + tool, os.X_OK):
            raise Unavailable('Missing gateway prerequisite · ' + tool)
    identity = f"{connection} {link['ifindex']} {dev} {addr} {router}"
    return dict(dev=dev, address=str(addr.ip), router=str(router), network=str(addr.network),
                key=hashlib.sha256(identity.encode()).hexdigest())


def rules(info):
    dev, net = info['dev'], info['network']
    # Only transit traffic that leaves on the same Wi-Fi link, before source NAT.
    match = (f'iifname "{dev}" oifname "{dev}" ip saddr {net} ip saddr != {info["router"]} '
             f'ip daddr != {net} ct direction original')
    return f"""
create table ip egress_lens
add set ip egress_lens outbound {{ type ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 20m; size 16384; }}
add set ip egress_lens mail {{ type ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 20m; size 4096; }}
add chain ip egress_lens observe {{ type filter hook postrouting priority 90; policy accept; }}
add rule ip egress_lens observe {match} tcp dport 25 update @mail {{ ip saddr . ip daddr counter }} return
add rule ip egress_lens observe {match} update @outbound {{ ip saddr . ip daddr counter }}
add chain ip egress_lens share {{ type nat hook postrouting priority 99; policy accept; }}
add rule ip egress_lens share {match} masquerade
"""


def setup(info, stack):
    dev, net = info['dev'], info['network']
    redirects = CONF / dev / 'send_redirects'
    previous = redirects.read_text().strip()
    if previous == '1':
        redirects.write_text('0')
        stack.callback(redirects.write_text, previous)
    # Exclusive table creation in one transaction. Never remove a pre-existing table.
    command('nft', '-f', '-', data=rules(info))
    stack.callback(command, 'nft', 'delete', 'table', 'ip', 'egress_lens')
    # Docker can set a default DROP policy. Append after existing explicit firewall rules.
    if '-P FORWARD DROP' in command('iptables', '-w', '2', '-S', 'FORWARD'):
        for direction, src, dst, states in [
            ('REPLY', '!', '', 'ESTABLISHED,RELATED'),
            ('ORIGINAL', '', '!', 'NEW,ESTABLISHED,RELATED'),
        ]:
            args = ['-i', dev, '-o', dev, *src.split(), '-s', net, *dst.split(), '-d', net,
                    '-m', 'conntrack', '--ctdir', direction, '--ctstate', states,
                    '-m', 'comment', '--comment', 'egress-lens-' + info['key'][:12], '-j', 'ACCEPT']
            command('iptables', '-w', '2', '-A', 'FORWARD', *args)
            stack.callback(command, 'iptables', '-w', '2', '-D', 'FORWARD', *args)


def counters(name):
    tables = json.loads(command('nft', '-j', 'list', 'set', 'ip', 'egress_lens', name))
    entries = next(t['set'] for t in tables['nftables'] if 'set' in t)
    for row in entries.get('elem', []):
        item = row['elem']
        src, dst = item['val']['concat']
        if ipaddress.ip_address(dst).is_global:
            yield [src, dst, item['counter']['bytes']]


def emit(**event):
    print(json.dumps(event), flush=True)


def serve(key):
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with ExitStack() as stack:
        previous = {}
        first = True
        while not stopped and not select.select([sys.stdin], [], [], 0 if first else 2)[0]:
            info = inspect()
            if key != info['key']:
                raise Unavailable('Wi-Fi changed. Check the gateway address before enabling again.')
            if first:
                setup(info, stack)
                first = False
            current, changes = {}, []
            for name in ('outbound', 'mail'):
                for src, dst, total in counters(name):
                    before = previous.get((name, src, dst), 0)
                    current[name, src, dst] = total
                    if total != before:
                        delta = total - before if total > before else total
                        changes.append([src, dst, delta, name])
            previous = current
            emit(changes=changes)
    emit(stopped=True)


if __name__ == '__main__':
    try:
        if sys.argv[1] == 'inspect':
            emit(**inspect())
        elif sys.argv[1] == 'share':
            serve(sys.argv[2])
    except Unavailable as error:
        emit(error=str(error))
    except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError):
        emit(error='Could not verify the network or apply gateway rules. Check Wi-Fi and firewall settings.')
