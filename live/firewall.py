"""Transient gateway filter. Loaded together with gateway.py by the user service."""
import asyncio
import ipaddress
import json
import re
import signal
import socket
import struct
import sys
import time
from contextlib import ExitStack, suppress

TABLE = 'ip egress_lens_filter'
MAX_RULES = 128
MAX_RANGES = 65536


def build_filter(info, rules, create):
    """One nft transaction. Never flush another table or touch local input."""
    network = ipaddress.IPv4Network(info['network'])
    dev = info['dev']
    if not re.fullmatch('[a-zA-Z0-9_-]{1,15}', dev) or len(rules) > MAX_RULES:
        raise ValueError('Invalid profile or rule count')
    commands = []
    if not create:
        commands.append(f'delete table {TABLE}')
    commands += [
        f'create table {TABLE}',
        f'add set {TABLE} hits {{ type ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 5m; size 8192; }}',
        f'add chain {TABLE} transit {{ type filter hook forward priority -10; policy accept; }}',
        f'add chain {TABLE} refuse',
        f'add rule {TABLE} refuse update @hits {{ ip saddr . ip daddr counter }}',
        f'add rule {TABLE} refuse drop',
    ]
    count = 0
    # The user service supplies canonical numeric public address intervals.
    for i, rule in enumerate(rules):
        src = rule['device']
        if src != '*':
            src = ipaddress.IPv4Address(src)
            if src not in network or str(src) in (info['router'], info['address']):
                raise ValueError('Invalid device')
        if rule['kind'] == 'domain':
            continue
        spans = []
        for start, end in rule['ranges']:
            a, b = ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
            if not a.is_global or not b.is_global or a > b or b.is_multicast or a.is_multicast:
                raise ValueError('Invalid destination')
            spans.append(str(a) if a == b else f'{a}-{b}')
        count += len(spans)
        if not spans or count > MAX_RANGES:
            raise ValueError('Invalid range count')
        commands += [
            f'add set {TABLE} targets{i} {{ type ipv4_addr; flags interval; auto-merge; }}',
            f'add element {TABLE} targets{i} {{ ' + ', '.join(spans) + ' }',
            f'add rule {TABLE} transit iifname "{dev}" oifname "{dev}" '
            f'ip saddr {network if src == "*" else src} ip saddr != {info["router"]} '
            f'ip daddr != {network} ip daddr @targets{i} jump refuse',
        ]
    return '\n'.join(commands) + '\n'


def blocked_counts():
    data = json.loads(command('nft', '-j', 'list', 'set', 'ip', 'egress_lens_filter', 'hits'))
    entries = next(t['set'] for t in data['nftables'] if 'set' in t)
    return {tuple(row['elem']['val']['concat']): row['elem']['counter']['packets']
            for row in entries.get('elem', [])}


def question(raw):
    # A single, uncompressed IN question. Ignore extra response data on refusals.
    if len(raw) < 17 or len(raw) > 4096:
        raise ValueError()
    _, flags, questions, answers, authority, _ = struct.unpack('!6H', raw[:12])
    if flags & 0xf800 or questions != 1 or answers or authority:
        raise ValueError()
    pos, labels = 12, []
    while pos < len(raw) and raw[pos]:
        length = raw[pos]
        label = raw[pos+1:pos+1+length]
        if length > 63 or len(label) != length or not re.fullmatch(rb'[-_a-zA-Z0-9]+', label):
            raise ValueError()
        pos += length + 1
        labels.append(label.decode('ascii').lower())
    if pos > 266 or pos + 5 > len(raw) or raw[pos+3:pos+5] != b'\0\1':
        raise ValueError()
    return '.'.join(labels), pos+5


def error_reply(raw, size, code):
    return raw[:2] + bytes((0x80 | raw[2] & 1, 0x80 | code)) + b'\0\1' + bytes(6) + raw[12:size]


def denied(domain, client, rules, now):
    return any(r['kind'] == 'domain' and r['device'] in ('*', client)
               and (not r['expires'] or r['expires'] > now)
               and (domain == r['target'] or domain.endswith('.' + r['target']))
               for r in rules)


async def read_frame(reader):
    size, = struct.unpack('!H', await reader.readexactly(2))
    return await reader.readexactly(size)


class Resolver(asyncio.DatagramProtocol):
    """Opt-in DNS for Wi-Fi clients. Forward allowed queries only to the existing router."""
    def __init__(self, info):
        self.net = ipaddress.IPv4Network(info['network'])
        self.address, self.router = info['address'], info['router']
        self.rules = []
        self.events = {}
        self.pending = set()

    def allowed(self, ip):
        return ipaddress.IPv4Address(ip) in self.net and ip not in (self.address, self.router)

    async def relay(self, raw, tcp):
        if tcp:
            reader, writer = await asyncio.open_connection(self.router, 53)
            try:
                writer.write(struct.pack('!H', len(raw)) + raw)
                return await read_frame(reader)
            finally:
                writer.close()
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            await loop.sock_connect(sock, (self.router, 53))
            await loop.sock_sendall(sock, raw)
            return await loop.sock_recv(sock, 65535)

    async def answer(self, raw, client, tcp):
        if not self.allowed(client):
            return
        try:
            name, size = question(raw)
        except ValueError:
            return
        if denied(name, client, self.rules, time.time()*1000):
            if len(self.events) < 512:
                self.events[client, name] = self.events.get((client, name), 0) + 1
            return error_reply(raw, size, 5)
        try:
            reply = await asyncio.wait_for(self.relay(raw, tcp), 4)
            if len(reply) >= 12 and reply[:2] == raw[:2] and reply[2] & 0x80:
                return reply
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        return error_reply(raw, size, 2)

    def connection_made(self, transport):
        self.transport = transport

    async def udp(self, raw, peer):
        reply = await self.answer(raw, peer[0], False)
        if reply:
            self.transport.sendto(reply, peer)

    def datagram_received(self, raw, peer):
        if len(self.pending) < 128:
            task = asyncio.create_task(self.udp(raw, peer))
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)

    async def tcp(self, reader, writer):
        task = asyncio.current_task()
        try:
            client = writer.get_extra_info('peername')[0]
            if len(self.pending) >= 128 or not self.allowed(client):
                return
            self.pending.add(task)
            for _ in range(32):
                raw = await asyncio.wait_for(read_frame(reader), 5)
                reply = await self.answer(raw, client, True)
                if not reply:
                    return
                writer.write(struct.pack('!H', len(reply)) + reply)
                await asyncio.wait_for(writer.drain(), 5)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            self.pending.discard(task)

    async def start(self, stack, dev):
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            sock = socket.socket(socket.AF_INET, kind)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode()+b'\0')
                sock.bind((self.address, 53))
                sock.setblocking(False)
                if kind == socket.SOCK_DGRAM:
                    server, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, sock=sock)
                else:
                    server = await asyncio.start_server(self.tcp, sock=sock)
                stack.callback(server.close)
            except Exception:
                sock.close()
                raise


async def filter_session(key, dns):
    loop = asyncio.get_running_loop()
    stream = asyncio.StreamReader(limit=3*1024*1024)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(stream), sys.stdin)
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stream.feed_eof)
    info = inspect()
    if info['key'] != key:
        raise Unavailable('Wi-Fi changed. Refresh the dashboard.')
    resolver = Resolver(info)
    with ExitStack() as stack:
        if dns:
            try:
                await resolver.start(stack, info['dev'])
            except OSError:
                raise Unavailable('DNS port 53 is unavailable. Check for a conflicting DNS service.')
        current, previous, active, version = [], {}, None, 0
        while True:
            try:
                data = await asyncio.wait_for(stream.readline(), 2)
                if not data:
                    break
                message = json.loads(data)
                current, version = message['rules'], message['version']
            except asyncio.TimeoutError:
                pass
            if inspect()['key'] != key:
                raise Unavailable('Wi-Fi changed. Filtering stopped.')
            command('nft', 'list', 'chain', 'ip', 'egress_lens', 'share')
            if not version:
                continue
            events = []
            if active is not None:
                counts = blocked_counts()
                for (src, dst), packets in counts.items():
                    before = previous.get((src, dst), 0)
                    if packets != before:
                        events.append(['ip', src, dst, packets-before if packets > before else packets])
                previous = counts
            events += [['domain', src, name, n] for (src, name), n in resolver.events.items()]
            resolver.events.clear()
            rules = [r for r in current if not r['expires'] or r['expires'] > time.time()*1000]
            if rules != active:
                command('nft', '-f', '-', data=build_filter(info, rules, active is None))
                if active is None:
                    stack.callback(command, 'nft', 'delete', 'table', 'ip', 'egress_lens_filter')
                previous = {}
                active = rules
                resolver.rules = rules
            emit(version=version, events=events[:512], dns=dns)
    emit(stopped=True)


if __name__ == '__main__' and sys.argv[1] == 'filter':
    try:
        asyncio.run(filter_session(sys.argv[2], sys.argv[3] == 'dns'))
    except Unavailable as exc:
        emit(error=str(exc))
    except Exception:
        emit(error='Firewall stopped. Check the active Wi-Fi gateway and nftables configuration.')
