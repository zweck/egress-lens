"""Run only inside gateway-netns.sh, with a virtual phone and a virtual router."""
import json
import subprocess
import sys
import time
from pathlib import Path

client = ['nsenter', '-t', sys.argv[1], '-n', '--']
code = (Path('gateway.py').read_text() + '\n' + Path('firewall.py').read_text() +
        '\nprofile=lambda dev:"a"*36\nasyncio.run(filter_session(inspect()["key"],True))')
worker = subprocess.Popen(['python3', '-ISu', '-c', code, 'test'], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True)


def next_event():
    data = json.loads(worker.stdout.readline())
    assert 'error' not in data, data
    return data


def apply(version, rules):
    print(json.dumps(dict(version=version, rules=rules)), file=worker.stdin, flush=True)
    while True:
        result = next_event()
        if result['version'] == version:
            return result['events']


def ping():
    return subprocess.run(client + ['ping', '-c', '1', '-W', '0.3', '1.1.1.1'],
                          stdout=subprocess.DEVNULL).returncode == 0


# A tiny DNS fixture on the simulated router returns NOERROR with no answers.
upstream = """
import socket,struct
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    for s in (tcp,udp):
        s.settimeout(8)
        s.bind(('10.42.7.1',53))
    tcp.listen()
    print('ready',flush=True)
    with tcp.accept()[0] as conn:
        size=conn.recv(2,socket.MSG_WAITALL)
        q=conn.recv(struct.unpack('!H',size)[0],socket.MSG_WAITALL)
        conn.sendall(size+q[:2]+bytes((129,128))+q[4:])
    q,peer=udp.recvfrom(4096)
    udp.sendto(q[:2]+bytes((129,128))+q[4:],peer)
"""
dns_test = """
import socket, struct, sys
for protocol in [socket.SOCK_STREAM,socket.SOCK_DGRAM]:
    with socket.socket(socket.AF_INET,protocol) as s:
        s.settimeout(2)
        s.connect(('10.42.7.2',53))
        q=struct.pack('!6H',123,256,1,0,0,0)+b'\\x03www\\x07Example\\x03com\\x00\\x00\\x01\\x00\\x01'
        if protocol==socket.SOCK_STREAM:
            s.sendall(struct.pack('!H',len(q))+q)
            data=s.recv(2,socket.MSG_WAITALL)
            reply=s.recv(struct.unpack('!H',data)[0],socket.MSG_WAITALL)
        else:
            s.send(q)
            reply=s.recv(4096)
        assert reply[:2]==q[:2] and reply[3]&15==int(sys.argv[1])
"""

try:
    rule = dict(kind='ip', device='10.42.7.34', ranges=[[16843009, 16843009]], expires=0)
    domain = dict(kind='domain', device='*', target='example.com', expires=0)
    apply(1, [rule])
    assert ping()
    rule['device'] = '10.42.7.33'
    apply(2, [rule, domain])
    assert not ping()
    subprocess.run(client + ['python3', '-c', dns_test, '5'], check=True)
    events = apply(3, [])
    assert ['ip', '10.42.7.33', '1.1.1.1', 1] in events, events
    assert ['domain', '10.42.7.33', 'www.example.com', 2] in events, events
    assert ping()
    with subprocess.Popen(['nsenter', '-t', sys.argv[2], '-n', '--', 'python3', '-c', upstream],
                          stdout=subprocess.PIPE, text=True) as router:
        assert router.stdout.readline().strip() == 'ready'
        subprocess.run(client + ['python3', '-c', dns_test, '0'], check=True)
        assert router.wait(timeout=4) == 0
    rule.update(kind='asn', device='*', ranges=[[16843008, 16843263]], expires=int(time.time()*1000)+1200)
    apply(4, [rule])
    assert not ping()
    next_event()
    assert ping()
finally:
    worker.stdin.close()
    assert worker.wait(timeout=6) == 0
assert 'egress_lens_filter' not in subprocess.check_output(['nft', 'list', 'tables'], text=True)
assert ping()
print('Verified scoped rules, UDP/TCP DNS refusals, activity, unblock, expiry and rollback.')
