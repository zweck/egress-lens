"""Package public network directories for local longest-range lookups. No telemetry input."""
import base64
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
from ipaddress import ip_network, IPv6Address
import json
from pathlib import Path
from tempfile import TemporaryDirectory, NamedTemporaryFile
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    'v4.gz': 'https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz',
    'v6.gz': 'https://iptoasn.com/data/ip2asn-v6.tsv.gz',
    'drop_v4.json': 'https://www.spamhaus.org/drop/drop_v4.json',
    'drop_v6.json': 'https://www.spamhaus.org/drop/drop_v6.json',
    'asndrop.json': 'https://www.spamhaus.org/drop/asndrop.json',
    'aws.json': 'https://ip-ranges.amazonaws.com/ip-ranges.json',
    'gcp.json': 'https://www.gstatic.com/ipranges/cloud.json',
}


def fetch(folder):
    dates = {}
    for name, url in SOURCES.items():
        print('Fetching', name, flush=True)
        with urlopen(Request(url, headers={'User-Agent':'EgressLens/0.2 offline network directory'}), timeout=60) as response:
            if not response.url.startswith('https://'):
                raise ValueError('Insecure redirect')
            data = response.read(40 * 1024 * 1024)
            if not data or len(data) >= 40 * 1024 * 1024:
                raise ValueError('Unexpected download size')
            if name.endswith('.gz'):
                when = parsedate_to_datetime(response.headers['Last-Modified'])
                dates[name[:2]] = when.astimezone(timezone.utc).date().isoformat()
            (folder / name).write_bytes(data)
    return dates


def networks(path, width, owners):
    # Store one fixed-size boundary and organisation index for each change.
    # A zero organisation terminates the previous interval, including any gaps.
    rows = bytearray()
    limit = 1 << (width * 8)
    previous = 0
    def boundary(ip, idx):
        rows.extend(ip.to_bytes(width, 'big') + idx.to_bytes(4, 'big'))
    with gzip.open(path, 'rt', encoding='utf-8') as source:
        for raw in source:
            first, last, number, country, label = raw.rstrip('\r\n').split('\t', 4)
            asn = int(number)
            if not asn:
                continue
            start, end = (int(first), int(last)) if width == 4 else (int(IPv6Address(first)), int(IPv6Address(last)))
            if not previous <= start <= end < limit or not 0 < asn < 2**32:
                raise ValueError('Invalid network range')
            if start > previous:
                boundary(previous, 0)
            description = ' '.join(label.split())[:220]
            idx = owners.setdefault((asn, country if len(country) == 2 else '', description), len(owners)+1)
            boundary(start, idx)
            previous = end + 1
    if previous < limit:
        boundary(previous, 0)
    if len(rows) // (width + 4) < (350000 if width == 4 else 90000):
        raise ValueError('Incomplete ASN snapshot')
    return rows


def build(folder, dates, target):
    owners = {}
    v4 = networks(folder/'v4.gz', 4, owners)
    v6 = networks(folder/'v6.gz', 16, owners)
    aws = json.loads((folder/'aws.json').read_text())
    gcp = json.loads((folder/'gcp.json').read_text())
    dates.update(aws=aws['createDate'][:10], gcp=gcp['creationTime'][:10])
    aws_ranges = aws['prefixes'] + aws['ipv6_prefixes']
    if len(aws_ranges) < 1000 or len(gcp['prefixes']) < 200:
        raise ValueError('Incomplete provider snapshot')
    cloud = []
    for p in aws_ranges:
        cloud.append([str(ip_network(p.get('ip_prefix') or p['ipv6_prefix'])), 'AWS', p['region'], p['service']])
    for p in gcp['prefixes']:
        cloud.append([str(ip_network(p.get('ipv4Prefix') or p['ipv6Prefix'])), 'Google Cloud', p['scope'], ''])
    drop = []
    for family in (4, 6):
        records = [json.loads(line) for line in (folder/f'drop_v{family}.json').read_text().splitlines() if line]
        metadata = records.pop()
        if not records or metadata['type'] != 'metadata' or metadata['records'] != len(records):
            raise ValueError('Incomplete DROP list')
        dates[f'drop{family}'] = datetime.fromtimestamp(metadata['timestamp'], timezone.utc).isoformat()
        dates['credit'] = metadata['copyright']
        for item in records:
            net = ip_network(item['cidr'])
            if net.version != family or net.prefixlen == 0:
                raise ValueError('Unexpected DROP prefix')
            drop.append([str(net)])
    entries = [json.loads(line) for line in (folder/'asndrop.json').read_text().splitlines() if line]
    metadata = entries.pop()
    if not entries or metadata['type'] != 'metadata' or metadata['records'] != len(entries):
        raise ValueError('Incomplete ASN-DROP list')
    dates['dropAS'] = datetime.fromtimestamp(metadata['timestamp'], timezone.utc).isoformat()
    asns = [int(entry['asn']) for entry in entries]
    if any(n <= 0 or n >= 2**32 for n in asns):
        raise ValueError('Invalid ASN-DROP entry')
    meta = json.dumps(dict(asns=asns, owners=[None, *owners], cloud=cloud, dates=dates, drop=drop),
                      ensure_ascii=False, separators=(',', ':')).encode()
    data = len(v4).to_bytes(4, 'big') + len(v6).to_bytes(4, 'big') + v4 + v6 + meta
    encoded = base64.b64encode(gzip.compress(data, compresslevel=6, mtime=0))
    # Deliver only a JSON string. Never treat third-party descriptions as JavaScript.
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=target.parent, delete=False) as f:
        f.write(b'"' + encoded + b'"\n')
    Path(f.name).replace(target)
    print(f'{len(owners)} networks, {len(cloud)} cloud entries, {len(encoded):,} packaged bytes. {dates}')


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        build(folder, fetch(folder), ROOT / 'private/networks.js')
