// Fail closed on invalid addresses. Never resolve a hostname from imported data.
export function hostName(value) {
  let h = String(value ?? '')
    .trim()
    .toLowerCase();
  if (!h || h.length > 260 || !/^[a-z0-9.:\[\]-]+$/.test(h)) return '';
  if (h.includes(':') && !h.startsWith('[') && h.split(':').length > 2) h = '[' + h + ']';
  try {
    h = new URL('https://' + h).hostname.replace(/\.$/, '');
    if (!h.startsWith('[') && h.split('.').some((s) => !s || s.length > 63 || /^-|-$/.test(s))) return '';
    return h;
  } catch {
    return '';
  }
}

export function internal(h) {
  if (h.startsWith('[')) {
    const mapped = h.match(/^\[::ffff:([0-9a-f]+):([0-9a-f]+)\]$/);
    if (mapped) {
      const a = parseInt(mapped[1], 16),
        b = parseInt(mapped[2], 16);
      return internal([a >> 8, a & 255, b >> 8, b & 255].join('.'));
    }
    return /^\[(?:fc|fd|fe[89ab]|ff|::\]|::1\])/.test(h);
  }
  if (!h.includes('.') || /\.(?:local|lan|home\.arpa|internal)$/.test(h)) return true;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(h)) return false;
  const [a, b] = h.split('.').map(Number);
  return (
    [0, 10, 127].includes(a) ||
    a >= 224 ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function csv(line) {
  const cols = [];
  let field = '',
    quoted = false;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '"') {
      if (quoted && line[i + 1] === '"') {
        field += '"';
        i++;
      } else quoted = !quoted;
    } else if (!quoted && line[i] === ',') {
      cols.push(field.trim());
      field = '';
    } else field += line[i];
  }
  if (quoted) throw Error('Unclosed quote');
  return [...cols, field.trim()];
}

function time(value) {
  const n = Number(value);
  const t = Number.isFinite(n) ? (n < 1e11 ? n * 1000 : n) : Date.parse(value);
  return t > 0 && t < 8.64e15 ? t : null;
}

function bytes(value) {
  if (value == null || value === '' || value === '-') return null;
  const n = Number(value);
  if (!Number.isSafeInteger(n) || n < 0) throw Error('Invalid byte count');
  return n;
}

const categories = new Set([
  'personal',
  'email',
  'location',
  'credential',
  'financial',
  'health',
  'device_id',
]);
function metadata(r) {
  const hints = [];
  // Record only the class of a nonempty field. Discard the path and all values.
  const uri = r.uri ?? r.http?.url;
  if (typeof uri === 'string' && uri.includes('?')) {
    for (const [key, value] of new URLSearchParams(uri.split('?')[1].split('#')[0])) {
      if (!value.trim()) continue;
      if (value.length <= 320 && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) hints.push('email format');
      if (/^(?:token|access_token|api_key|password|secret)$/i.test(key)) hints.push('credential');
      if (/^(?:email|email_address)$/i.test(key)) hints.push('email');
      if (/^(?:lat|lon|latitude|longitude|gps)$/i.test(key)) hints.push('location');
      if (/^(?:imei|device_id|advertising_id|idfa)$/i.test(key)) hints.push('device_id');
    }
  }
  const tag = String(r.sensitive_category ?? '').toLowerCase();
  return { hints: [...new Set(hints)], tag: categories.has(tag) ? tag : tag ? 'other' : '' };
}

function addr(h) {
  return h.startsWith('[') || /^\d+\.\d+\.\d+\.\d+$/.test(h);
}

const labels = new Set(['expected', 'benign', 'telemetry', 'sensitive', 'suspect']);
function label(value) {
  if (typeof value !== 'string') return '';
  const v = value.trim().toLowerCase();
  return labels.has(v) ? v : '';
}
function ja3(value) {
  if (typeof value !== 'string') return '';
  const v = value.trim().toLowerCase();
  return /^[0-9a-f]{32}$/.test(v) ? v : '';
}
function port(value) {
  if (value == null || typeof value === 'boolean') return null;
  const s = String(value).trim();
  if (!/^\d{1,5}$/.test(s)) return null;
  const n = Number(s);
  return n >= 1 && n <= 65535 ? n : null;
}
function proto(value) {
  if (typeof value !== 'string') return '';
  const v = value.trim().toLowerCase();
  return /^[a-z0-9][a-z0-9+.-]{0,15}$/.test(v) ? v : '';
}

// Only the browser's explicit file import opts in. Never pass headers, query
// strings, response bodies or raw HAR entries into the shared flow model.
const secretField =
  /pass(word|phrase|wd)?|secret|token|cookie|authorization|authkey|api[-_]?key|private[-_]?key|session|signature|credential|bearer|^pin$|^otp$|^cvv$|card[-_]?number/i;
const maskText = (value) =>
  value
    .replace(/\b(?:Bearer|Basic)\s+[^\s,"]+/gi, '[hidden]')
    .replace(/\beyJ[\w-]+\.[\w-]+\.[\w-]+/g, '[hidden]')
    .replace(/\b(password|secret|token|cookie|authorization|api[-_]?key)\s*[=:]\s*[^\n]+/gi, '$1=[hidden]');

function preview(record) {
  const post = record.request?.postData;
  const type = String(post?.mimeType ?? record.content_type ?? '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  const method = String(
    record.request?.method ?? record.method ?? record.http?.http_method ?? '',
  ).toUpperCase();
  let data = record.request_body ?? record.payload ?? record.body ?? post?.text;
  let format = 'Text';
  if (Array.isArray(post?.params) && post.params.length) {
    data = post.params
      .filter((p) => typeof p?.name === 'string' && !p.fileName)
      .map((p) => [p.name, p.value ?? '']);
    format = 'Form';
  }
  if (data == null || data === '') return;
  const raw = typeof data === 'string' ? data : JSON.stringify(data);
  if (raw.length > 65536 || new TextEncoder().encode(raw).length > 65536)
    return { omitted: 'Body exceeds the 64 KiB preview limit.' };
  if (
    post?.encoding ||
    (/^(multipart|image|audio|video)\/|octet-stream|protobuf/i.test(type) && format !== 'Form')
  )
    return { omitted: 'Binary or multipart content is unavailable.' };
  if (format !== 'Form' && typeof data === 'string') {
    if (type === 'application/x-www-form-urlencoded') {
      data = [...new URLSearchParams(data)];
      format = 'Form';
    } else if (type.includes('json') || /^[\s]*[\[{]/.test(data)) {
      try {
        data = JSON.parse(data);
        format = 'JSON';
      } catch {
        return { omitted: 'Malformed JSON body.' };
      }
    }
  }
  if (format === 'Form') {
    const fields = Object.create(null);
    for (const [key, val] of data) (fields[key] ??= []).push(val);
    data = fields;
  } else if (typeof data !== 'string') format = 'JSON';
  // Cut off deeply nested or very wide input before pretty-printing.
  let remaining = 4000;
  function redact(value, depth = 0) {
    if (depth > 12 || --remaining < 0) throw Error('Too complex');
    if (typeof value === 'string') return maskText(value);
    if (!value || typeof value !== 'object') return value;
    if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
    const result = Object.create(null);
    for (const [k, v] of Object.entries(value)) {
      if (--remaining < 0) throw Error('Too complex');
      result[k] = secretField.test(k) ? '[hidden]' : redact(v, depth + 1);
    }
    return result;
  }
  try {
    const text = format === 'Text' ? maskText(data) : JSON.stringify(redact(data), null, 2);
    return { text, format, method: /^[A-Z]{3,10}$/.test(method) ? method : '' };
  } catch {
    return { omitted: 'Body is too complex to preview.' };
  }
}

function harRecord(entry) {
  const { request, startedDateTime } = entry;
  const url = new URL(request.url);
  if (!['https:', 'http:'].includes(url.protocol)) throw Error('Invalid HAR URL');
  const body = request.postData?.text;
  const bytes =
    Number.isSafeInteger(request.bodySize) && request.bodySize >= 0
      ? request.bodySize
      : typeof body === 'string'
        ? new TextEncoder().encode(body).length
        : null;
  return {
    device: 'Browser',
    destination: url.hostname,
    dest_ip: entry.serverIPAddress,
    ts: startedDateTime,
    request,
    uri: url.search,
    bytes_out: bytes,
    port: url.port || (url.protocol === 'https:' ? 443 : 80),
    proto: url.protocol.slice(0, -1),
  };
}

export function parse(files, { inspectBodies = false } = {}) {
  let budget = 4 * 1024 * 1024;
  function attach(record, raw) {
    if (!inspectBodies) return;
    const payload = preview(raw);
    if (!payload) return;
    if (payload.omitted) record.omitted = payload.omitted;
    else {
      const used = new TextEncoder().encode(payload.text).length;
      if (budget < used) record.omitted = 'The 4 MiB preview budget is full.';
      else {
        budget -= used;
        (record.payloads ??= []).push(payload);
      }
    }
  }
  const stats = { read: 0, invalid: 0, excluded: 0, unmatched: 0 };
  const groups = new Map(),
    flows = [];
  function ingest(r) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) throw Error('Expected object');
    if (inspectBodies && r.request?.url && r.startedDateTime) r = harRecord(r);
    const zeek = r['id.orig_h'] != null;
    const eve = r.event_type != null;
    if (eve && !['flow', 'http', 'tls'].includes(r.event_type)) {
      stats.excluded++;
      return;
    }
    const source = hostName(r['id.orig_h'] ?? r.src_ip);
    const dst = hostName(r['id.resp_h'] ?? r.dest_ip ?? r.dst_ip);
    let name = hostName(
      r.server_name || r.tls?.sni || r.http?.hostname || r.host || r.domain || r.destination,
    );
    const explicit = String(r.device ?? '').trim();
    if (/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/.test(explicit))
      throw Error('Invalid device');
    const device = explicit || source;
    if (!device || device.length > 120 || (!dst && !name)) throw Error('Missing endpoints');
    if (
      (source && (!addr(source) || !internal(source))) ||
      (!source && addr(hostName(explicit)) && !internal(hostName(explicit))) ||
      (dst && internal(dst)) ||
      (!dst && internal(name))
    ) {
      stats.excluded++;
      return;
    }
    if (name && internal(name)) name = '';
    const ts = time(r.flow?.start ?? r.ts ?? r.timestamp);
    const size = bytes(r.orig_bytes ?? r.flow?.bytes_toserver ?? r.bytes_out);
    const meta = metadata(r);
    const labelValue = label(r.label);
    const ja3Value = ja3(r.tls?.ja3?.hash ?? r.ja3);
    const portValue = port(r['id.resp_p'] ?? r.dest_port ?? r.port);
    const protoValue = proto(r.proto);
    const id = zeek ? r.uid : eve ? r.flow_id : null;
    const flowRecord = zeek ? 'orig_bytes' in r || 'conn_state' in r : eve ? r.event_type === 'flow' : true;
    if (id == null || id === '') {
      if (
        !flowRecord ||
        (size === 0 &&
          !meta.tag &&
          !meta.hints.length &&
          !(inspectBodies && (r.request || r.request_body != null || r.payload != null || r.body != null)))
      ) {
        stats.excluded++;
        return;
      }
      if (!ts) throw Error('Invalid timestamp');
      const record = { device, host: name || dst, ts, bytes: size, ...meta };
      if (dst && addr(dst) && dst !== record.host) record.ip = dst;
      attach(record, r);
      if (labelValue) record.label = labelValue;
      if (ja3Value) record.ja3 = ja3Value;
      if (portValue != null) record.port = portValue;
      if (protoValue) record.proto = protoValue;
      flows.push(record);
      return;
    }
    const key = JSON.stringify([zeek ? 'z' : 's', String(id), device, dst]);
    if (!groups.has(key))
      groups.set(key, {
        device,
        dst,
        names: new Set(),
        hints: new Set(),
        tags: new Set(),
        labels: new Set(),
        ja3: '',
        port: null,
        proto: '',
      });
    const g = groups.get(key);
    attach(g, r);
    if (name && !internal(name)) g.names.add(name);
    for (const hint of meta.hints) g.hints.add(hint);
    if (meta.tag) g.tags.add(meta.tag);
    if (labelValue) g.labels.add(labelValue);
    if (!g.ja3 && ja3Value) g.ja3 = ja3Value;
    if (g.port == null && portValue != null) g.port = portValue;
    if (!g.proto && protoValue) g.proto = protoValue;
    if (flowRecord) {
      if (!ts) throw Error('Invalid timestamp');
      g.ts = ts;
      g.bytes = size;
    }
  }
  for (const input of files) {
    if (inspectBodies && /^\s*[\[{]/.test(input)) {
      let document;
      try {
        document = JSON.parse(input);
      } catch {
        /* JSON lines below */
      }
      const entries = document?.log?.entries ?? (Array.isArray(document) ? document : null);
      if (entries || (document && !document.event_type && !document['id.orig_h'])) {
        for (const entry of entries ?? [document]) {
          if (++stats.read > 200000) throw Error('Use a smaller window of up to 200,000 records.');
          try {
            ingest(entry);
          } catch {
            stats.invalid++;
          }
        }
        continue;
      }
    }
    let header;
    for (const raw of input.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      if (stats.read >= 200000) throw Error('Use a smaller window of up to 200,000 records.');
      stats.read++;
      try {
        if (line.startsWith('{')) {
          // Keep long Suricata flow IDs exact even beyond JS integer precision.
          ingest(JSON.parse(line.replace(/("flow_id"\s*:\s*)(\d+)(?=\s*[,}])/g, '$1"$2"')));
        } else {
          const cols = csv(line);
          if (!header) {
            if (!cols.some((c) => ['ts', 'timestamp'].includes(c))) throw Error('Missing headers');
            header = cols;
            stats.read--;
            continue;
          }
          if (header.length !== cols.length) throw Error('Column count mismatch');
          ingest(Object.fromEntries(header.map((k, i) => [k, cols[i]])));
        }
      } catch {
        stats.invalid++;
      }
    }
  }
  for (const g of groups.values()) {
    if (!g.ts) {
      stats.unmatched++;
      continue;
    }
    if (g.bytes === 0 && !g.tags.size && !g.hints.size && !g.payloads && !g.omitted) {
      stats.excluded++;
      continue;
    }
    const record = {
      device: g.device,
      host: g.names.size === 1 ? [...g.names][0] : g.dst,
      ts: g.ts,
      bytes: g.bytes,
      hints: [...g.hints],
      tag: [...g.tags].join(', '),
    };
    if (g.dst && addr(g.dst) && g.dst !== record.host) record.ip = g.dst;
    if (g.payloads) record.payloads = g.payloads;
    if (g.omitted) record.omitted = g.omitted;
    if (g.labels.size === 1) record.label = [...g.labels][0];
    else if (g.labels.size > 1) record.label = 'mixed';
    if (g.ja3) record.ja3 = g.ja3;
    if (g.port != null) record.port = g.port;
    if (g.proto) record.proto = g.proto;
    flows.push(record);
  }
  return { flows, stats };
}
