// /live payload encoding. Pure helper so the encoding rules are unit-testable.
import { gzipSync } from 'node:zlib';

export function encodeLive(json, acceptEncoding) {
  const text = typeof json === 'string' ? json : JSON.stringify(json);
  const size = Buffer.byteLength(text);
  if (size > 1024 && /\bgzip\b/i.test(String(acceptEncoding ?? ''))) {
    const body = gzipSync(text, { level: 1 });
    return {
      body,
      headers: {
        'Content-Encoding': 'gzip',
        Vary: 'Accept-Encoding',
        'Content-Length': String(body.length),
      },
    };
  }
  return { body: text, headers: { 'Content-Length': String(size) } };
}
