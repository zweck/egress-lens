import test from 'node:test';
import assert from 'node:assert/strict';
import { parse } from '../web/parse.js';
import { classify } from '../web/model.js';

const source = {
  timestamp: 1800000000,
  device: 'Test client',
  destination: 'api.example.org',
  bytes_out: 240,
};
const read = (...records) =>
  parse([records.map((r) => JSON.stringify(r)).join('\n')], { inspectBodies: true });
const har = (postData) =>
  JSON.stringify({
    log: {
      entries: [
        {
          startedDateTime: '2026-12-16T00:00:00Z',
          request: {
            method: 'POST',
            url: 'https://api.example.org/hidden-path?token=discard-me',
            headers: [{ name: 'Authorization', value: 'discard-me' }],
            cookies: [{ name: 'state', value: 'discard-me' }],
            postData,
            bodySize: -1,
          },
          response: { content: { text: 'discard-me' } },
        },
      ],
    },
  });

test('default collector and classification outputs exclude request bodies', () => {
  const record = { ...source, payload: { note: 'only-in-tab' } };
  const normal = parse([JSON.stringify(record)]);
  assert.doesNotMatch(JSON.stringify(normal), /only-in-tab|payload/);
  const { flows } = read(record);
  assert.match(flows[0].payloads[0].text, /only-in-tab/);
  assert.doesNotMatch(JSON.stringify(classify(flows)), /only-in-tab|payload/);
  assert.equal(parse([har({ text: 'only-in-tab' })]).flows.length, 0);
});

test('HAR request previews omit headers, cookies, URL values and response bodies', () => {
  const text = JSON.stringify({
    event: 'play',
    nested: [{ password: 'discard-me', api_key: 'discard-me', refreshToken: 'discard-me' }],
  });
  const report = parse([har({ mimeType: 'application/json', text })], { inspectBodies: true });
  const [flow] = report.flows;
  assert.equal(flow.host, 'api.example.org');
  assert.equal(flow.bytes, Buffer.byteLength(text));
  assert.equal(flow.port, 443);
  assert.equal(flow.payloads[0].method, 'POST');
  assert.equal(JSON.parse(flow.payloads[0].text).nested[0].password, '[hidden]');
  assert.deepEqual(flow.hints, ['credential']);
  assert.doesNotMatch(JSON.stringify(report), /discard-me|hidden-path/);
});

test('URL-encoded forms retain repeated fields and omit common secrets', () => {
  const { flows } = parse(
    [har({ mimeType: 'application/x-www-form-urlencoded', text: 'tag=a&tag=b&token=discard-me' })],
    { inspectBodies: true },
  );
  assert.deepEqual(JSON.parse(flows[0].payloads[0].text), { tag: ['a', 'b'], token: '[hidden]' });
  const params = [
    { name: 'name', value: 'Hello' },
    { name: 'upload', fileName: 'private.txt', value: 'discard-me' },
  ];
  const other = parse([har({ mimeType: 'multipart/form-data', params })], { inspectBodies: true });
  assert.match(other.flows[0].payloads[0].text, /Hello/);
  assert.doesNotMatch(JSON.stringify(other), /private.txt|discard-me/);
});

test('JSON Lines accepts body aliases, filters private hosts, and keeps bodies out of the report', () => {
  const { flows, stats } = read(
    { ...source, request_body: 'plain text' },
    { ...source, body: { code: 1 } },
    { ...source, destination: '192.168.1.1', payload: 'private' },
  );
  assert.equal(stats.excluded, 1);
  assert.equal(flows.length, 2);
  assert.equal(flows[0].payloads[0].text, 'plain text');
  assert.equal(JSON.parse(flows[1].payloads[0].text).code, 1);
  assert.equal(classify(flows)[0].count, 2);
});

test('malformed, binary and oversized request bodies are omitted with an explanation', () => {
  const { flows } = read(
    { ...source, payload: 'x'.repeat(65537) },
    { ...source, payload: '{bad-json' },
    { ...source, content_type: 'application/octet-stream', body: 'binary data' },
  );
  assert.equal(flows.length, 3);
  for (const flow of flows) {
    assert.ok(flow.omitted);
    assert.equal(flow.payloads, undefined);
  }
});

test('preview budget is bounded per import', () => {
  const { flows } = read(...Array(65).fill({ ...source, payload: 'a'.repeat(65536) }));
  assert.equal(flows.filter((f) => f.payloads).length, 64);
  assert.match(flows.at(-1).omitted, /budget/);
});

test('joined HTTP records only expose body previews when requested explicitly', () => {
  const base = { timestamp: 1800000000, flow_id: 328, src_ip: '192.168.1.14', dest_ip: '1.1.1.1' };
  const http = {
    ...base,
    event_type: 'http',
    http: { hostname: 'service.example.org' },
    request_body: { message: 'attached' },
  };
  const flow = { ...base, event_type: 'flow', flow: { bytes_toserver: 240 } };
  assert.match(read(http, flow).flows[0].payloads[0].text, /attached/);
  assert.doesNotMatch(
    JSON.stringify(parse([JSON.stringify(http) + '\n' + JSON.stringify(flow)])),
    /attached/,
  );
});
