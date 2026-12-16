import test from 'node:test';
import assert from 'node:assert/strict';
import { REPUTATION } from '../web/reputation.js';
import { lookup, PURPOSES, validateEntries } from '../web/reputation.js';

const source = 'https://example.com/privacy';

test('lookup matches exact hosts, subdomains and case-insensitively with dot boundaries', () => {
  assert.equal(lookup('google-analytics.com').suffix, 'google-analytics.com');
  assert.equal(lookup('www.google-analytics.com').suffix, 'google-analytics.com');
  assert.equal(lookup('region1.app.google-analytics.com').purpose, 'analytics');
  assert.equal(lookup('WWW.Google-Analytics.COM.').suffix, 'google-analytics.com');
  assert.equal(lookup('notgoogle-analytics.com'), null);
  assert.equal(lookup('google-analytics.com.example'), null);
  assert.equal(lookup('xgoogle-analytics.com'), null);
});

test('lookup picks the longest matching suffix', () => {
  const hit = lookup('time.google.com');
  assert.equal(hit.suffix, 'time.google.com');
  assert.equal(hit.purpose, 'time');
  assert.equal(lookup('www.google.com').suffix, 'google.com');
});

test('IP literals, hosts without dots and junk input return null without throwing', () => {
  for (const value of [
    '8.8.8.8',
    '203.0.113.5',
    'localhost',
    '',
    null,
    undefined,
    42,
    {},
    'bad host.example',
    'host:443',
    'https://google.com/',
    '::1',
  ])
    assert.equal(lookup(value), null, String(value));
  assert.equal(lookup('google.com', 'not-an-array').suffix, 'google.com');
  assert.equal(lookup('google.com', [null, 1, 'x']).suffix, 'google.com');
});

test('overlay entries win ties and longer matches, while invalid overlay entries are ignored', () => {
  const same = [{ suffix: 'google-analytics.com', owner: 'Local owner', purpose: 'other', source }];
  assert.equal(lookup('www.google-analytics.com', same).owner, 'Local owner');
  assert.equal(lookup('www.google-analytics.com', same).purpose, 'other');

  const longer = [{ suffix: 'analytics.google.com', owner: 'Local analytics', purpose: 'analytics', source }];
  assert.equal(lookup('analytics.google.com', longer).owner, 'Local analytics');
  assert.equal(lookup('other.google.com', longer).suffix, 'google.com');

  const invalid = [
    { suffix: 'google-analytics.com', owner: '', purpose: 'analytics', source },
    { suffix: 'google-analytics.com', owner: 'X', purpose: 'bogus', source },
    { suffix: 'google-analytics.com', owner: 'X', purpose: 'analytics', source: 'not a url' },
    { suffix: '*.google-analytics.com', owner: 'X', purpose: 'analytics', source },
    { suffix: '.google-analytics.com', owner: 'X', purpose: 'analytics', source },
    { suffix: 'google-analytics.com', owner: 'X', purpose: 'analytics' },
    null,
  ];
  assert.equal(lookup('google-analytics.com', invalid).owner, 'Google');
  assert.equal(lookup('google-analytics.com', null).owner, 'Google');
  assert.deepEqual(validateEntries(invalid), []);
  assert.deepEqual(
    validateEntries([
      { suffix: 'Example.COM', owner: ' Example ', purpose: 'other', source: source + ' ' },
      { suffix: 'example.com', owner: 'Second', purpose: 'other', source },
    ]),
    [{ suffix: 'example.com', owner: 'Example', purpose: 'other', source }],
  );
  assert.equal(validateEntries(REPUTATION.concat(REPUTATION), 2000).length, REPUTATION.length);
  assert.equal(validateEntries(REPUTATION, 5).length, 5);
});

test('repeated lookups with a cached overlay stay correct and keep precedence', () => {
  const same = [{ suffix: 'google-analytics.com', owner: 'Local owner', purpose: 'other', source }];
  for (let i = 0; i < 3; i++) {
    const hit = lookup('region1.app.google-analytics.com', same);
    assert.equal(hit.owner, 'Local owner');
    assert.equal(hit.purpose, 'other');
    assert.equal(hit.suffix, 'google-analytics.com');
    // a longer seed suffix still beats the shorter overlay
    assert.equal(lookup('time.google.com', same).suffix, 'time.google.com');
    assert.equal(lookup('time.google.com', same).purpose, 'time');
    // seed lookups are unaffected
    assert.equal(lookup('www.google.com', same).suffix, 'google.com');
    // a different overlay array is validated on its own identity
    const other = [{ suffix: 'google-analytics.com', owner: 'Second', purpose: 'analytics', source }];
    assert.equal(lookup('www.google-analytics.com', other).owner, 'Second');
  }
  // overlay suffix longer than the seed's longest match also wins
  const deep = [{ suffix: 'region1.app.google-analytics.com', owner: 'Deep', purpose: 'telemetry', source }];
  assert.equal(lookup('region1.app.google-analytics.com', deep).owner, 'Deep');
  // invalid overlay entries are still ignored on the cached path
  const mixed = [
    { suffix: 'google-analytics.com', owner: '', purpose: 'analytics', source },
    { suffix: 'google-analytics.com', owner: 'Good', purpose: 'analytics', source },
  ];
  assert.equal(lookup('www.google-analytics.com', mixed).owner, 'Good');
  assert.equal(lookup('www.google-analytics.com', mixed).owner, 'Good');
  assert.equal(lookup('www.google-analytics.com', null).owner, 'Google');
  assert.equal(lookup('google-analytics.com', 'not-an-array').suffix, 'google-analytics.com');
});

test('seed reputation data is well formed and covers at least eight purposes', () => {
  const valid = validateEntries(REPUTATION, REPUTATION.length);
  assert.ok(REPUTATION.length >= 120, 'expected at least 120 entries, got ' + REPUTATION.length);
  assert.equal(valid.length, REPUTATION.length, 'every seed entry must be valid');
  const suffixes = REPUTATION.map((e) => e.suffix);
  assert.equal(new Set(suffixes).size, suffixes.length, 'suffixes must be unique');
  const purposes = new Set(REPUTATION.map((e) => e.purpose));
  assert.ok(purposes.size >= 8, 'expected at least 8 purposes, got ' + purposes.size);
  for (const entry of REPUTATION) {
    assert.match(entry.suffix, /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)+$/);
    assert.ok(PURPOSES.includes(entry.purpose), entry.suffix);
    for (const field of ['owner', 'source', 'purpose', 'suffix'])
      assert.ok(typeof entry[field] === 'string' && entry[field].trim(), field);
    assert.ok(!/[*:/]/.test(entry.suffix), entry.suffix);
    assert.match(entry.source, /^https:\/\/\S+$/);
  }
});
