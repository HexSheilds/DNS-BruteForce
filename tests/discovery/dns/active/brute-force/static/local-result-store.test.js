'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const LocalResultStore = require('../../../../../../src/discovery/dns/active/brute-force/static/local-result-store');

test('LocalResultStore preserves unresolved candidates and updates their DNS state', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-local-results-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const store = new LocalResultStore(path.join(root, 'dns-subdomains.json'));
  assert.deepEqual([...await store.getKnownSubdomains('example.com')], []);
  await store.saveRun({ domain: 'example.com', runId: 'run-1', candidates: [
    { hostname: 'missing.example.com', dns: { status: 'unresolved' }, sources: ['Subfinder'] }
  ] });
  assert.deepEqual([...await store.getKnownSubdomains('example.com')], ['missing.example.com']);
  await store.saveRun({ domain: 'example.com', runId: 'run-2', candidates: [
    { hostname: 'missing.example.com', dns: { status: 'resolved' }, sources: ['Findomain'] }
  ] });
  const data = JSON.parse(await fs.readFile(path.join(root, 'dns-subdomains.json'), 'utf8'));
  assert.equal(data.entries.length, 1);
  assert.equal(data.entries[0].dns.status, 'resolved');
  assert.deepEqual(data.entries[0].sources, ['Findomain', 'Subfinder']);
  assert.deepEqual(data.entries[0].runs, ['run-1', 'run-2']);
});
