'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const Generator = require(
  '../../../../../../src/discovery/dns/active/brute-force/static/takeover-handoff-generator'
);

test('handoff preserves every inventory host and DNS evidence', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'takeover-handoff-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const generator = new Generator();

  const inventory = {
    items: [
      {
        hostname: 'api.example.com',
        dns: { status: 'resolved' },
        sources: ['Subfinder']
      },
      {
        hostname: 'old.example.com',
        dns: { status: 'unresolved' },
        sources: ['Findomain']
      },
      {
        hostname: 'new.example.com',
        dns: { status: 'not_checked' },
        sources: ['DNSGen']
      }
    ]
  };

  const dnsRecordsReport = {
    hostnameCount: 1,
    results: [{
      hostname: 'api.example.com',
      records: {
        CNAME: [{ value: 'target.example.net' }]
      },
      cnameChain: [{ source: 'api.example.com', target: 'target.example.net' }],
      cnameAnalysis: {
        terminalTarget: 'target.example.net',
        termination: 'no_cname'
      }
    }]
  };

  const handoff = generator.build({
    domain: 'example.com',
    runId: 'test-run',
    overallStatus: 'success',
    inventory,
    dnsRecordsReport,
    dnsEnumerationStatus: 'success'
  });

  assert.equal(handoff.schemaVersion, 1);
  assert.equal(handoff.contract, 'subdomain-takeover-handoff');
  assert.equal(handoff.overallStatus, 'success');
  assert.equal(handoff.hosts.length, 3);

  assert.deepEqual(handoff.counts, {
    discovered: 3,
    resolved: 1,
    unresolved: 1,
    notChecked: 1
  });

  const byName = new Map(handoff.hosts.map(host => [host.hostname, host]));

  assert.equal(byName.get('api.example.com').dnsEnumeration.status, 'completed');
  assert.equal(
    byName.get('api.example.com').dnsEnumeration.cnameChain[0].target,
    'target.example.net'
  );

  assert.equal(byName.get('old.example.com').dnsEnumeration.status, 'not_run');
  assert.equal(byName.get('new.example.com').dnsEnumeration.status, 'not_run');

  assert.equal(
    Object.hasOwn(byName.get('api.example.com'), 'takeoverStatus'),
    false
  );

  const outputPath = path.join(root, 'takeover-handoff.json');
  await generator.write({ handoff, outputPath });

  const persisted = JSON.parse(await fs.readFile(outputPath, 'utf8'));
  assert.equal(persisted.hosts.length, 3);
  assert.equal(persisted.counts.unresolved, 1);
});

test('handoff does not turn failed or partial Phase 1 into success', () => {
  const generator = new Generator();

  for (const status of ['partial_success', 'failed', 'no_results']) {
    const handoff = generator.build({
      domain: 'example.com',
      runId: 'status-test',
      overallStatus: status,
      inventory: { items: [] }
    });

    assert.equal(handoff.overallStatus, status);
  }
});
