'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const DynamicWordlistCoordinator = require('../../../../../../src/discovery/dns/active/brute-force/dynamic/dynamic-wordlist-manager');

async function createEnvironment(t) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dnsbf-dynamic-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const config = {
    sources: {
      altdns: { enabled: true, url: 'https://example.test/altdns.txt', output: 'wordlists/altdns.txt' },
      dnsgen: { enabled: true, url: 'https://example.test/dnsgen.txt', output: 'wordlists/dnsgen.txt' }
    },
    updatePolicy: { frequency: 'manual' },
    metadata: 'metadata.json'
  };
  const configPath = path.join(root, 'dynamic-dns-wordlists.json');
  await fs.writeFile(configPath, JSON.stringify(config));
  const coordinator = new DynamicWordlistCoordinator({ projectRoot: root, configPath });
  return { root, config, coordinator };
}

function mockDownloads(t, coordinator, failed = []) {
  t.mock.method(coordinator.wordlistManager, 'downloadSources', async function () {
    const results = [];
    for (const [name, source] of Object.entries(this.config.sources)) {
      if (!source.enabled) continue;
      const outputPath = path.resolve(this.projectRoot, source.output);
      if (failed.includes(name)) {
        results.push({ source: name, status: 'failed', error: `failed ${name}` });
      } else {
        await fs.mkdir(path.dirname(outputPath), { recursive: true });
        await fs.writeFile(outputPath, `${name}\n`);
        results.push({ source: name, status: 'success', outputPath });
      }
    }
    return results;
  });
}

test('Dynamic coordinator downloads and preserves AltDNS and DNSGen wordlists separately', async t => {
  const env = await createEnvironment(t);
  mockDownloads(t, env.coordinator);
  const result = await env.coordinator.run();
  assert.equal(result.status, 'success');
  assert.equal(result.downloads.length, 2);
  const paths = env.coordinator.getSourcePaths();
  assert.notEqual(paths.altdns, paths.dnsgen);
  assert.equal('combined' in paths, false);
  assert.equal(await fs.readFile(paths.altdns, 'utf8'), 'altdns\n');
  assert.equal(await fs.readFile(paths.dnsgen, 'utf8'), 'dnsgen\n');
});

test('Dynamic coordinator fails closed if any required source wordlist cannot be prepared', async t => {
  const env = await createEnvironment(t);
  mockDownloads(t, env.coordinator, ['dnsgen']);
  const result = await env.coordinator.run();
  assert.equal(result.status, 'failed');
  assert.equal(result.phase, 'download');
  assert.equal(result.downloads.filter(item => item.status === 'failed').length, 1);
});

test('Dynamic coordinator rejects configurations with no enabled sources', async t => {
  const env = await createEnvironment(t);
  env.config.sources.altdns.enabled = false;
  env.config.sources.dnsgen.enabled = false;
  await fs.writeFile(path.join(env.root, 'dynamic-dns-wordlists.json'), JSON.stringify(env.config));
  const result = await env.coordinator.run();
  assert.equal(result.status, 'failed');
  assert.equal(result.phase, 'validation');
});
