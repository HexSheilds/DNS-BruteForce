
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const DynamicWordlistManager = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/wordlist-manager'
);

async function createTestEnvironment(t) {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-dynamic-wordlist-test-')
  );

  t.after(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  const configPath = path.join(tempDir, 'dynamic-dns-wordlists.json');

  const config = {
    sources: {
      altdns: {
        enabled: true,
        url: 'https://example.com/altdns.txt',
        output: 'sources/altdns/words.txt'
      },
      dnsgen: {
        enabled: true,
        url: 'https://example.com/dnsgen.txt',
        output: 'sources/dnsgen/words.txt'
      }
    },
    updatePolicy: {
      frequency: 'manual'
    },
    metadata: 'metadata.json'
  };

  await fs.writeFile(configPath, JSON.stringify(config, null, 2));

  return {
    tempDir,
    configPath,
    config
  };
}

test('DynamicWordlistManager loads and validates configuration', async t => {
  const env = await createTestEnvironment(t);

  const manager = new DynamicWordlistManager({
    projectRoot: env.tempDir,
    configPath: env.configPath
  });

  const config = manager.loadConfig();

  assert.equal(config.sources.altdns.enabled, true);
  assert.equal(config.sources.dnsgen.enabled, true);
  assert.equal('combined' in config, false);
  assert.equal(manager.validateConfig(), true);
});

test('DynamicWordlistManager rejects invalid HTTPS URLs', async t => {
  const env = await createTestEnvironment(t);

  env.config.sources.altdns.url = 'http://example.com/words.txt';

  await fs.writeFile(
    env.configPath,
    JSON.stringify(env.config, null, 2)
  );

  const manager = new DynamicWordlistManager({
    projectRoot: env.tempDir,
    configPath: env.configPath
  });

  assert.throws(
    () => manager.loadConfig(),
    /Invalid HTTPS URL: altdns/
  );
});

test('downloadSources downloads missing sources and reuses valid existing files', async t => {
  const env = await createTestEnvironment(t);

  const manager = new DynamicWordlistManager({
    projectRoot: env.tempDir,
    configPath: env.configPath
  });

  const altdnsPath = path.join(
    env.tempDir,
    env.config.sources.altdns.output
  );

  const dnsgenPath = path.join(
    env.tempDir,
    env.config.sources.dnsgen.output
  );

  await fs.mkdir(path.dirname(dnsgenPath), { recursive: true });
  await fs.writeFile(dnsgenPath, 'previous-dnsgen-content\n');

  const requestedSources = [];

  t.mock.method(globalThis, 'fetch', async url => {
    const requestedUrl = String(url);
    requestedSources.push(requestedUrl);

    if (requestedUrl.includes('altdns')) {
      return new Response('www\napi\n', {
        status: 200
      });
    }

    if (requestedUrl.includes('dnsgen')) {
      throw new Error('Simulated network failure');
    }

    throw new Error('Unexpected URL');
  });

  const results = await manager.downloadSources();

  assert.deepEqual(requestedSources, [env.config.sources.altdns.url]);

  assert.equal(results.length, 2);
  assert.equal(results[0].status, 'success');
  assert.equal(results[1].status, 'existing');
  assert.equal(results[1].downloaded, false);

  assert.equal(
    await fs.readFile(altdnsPath, 'utf8'),
    'www\napi\n'
  );

  assert.equal(
    await fs.readFile(dnsgenPath, 'utf8'),
    'previous-dnsgen-content\n'
  );
});

test('downloadSource preserves existing file and cleans temporary file on HTTP failure', async t => {
  const env = await createTestEnvironment(t);

  const manager = new DynamicWordlistManager({
    projectRoot: env.tempDir,
    configPath: env.configPath
  });

  const sourceConfig = env.config.sources.altdns;
  const outputPath = path.join(env.tempDir, sourceConfig.output);

  await fs.mkdir(path.dirname(outputPath), { recursive: true });
  await fs.writeFile(outputPath, 'previous-content\n');

  t.mock.method(globalThis, 'fetch', async () => {
    return new Response('Service unavailable', {
      status: 503
    });
  });

  await assert.rejects(
    manager.downloadSource('altdns', sourceConfig),
    /HTTP 503 for altdns/
  );

  assert.equal(
    await fs.readFile(outputPath, 'utf8'),
    'previous-content\n'
  );

  const files = await fs.readdir(path.dirname(outputPath));

  assert.deepEqual(files, ['words.txt']);
});
