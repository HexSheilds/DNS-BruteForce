'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');

const DynamicCandidateCombiner = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/dynamic-candidate-combiner'
);

test('combines AltDNS before dnsgen without normalization or deduplication', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-combiner-test-')
  );

  try {
    const altdnsPath = path.join(tempDir, 'altdns.txt');
    const dnsgenPath = path.join(tempDir, 'dnsgen.txt');
    const outputPath = path.join(tempDir, 'combined.txt');

    await fs.writeFile(altdnsPath, 'API.example.com\napi.example.com');
    await fs.writeFile(dnsgenPath, 'api.example.com\nDev.example.com\n');

    const combiner = new DynamicCandidateCombiner();

    const result = await combiner.combine({
      altdnsPath,
      dnsgenPath,
      outputPath
    });

    const combined = await fs.readFile(outputPath, 'utf8');

    assert.equal(result.status, 'success');
    assert.equal(
      combined,
      'API.example.com\napi.example.com\napi.example.com\nDev.example.com\n'
    );
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
