'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');

const DnsgenRunner = require(
  '../../../../../../../src/discovery/dns/active/brute-force/dynamic/runners/dnsgen-runner'
);

test('DnsgenRunner generates candidates and stores output and log', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-dnsgen-test-')
  );

  try {
    const inputPath = path.join(tempDir, 'static-resolved.txt');
    const outputPath = path.join(tempDir, 'dnsgen-candidates.txt');
    const logPath = path.join(tempDir, 'dnsgen.log');
    const mockBinary = path.join(tempDir, 'mock-dnsgen');

    await fs.writeFile(inputPath, 'example.com\napi.example.com\n');

    await fs.writeFile(
      mockBinary,
      [
        '#!/bin/sh',
        'input=""',
        'for arg in "$@"; do input="$arg"; done',
        'if [ -z "$input" ]; then exit 2; fi',
        'cat "$input"',
        'echo "dev.example.com"',
        'echo "Mock dnsgen completed" >&2',
        ''
      ].join('\n')
    );

    await fs.chmod(mockBinary, 0o755);

    const runner = new DnsgenRunner({ binary: mockBinary });

    const result = await runner.run({
      inputPath,
      outputPath,
      logPath
    });

    assert.equal(result.status, 'success');
    assert.equal(result.outputPath, outputPath);
    assert.ok(result.sizeBytes > 0);

    const output = await fs.readFile(outputPath, 'utf8');
    const log = await fs.readFile(logPath, 'utf8');

    assert.match(output, /dev\.example\.com/);
    assert.match(log, /Mock dnsgen completed/);
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
