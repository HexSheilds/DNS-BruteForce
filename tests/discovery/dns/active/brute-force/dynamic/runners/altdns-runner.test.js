'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');

const AltDnsRunner = require(
  '../../../../../../../src/discovery/dns/active/brute-force/dynamic/runners/altdns-runner'
);

test('AltDnsRunner executes AltDNS and stores its output and log', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-altdns-test-')
  );

  try {
    const inputPath = path.join(tempDir, 'static-resolved.txt');
    const outputPath = path.join(tempDir, 'altdns-candidates.txt');
    const logPath = path.join(tempDir, 'altdns.log');
    const mockBinary = path.join(tempDir, 'mock-altdns');

    await fs.writeFile(inputPath, 'example.com\napi.example.com\n');

    await fs.writeFile(
      mockBinary,
      [
        '#!/bin/sh',
        'output=""',
        'input=""',
        'while [ "$#" -gt 0 ]; do',
        '  case "$1" in',
        '    -o) shift; output="$1" ;;',
        '    -i) shift; input="$1" ;;',
        '  esac',
        '  shift',
        'done',
        'if [ -z "$output" ] || [ -z "$input" ]; then exit 2; fi',
        'cat "$input" > "$output"',
        'echo "dev.example.com" >> "$output"',
        'echo "Mock AltDNS completed"',
        ''
      ].join('\n')
    );

    await fs.chmod(mockBinary, 0o755);

    const runner = new AltDnsRunner({ binary: mockBinary });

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
    assert.match(log, /Mock AltDNS completed/);
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
