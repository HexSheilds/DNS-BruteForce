'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const ShuffleDnsRunner = require(
  '../../../../../../src/discovery/dns/active/brute-force/static/runners/shuffle-dns-runner'
);

async function createTestEnvironment(t, stderrMessage) {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-shuffledns-test-')
  );

  t.after(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  const resolverPath = path.join(tempDir, 'resolvers.txt');
  const wordlistPath = path.join(tempDir, 'wordlist.txt');
  const binaryPath = path.join(tempDir, 'fake-shuffledns');

  await fs.writeFile(resolverPath, '8.8.8.8\n');
  await fs.writeFile(wordlistPath, 'www\n');

  await fs.writeFile(
    binaryPath,
    `#!/bin/sh\nprintf '%s\\n' '${stderrMessage}' >&2\nexit 0\n`,
    { mode: 0o755 }
  );

  return {
    tempDir,
    resolverPath,
    wordlistPath,
    binaryPath
  };
}

test('ShuffleDnsRunner marks explicit tool errors as failed', async t => {
  const env = await createTestEnvironment(
    t,
    '[ERR] Could not create massdns client'
  );

  const runner = new ShuffleDnsRunner({
    binary: env.binaryPath,
    retries: 1
  });

  const result = await runner.run({
    mode: 'bruteforce',
    domain: 'example.com',
    resolverPath: env.resolverPath,
    wordlistPath: env.wordlistPath,
    outputPath: path.join(env.tempDir, 'resolved.txt'),
    logPath: path.join(env.tempDir, 'runner.log')
  });

  assert.equal(result.exitCode, 0);
  assert.equal(result.status, 'failed');

  const log = await fs.readFile(result.logPath, 'utf8');
  assert.match(log, /Status: failed/);
});

test('ShuffleDnsRunner keeps non-error stderr messages successful', async t => {
  const env = await createTestEnvironment(
    t,
    '[WRN] This is a warning'
  );

  const runner = new ShuffleDnsRunner({
    binary: env.binaryPath,
    retries: 1
  });

  const result = await runner.run({
    mode: 'bruteforce',
    domain: 'example.com',
    resolverPath: env.resolverPath,
    wordlistPath: env.wordlistPath,
    outputPath: path.join(env.tempDir, 'resolved.txt'),
    logPath: path.join(env.tempDir, 'runner.log')
  });

  assert.equal(result.exitCode, 0);
  assert.equal(result.status, 'success');
});
