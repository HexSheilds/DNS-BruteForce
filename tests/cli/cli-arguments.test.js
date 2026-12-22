'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { parseCliArgs, readDomainsFile } = require('../../src/discovery/dns/active/brute-force/static/index');

test('CLI accepts a single domain and method list', () => {
  assert.deepEqual(parseCliArgs(['example.com', 'passive,crunch', '--dynamic']), {
    domain: 'example.com', domainsFile: undefined, methods: ['passive', 'crunch'], dynamic: true, help: false
  });
});

test('CLI accepts domains-file and methods flags', () => {
  assert.deepEqual(parseCliArgs(['--domains-file', 'domains.txt', '--methods', 'passive,crunch']), {
    domain: undefined, domainsFile: 'domains.txt', methods: ['passive', 'crunch'], dynamic: false, help: false
  });
});

test('CLI rejects simultaneous single-domain and file input', () => {
  assert.throws(() => parseCliArgs(['example.com', '--domains-file', 'domains.txt']), /either a single domain or --domains-file/);
});

test('domains file ignores blanks/comments and deduplicates case-insensitively', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hs-domains-'));
  const file = path.join(dir, 'domains.txt');
  await fs.writeFile(file, '# targets\nExample.com\n\nexample.com\n test.org. \n');
  try {
    assert.deepEqual(await readDomainsFile(file), ['Example.com', 'test.org.']);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('CLI requires values for file and methods flags', () => {
  assert.throws(() => parseCliArgs(['--domains-file']), /requires a path/);
  assert.throws(() => parseCliArgs(['example.com', '--methods']), /requires a comma-separated method list/);
});
