'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const DnsWordlistManager = require('../../src/wordlists/dns/dns-wordlist-manager');

test('Static wordlist merge deduplicates entries case-insensitively', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dnsbf-static-merge-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const assetnote = path.join(root, 'assetnote.txt');
  const crunch = path.join(root, 'crunch.txt');
  const output = path.join(root, 'combined', 'static.txt');
  await fs.writeFile(assetnote, 'www.example.com\nAPI.example.com\n');
  await fs.writeFile(crunch, 'api.example.com\nmail.example.com\n');
  const manager = new DnsWordlistManager();
  const result = await manager.mergeStaticWordlists([assetnote, crunch], output);
  assert.equal(result.sourceCount, 2);
  assert.equal(result.nonEmptyLines, 3);
  assert.deepEqual((await fs.readFile(output, 'utf8')).trim().split(/\r?\n/).map(x => x.toLowerCase()).sort(), [
    'api.example.com', 'mail.example.com', 'www.example.com'
  ]);
});
