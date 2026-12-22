'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const ResultCollector = require('../../../../../../src/discovery/dns/active/brute-force/static/result-collector');

test('ResultCollector reports discovered and resolved passive counts separately', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-result-collector-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const subfinder = path.join(root, 'subfinder.txt');
  const findomain = path.join(root, 'findomain.txt');
  const passiveResolved = path.join(root, 'passive-resolved.txt');
  const finalPath = path.join(root, 'final.txt');
  await fs.writeFile(subfinder, Array.from({ length: 181 }, (_, i) => `host${i}.example.com`).join('\n') + '\n');
  await fs.writeFile(findomain, '', 'utf8');
  await fs.writeFile(passiveResolved, Array.from({ length: 71 }, (_, i) => `host${i}.example.com`).join('\n') + '\n');

  const result = await new ResultCollector().collect({
    passivePath: passiveResolved,
    passiveSourcePaths: { Subfinder: subfinder, Findomain: findomain },
    passiveToolResults: {
      subfinder: { status: 'success', executionStatus: 'success' },
      findomain: { status: 'no_results', executionStatus: 'success' }
    },
    finalPath
  });

  assert.equal(result.sourceStats.Subfinder.discoveredCount, 181);
  assert.equal(result.sourceStats.Subfinder.resolvedCount, 71);
  assert.equal(result.sourceStats.Subfinder.unresolvedCount, 110);
  assert.equal(result.sourceStats.Subfinder.count, 71);
  assert.equal(result.sourceStats.Findomain.status, 'no_results');
  assert.equal(result.sourceStats.Findomain.executionStatus, 'success');
  assert.equal(result.sourceStats.passive.discoveredCount, 181);
  assert.equal(result.sourceStats.passive.resolvedCount, 71);
  assert.equal(result.sourceStats.passive.unresolvedCount, 110);
  assert.equal(result.totalUnique, 71);
});
