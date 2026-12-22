'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const FinalInventoryBuilder = require('../../../../../../src/discovery/dns/active/brute-force/static/final-inventory-builder');

test('FinalInventoryBuilder merges Passive, Static and Dynamic inventory with provenance', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dns-final-inventory-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const write = async (name, content) => {
    const file = path.join(root, name);
    await fs.writeFile(file, content, 'utf8');
    return file;
  };

  const files = {
    staticCombined: await write('static-resolved.txt', 'www.example.com\n'),
    dynamicResolved: await write('dynamic-resolved.txt', 'api.example.com\n'),
    altdnsCandidates: await write('altdns.txt', 'api.example.com\nnew.example.com\n'),
    dnsgenCandidates: await write('dnsgen.txt', 'api.example.com\nother.example.com\n')
  };
  const wordlists = {
    combinedPath: await write('static-wordlist.txt', 'www\nadmin\n'),
    assetnotePath: await write('assetnote.txt', 'www\nadmin\n'),
    crunchPath: await write('crunch.txt', 'admin\n')
  };
  const finalPath = await write('final.txt', 'www.example.com\napi.example.com\n');
  const builder = new FinalInventoryBuilder();

  const inventory = await builder.build({
    domain: 'example.com',
    validation: {
      selectedMethods: ['assetnote', 'crunch'],
      config: { dynamic: { enabled: true } },
      wordlists
    },
    workspace: { files },
    passiveCandidates: [{
      hostname: 'passive.example.com',
      dns: { status: 'unresolved' },
      sources: ['Subfinder']
    }],
    stages: {
      staticCombined: { status: 'success' },
      dynamic: { status: 'success', resolution: { status: 'success' } }
    },
    collected: {
      provenance: { 'www.example.com': ['StaticCombined', 'Assetnote'] },
      dynamic: { provenance: { 'api.example.com': ['AltDNS', 'DNSGen'] } }
    },
    finalPath
  });

  const byName = new Map(inventory.items.map(item => [item.hostname, item]));
  assert.deepEqual(inventory.counts, {
    discovered: 6,
    resolved: 2,
    unresolved: 4,
    notChecked: 0
  });
  assert.deepEqual(byName.get('www.example.com').sources, ['StaticCombined', 'Assetnote']);
  assert.deepEqual(byName.get('admin.example.com').sources, ['StaticCombined', 'Assetnote', 'Crunch']);
  assert.deepEqual(byName.get('api.example.com').sources, ['AltDNS', 'DNSGen']);
  assert.equal(byName.get('new.example.com').dns.status, 'unresolved');
  assert.equal(byName.get('other.example.com').dns.status, 'unresolved');
  assert.equal(byName.get('passive.example.com').dns.status, 'unresolved');

  const outputFiles = {
    finalInventoryJson: path.join(root, 'final-inventory.json'),
    finalResolvedInventory: path.join(root, 'final-resolved.txt'),
    finalUnresolved: path.join(root, 'final-unresolved.txt'),
    finalNotChecked: path.join(root, 'final-not-checked.txt')
  };
  await builder.write({ inventory, files: outputFiles, rootDir: root });
  const persisted = JSON.parse(await fs.readFile(outputFiles.finalInventoryJson, 'utf8'));
  assert.equal(persisted.length, inventory.counts.discovered);
  assert.equal(await fs.readFile(outputFiles.finalResolvedInventory, 'utf8'), 'api.example.com\nwww.example.com\n');
  assert.match(await fs.readFile(outputFiles.finalUnresolved, 'utf8'), /admin\.example\.com/);
  assert.equal(await fs.readFile(outputFiles.finalNotChecked, 'utf8'), '');
});

test('FinalInventoryBuilder marks candidates not checked when their resolver stage did not complete', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dns-final-inventory-partial-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const write = async (name, content) => {
    const file = path.join(root, name);
    await fs.writeFile(file, content, 'utf8');
    return file;
  };
  const builder = new FinalInventoryBuilder();
  const inventory = await builder.build({
    domain: 'example.com',
    validation: {
      selectedMethods: ['crunch'],
      config: { dynamic: { enabled: true } },
      wordlists: {
        combinedPath: await write('static.txt', 'admin\n'),
        crunchPath: await write('crunch.txt', 'admin\n')
      }
    },
    workspace: {
      files: {
        staticCombined: await write('static-resolved.txt', ''),
        dynamicResolved: await write('dynamic-resolved.txt', ''),
        altdnsCandidates: await write('altdns.txt', 'new.example.com\n'),
        dnsgenCandidates: await write('dnsgen.txt', '')
      }
    },
    stages: {
      staticCombined: { status: 'partial_success' },
      dynamic: { status: 'partial_success', resolution: { status: 'failed' } }
    },
    collected: {},
    finalPath: await write('final.txt', '')
  });

  assert.equal(inventory.counts.notChecked, 2);
  assert.equal(inventory.items.find(item => item.hostname === 'admin.example.com').dns.status, 'not_checked');
  assert.equal(inventory.items.find(item => item.hostname === 'new.example.com').dns.status, 'not_checked');
});
