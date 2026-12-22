'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');

const DynamicInputBuilder = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/dynamic-input-builder'
);

test('always merges Static and Passive Resolved regardless of discovery count', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-'));

  try {
    const staticPath = path.join(dir, 'static.txt');
    const passivePath = path.join(dir, 'passive.txt');
    const outputPath = path.join(dir, 'input.txt');

    await fs.writeFile(staticPath, 'static.example.com\nshared.example.com\n');
    await fs.writeFile(passivePath, 'passive.example.com\nshared.example.com\n');

    const result = await new DynamicInputBuilder().build({
      staticPath,
      passivePath,
      passiveDiscoveredCount: 324,
      outputPath
    });

    assert.equal(result.status, 'success');
    assert.equal(result.staticCount, 2);
    assert.equal(result.passiveCount, 2);
    assert.equal(result.inputCount, 3);
    assert.equal(result.passiveInputIncluded, true);

    assert.equal(
      await fs.readFile(outputPath, 'utf8'),
      'passive.example.com\nshared.example.com\nstatic.example.com\n'
    );
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('uses Passive Resolved even when Static input is absent', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-'));

  try {
    const passivePath = path.join(dir, 'passive.txt');
    const outputPath = path.join(dir, 'input.txt');

    await fs.writeFile(passivePath, 'one.example.com\ntwo.example.com\n');

    const result = await new DynamicInputBuilder().build({
      staticPath: path.join(dir, 'missing-static.txt'),
      passivePath,
      passiveDiscoveredCount: 324,
      outputPath
    });

    assert.equal(result.status, 'success');
    assert.equal(result.staticCount, 0);
    assert.equal(result.passiveCount, 2);
    assert.equal(result.inputCount, 2);
    assert.equal(result.passiveInputIncluded, true);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('uses Static input when Passive file is absent', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-'));

  try {
    const staticPath = path.join(dir, 'static.txt');
    const outputPath = path.join(dir, 'input.txt');

    await fs.writeFile(staticPath, 'static.example.com\n');

    const result = await new DynamicInputBuilder().build({
      staticPath,
      passivePath: path.join(dir, 'missing-passive.txt'),
      outputPath
    });

    assert.equal(result.status, 'success');
    assert.equal(result.staticCount, 1);
    assert.equal(result.passiveCount, 0);
    assert.equal(result.inputCount, 1);
    assert.equal(result.passiveInputIncluded, false);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('normalizes and deduplicates both input sources', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-'));

  try {
    const staticPath = path.join(dir, 'static.txt');
    const passivePath = path.join(dir, 'passive.txt');
    const outputPath = path.join(dir, 'input.txt');

    await fs.writeFile(staticPath, 'WWW.Example.COM.\napi.example.com\n');
    await fs.writeFile(passivePath, 'www.example.com\nMAIL.Example.COM.\n');

    const result = await new DynamicInputBuilder().build({
      staticPath,
      passivePath,
      outputPath
    });

    assert.equal(result.inputCount, 3);
    assert.equal(
      await fs.readFile(outputPath, 'utf8'),
      'api.example.com\nmail.example.com\nwww.example.com\n'
    );
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('returns no_results when both input files are absent or empty', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-'));

  try {
    const result = await new DynamicInputBuilder().build({
      staticPath: path.join(dir, 'missing-static.txt'),
      passivePath: path.join(dir, 'missing-passive.txt'),
      outputPath: path.join(dir, 'input.txt')
    });

    assert.equal(result.status, 'no_results');
    assert.equal(result.inputCount, 0);
    assert.equal(result.passiveInputIncluded, false);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
