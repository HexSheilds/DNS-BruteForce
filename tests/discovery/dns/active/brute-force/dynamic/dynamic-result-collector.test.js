'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');

const DynamicResultCollector = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/dynamic-result-collector'
);

test('collects new dynamic subdomains and merges unique results', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-result-collector-')
  );

  try {
    const staticPath = path.join(tempDir, 'static.txt');
    const dynamicPath = path.join(tempDir, 'dynamic.txt');
    const newPath = path.join(tempDir, 'new-subdomains.txt');
    const finalPath = path.join(tempDir, 'final.txt');

    await fs.writeFile(
      staticPath,
      'api.example.com\nwww.example.com\n'
    );

    await fs.writeFile(
      dynamicPath,
      'API.example.com\ndev.example.com\nstage.example.com\ndev.example.com\n'
    );

    const collector = new DynamicResultCollector();

    const result = await collector.collect({
      staticPath,
      dynamicPath,
      newSubdomainsPath: newPath,
      finalPath
    });

    const newResults = await fs.readFile(newPath, 'utf8');
    const finalResults = await fs.readFile(finalPath, 'utf8');

    assert.equal(result.status, 'success');
    assert.equal(result.staticCount, 2);
    assert.equal(result.dynamicCount, 3);
    assert.equal(result.newCount, 2);
    assert.equal(result.finalCount, 4);

    assert.equal(
      newResults,
      'dev.example.com\nstage.example.com\n'
    );

    assert.equal(
      finalResults,
      'api.example.com\ndev.example.com\nstage.example.com\nwww.example.com\n'
    );
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
test('preserves static results when dynamic results are empty', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-empty-dynamic-')
  );

  try {
    const staticPath = path.join(tempDir, 'static.txt');
    const dynamicPath = path.join(tempDir, 'dynamic.txt');
    const newPath = path.join(tempDir, 'new-subdomains.txt');
    const finalPath = path.join(tempDir, 'final.txt');

    await fs.writeFile(
      staticPath,
      'api.example.com\nwww.example.com\n'
    );

    await fs.writeFile(dynamicPath, '');

    const collector = new DynamicResultCollector();

    const result = await collector.collect({
      staticPath,
      dynamicPath,
      newSubdomainsPath: newPath,
      finalPath
    });

    assert.equal(result.status, 'success');
    assert.equal(result.staticCount, 2);
    assert.equal(result.dynamicCount, 0);
    assert.equal(result.newCount, 0);
    assert.equal(result.finalCount, 2);

    assert.equal(await fs.readFile(newPath, 'utf8'), '');

    assert.equal(
      await fs.readFile(finalPath, 'utf8'),
      'api.example.com\nwww.example.com\n'
    );
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});

test('merges Static, Passive and Dynamic results without losing any source', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-three-source-')
  );

  try {
    const staticPath = path.join(tempDir, 'static.txt');
    const passivePath = path.join(tempDir, 'passive.txt');
    const dynamicPath = path.join(tempDir, 'dynamic.txt');

    const staticOnlyPath = path.join(tempDir, 'static-only.txt');
    const passiveOnlyPath = path.join(tempDir, 'passive-only.txt');
    const newPath = path.join(tempDir, 'dynamic-only.txt');
    const commonPath = path.join(tempDir, 'common.txt');
    const finalPath = path.join(tempDir, 'final.txt');

    await fs.writeFile(staticPath, 'a.example.com\nb.example.com\n');
    await fs.writeFile(passivePath, 'b.example.com\nc.example.com\n');
    await fs.writeFile(
      dynamicPath,
      'c.example.com\nd.example.com\ne.example.com\n'
    );

    const collector = new DynamicResultCollector();

    const result = await collector.collect({
      staticPath,
      passivePath,
      dynamicPath,
      staticOnlyPath,
      passiveOnlyPath,
      newSubdomainsPath: newPath,
      commonPath,
      finalPath
    });

    assert.equal(result.staticCount, 2);
    assert.equal(result.passiveCount, 2);
    assert.equal(result.baselineCount, 3);
    assert.equal(result.dynamicCount, 3);

    assert.equal(result.staticOnlyCount, 2);
    assert.equal(result.passiveOnlyCount, 1);
    assert.equal(result.dynamicOnlyCount, 2);
    assert.equal(result.commonCount, 1);

    assert.equal(result.combinedCount, 5);
    assert.equal(result.newCount, 2);
    assert.equal(result.finalCount, 5);

    assert.equal(
      await fs.readFile(staticOnlyPath, 'utf8'),
      'a.example.com\nb.example.com\n'
    );

    assert.equal(
      await fs.readFile(passiveOnlyPath, 'utf8'),
      'b.example.com\n'
    );

    assert.equal(
      await fs.readFile(newPath, 'utf8'),
      'd.example.com\ne.example.com\n'
    );

    assert.equal(
      await fs.readFile(commonPath, 'utf8'),
      'c.example.com\n'
    );

    assert.equal(
      await fs.readFile(finalPath, 'utf8'),
      'a.example.com\nb.example.com\nc.example.com\nd.example.com\ne.example.com\n'
    );
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});

test('treats a missing Passive input file as empty', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-missing-passive-')
  );

  try {
    const staticPath = path.join(tempDir, 'static.txt');
    const dynamicPath = path.join(tempDir, 'dynamic.txt');
    const newPath = path.join(tempDir, 'new.txt');
    const finalPath = path.join(tempDir, 'final.txt');

    await fs.writeFile(staticPath, 'api.example.com\n');
    await fs.writeFile(dynamicPath, 'dev.example.com\n');

    const collector = new DynamicResultCollector();

    const result = await collector.collect({
      staticPath,
      passivePath: path.join(tempDir, 'missing-passive.txt'),
      dynamicPath,
      newSubdomainsPath: newPath,
      finalPath
    });

    assert.equal(result.status, 'success');
    assert.equal(result.staticCount, 1);
    assert.equal(result.passiveCount, 0);
    assert.equal(result.dynamicOnlyCount, 1);
    assert.equal(result.finalCount, 2);

    assert.equal(
      await fs.readFile(finalPath, 'utf8'),
      'api.example.com\ndev.example.com\n'
    );
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});

test('preserves Static and Passive results when Dynamic results are empty', async () => {
  const tempDir = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-empty-dynamic-three-source-')
  );

  try {
    const staticPath = path.join(tempDir, 'static.txt');
    const passivePath = path.join(tempDir, 'passive.txt');
    const dynamicPath = path.join(tempDir, 'dynamic.txt');
    const newPath = path.join(tempDir, 'new.txt');
    const passiveOnlyPath = path.join(tempDir, 'passive-only.txt');
    const finalPath = path.join(tempDir, 'final.txt');

    await fs.writeFile(staticPath, 'api.example.com\n');
    await fs.writeFile(passivePath, 'www.example.com\n');
    await fs.writeFile(dynamicPath, '');

    const collector = new DynamicResultCollector();

    const result = await collector.collect({
      staticPath,
      passivePath,
      dynamicPath,
      passiveOnlyPath,
      newSubdomainsPath: newPath,
      finalPath
    });

    assert.equal(result.staticCount, 1);
    assert.equal(result.passiveCount, 1);
    assert.equal(result.dynamicCount, 0);
    assert.equal(result.dynamicOnlyCount, 0);
    assert.equal(result.finalCount, 2);

    assert.equal(await fs.readFile(newPath, 'utf8'), '');
    assert.equal(
      await fs.readFile(passiveOnlyPath, 'utf8'),
      'www.example.com\n'
    );
    assert.equal(
      await fs.readFile(finalPath, 'utf8'),
      'api.example.com\nwww.example.com\n'
    );
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
