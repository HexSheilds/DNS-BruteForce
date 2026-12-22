'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const ChunkManager = require(
  path.resolve(
    __dirname,
    '../../../../../../src/discovery/dns/active/brute-force/static/chunk-manager'
  )
);

const ShuffleDnsRunner = require(
  path.resolve(
    __dirname,
    '../../../../../../src/discovery/dns/active/brute-force/static/runners/shuffle-dns-runner'
  )
);
async function createTempDir() {
  return fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-chunk-test-')
  );
}

test('createChunks splits wordlist correctly', async t => {
  const root = await createTempDir();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const wordlist = path.join(root, 'wordlist.txt');
  const chunksRoot = path.join(root, 'chunks');

  await fs.writeFile(
    wordlist,
    'alpha\r\nbeta\n\ngamma\ndelta\n epsilon \n',
    'utf8'
  );

  const manager = new ChunkManager({
    chunkSize: 2,
    parallelChunks: 1
  });

  const result = await manager.createChunks(
    wordlist,
    chunksRoot
  );

  assert.equal(result.totalChunks, 3);
  assert.equal(result.totalEntries, 5);

  assert.deepEqual(
    await fs.readFile(result.chunks[0].inputPath, 'utf8'),
    'alpha\nbeta\n'
  );

  assert.deepEqual(
    await fs.readFile(result.chunks[1].inputPath, 'utf8'),
    'gamma\ndelta\n'
  );

  assert.deepEqual(
    await fs.readFile(result.chunks[2].inputPath, 'utf8'),
    'epsilon\n'
  );
});

test('runWordlist handles all chunk statuses and aggregates successful results only', async t => {
  const root = await createTempDir();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const wordlistPath = path.join(root, 'wordlist.txt');
  const outputPath = path.join(root, 'resolved.txt');
  const chunksRoot = path.join(root, 'chunks');
  const checkpointPath = path.join(root, 'checkpoint.json');

  await fs.writeFile(
    wordlistPath,
    'success\nempty\nfailed\ntimeout\naborted\n',
    'utf8'
  );

  const manager = new ChunkManager({
    chunkSize: 1,
    parallelChunks: 1
  });

  const events = [];

  const runner = {
    async run({ wordlistPath, outputPath }) {
      const entry = (await fs.readFile(wordlistPath, 'utf8')).trim();

      if (entry === 'success') {
        await fs.writeFile(outputPath, 'resolved.example.com\n');
        return { status: 'success', durationMs: 10 };
      }

      if (entry === 'empty') {
        return { status: 'success', durationMs: 10 };
      }

      if (entry === 'failed') {
        return {
          status: 'failed',
          error: 'Simulated failure',
          durationMs: 10
        };
      }

      if (entry === 'timeout') {
        return { status: 'timeout', durationMs: 10 };
      }

      return { status: 'aborted', durationMs: 10 };
    }
  };

  const summary = await manager.runWordlist({
    source: 'crunch',
    domain: 'example.com',
    wordlistPath,
    resolverPath: '/mock/resolvers.txt',
    outputPath,
    chunksRoot,
    checkpointPath,
    runner,
    onChunkEvent: async event => events.push(event)
  });

  assert.equal(summary.totalChunks, 5);
  assert.equal(summary.totalInputEntries, 5);
  assert.equal(summary.completedChunks, 1);
  assert.equal(summary.noResultsChunks, 1);
  assert.equal(summary.failedChunks, 1);
  assert.equal(summary.timeoutChunks, 1);
  assert.equal(summary.abortedChunks, 1);
  assert.equal(summary.totalResolved, 1);
  assert.equal(summary.status, 'partial_success');

  assert.equal(
    await fs.readFile(outputPath, 'utf8'),
    'resolved.example.com\n'
  );

  assert.equal(
    events.filter(event => event.event === 'chunkStarted').length,
    5
  );

  assert.equal(
    events.filter(event => event.event === 'chunkCompleted').length,
    5
  );

  const checkpoint = JSON.parse(
    await fs.readFile(checkpointPath, 'utf8')
  );

  assert.equal(checkpoint.sources.crunch.totalChunks, 5);

  assert.deepEqual(
    Object.values(checkpoint.sources.crunch.chunks)
      .map(chunk => chunk.status),
    ['completed', 'no_results', 'failed', 'timeout', 'aborted']
  );
});

test('Crunch and Assetnote checkpoints remain independent', async t => {
  const root = await createTempDir();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const manager = new ChunkManager({ chunkSize: 2 });

  const checkpointPath = path.join(root, 'checkpoint.json');

  const chunk = {
    index: 1,
    inputCount: 2
  };

  await manager.updateCheckpoint(
    checkpointPath,
    'crunch',
    chunk,
    'completed',
    1
  );

  await manager.updateCheckpoint(
    checkpointPath,
    'assetnote',
    chunk,
    'no_results',
    1
  );

  const checkpoint = JSON.parse(
    await fs.readFile(checkpointPath, 'utf8')
  );

  assert.equal(
    checkpoint.sources.crunch.chunks['1'].status,
    'completed'
  );

  assert.equal(
    checkpoint.sources.assetnote.chunks['1'].status,
    'no_results'
  );
});

test('ChunkManager preserves ShuffleDNS internal errors with exit code zero', async t => {
  const root = await createTempDir();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const resolverPath = path.join(root, 'resolvers.txt');
  const wordlistPath = path.join(root, 'wordlist.txt');
  const outputPath = path.join(root, 'resolved.txt');
  const chunksRoot = path.join(root, 'chunks');
  const checkpointPath = path.join(root, 'checkpoint.json');
  const binaryPath = path.join(root, 'fake-shuffledns');

  await fs.writeFile(resolverPath, '8.8.8.8\n');
  await fs.writeFile(wordlistPath, 'www\n');

  await fs.writeFile(
    binaryPath,
    "#!/bin/sh\nprintf '%s\\n' '[ERR] Could not create massdns client' >&2\nexit 0\n",
    { mode: 0o755 }
  );

  const shuffleDnsRunner = new ShuffleDnsRunner({
    binary: binaryPath,
    retries: 1
  });

  const runner = {
    async run(args) {
      return shuffleDnsRunner.run({
        mode: 'bruteforce',
        ...args
      });
    }
  };

  const manager = new ChunkManager({
    chunkSize: 1,
    parallelChunks: 1
  });

  const events = [];

  const summary = await manager.runWordlist({
    source: 'crunch',
    domain: 'example.com',
    wordlistPath,
    resolverPath,
    outputPath,
    chunksRoot,
    checkpointPath,
    runner,
    onChunkEvent: async event => events.push(event)
  });

  assert.equal(summary.failedChunks, 1);
  assert.equal(summary.totalResolved, 0);
  assert.equal(summary.status, 'failed');

  const completedEvent = events.find(
    event => event.event === 'chunkCompleted'
  );

  assert.ok(completedEvent);
  assert.equal(completedEvent.status, 'failed');
  assert.match(
    completedEvent.error,
    /Could not create massdns client/
  );
});
test('runWordlist invokes onChunkPersist only for completed chunks', async t => {
  const root = await createTempDir();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const wordlistPath = path.join(root, 'wordlist.txt');
  const outputPath = path.join(root, 'resolved.txt');
  const chunksRoot = path.join(root, 'chunks');
  const checkpointPath = path.join(root, 'checkpoint.json');

  await fs.writeFile(
    wordlistPath,
    'completed\nno-results\nfailed\n',
    'utf8'
  );

  const manager = new ChunkManager({
    chunkSize: 1,
    parallelChunks: 1
  });

  const persistedChunks = [];

  const runner = {
    async run({ wordlistPath, outputPath }) {
      const entry = (await fs.readFile(wordlistPath, 'utf8')).trim();

      if (entry === 'completed') {
        await fs.writeFile(
          outputPath,
          'resolved.example.com\n'
        );

        return { status: 'success', durationMs: 10 };
      }

      if (entry === 'no-results') {
        return { status: 'success', durationMs: 10 };
      }

      return {
        status: 'failed',
        error: 'Simulated failure',
        durationMs: 10
      };
    }
  };

  const summary = await manager.runWordlist({
    source: 'crunch',
    domain: 'example.com',
    wordlistPath,
    resolverPath: '/mock/resolvers.txt',
    outputPath,
    chunksRoot,
    checkpointPath,
    runner,
    onChunkPersist: async chunk => {
      persistedChunks.push(chunk);
    }
  });

  assert.equal(summary.completedChunks, 1);
  assert.equal(summary.noResultsChunks, 1);
  assert.equal(summary.failedChunks, 1);

  assert.equal(persistedChunks.length, 1);
  assert.equal(persistedChunks[0].source, 'crunch');
  assert.equal(persistedChunks[0].domain, 'example.com');
  assert.equal(persistedChunks[0].status, 'completed');
  assert.equal(persistedChunks[0].resolvedCount, 1);
});
test('runWordlist stops when onChunkPersist fails and does not checkpoint the chunk', async t => {
  const root = await createTempDir();
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const wordlistPath = path.join(root, 'wordlist.txt');
  const outputPath = path.join(root, 'resolved.txt');
  const chunksRoot = path.join(root, 'chunks');
  const checkpointPath = path.join(root, 'checkpoint.json');

  await fs.writeFile(wordlistPath, 'alpha\n', 'utf8');

  const manager = new ChunkManager({
    chunkSize: 1,
    parallelChunks: 1
  });

  const runner = {
    async run({ outputPath }) {
      await fs.writeFile(
        outputPath,
        'resolved.example.com\n',
        'utf8'
      );

      return {
        status: 'success',
        durationMs: 10
      };
    }
  };

  await assert.rejects(
    manager.runWordlist({
      source: 'crunch',
      domain: 'example.com',
      wordlistPath,
      resolverPath: '/mock/resolvers.txt',
      outputPath,
      chunksRoot,
      checkpointPath,
      runner,
      onChunkPersist: async () => {
        throw new Error('Simulated local persistence failure');
      }
    }),
    /Simulated local persistence failure/
  );
////////
  const checkpoint = JSON.parse(
  await fs.readFile(checkpointPath, 'utf8')
);

assert.equal(
  checkpoint.sources.crunch.chunks['1'].status,
  'running'
);
///////////
});
