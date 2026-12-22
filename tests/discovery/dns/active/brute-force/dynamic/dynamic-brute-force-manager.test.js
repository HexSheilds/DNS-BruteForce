
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const DynamicBruteForceManager = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/dynamic-brute-force-manager'
);

function createFiles() {
  return {
    dynamicInput: '/run/input.txt',
    altdnsCandidates: '/run/altdns.txt',
    dnsgenCandidates: '/run/dnsgen.txt',
    combinedCandidates: '/run/combined.txt',
    dynamicResolved: '/run/dynamic.txt',
    newSubdomains: '/run/new.txt',
    mergedFinal: '/run/final.txt',
    dynamicWildcard: '/run/wildcard.txt',
    altdnsLog: '/run/altdns.log',
    dnsgenLog: '/run/dnsgen.log',
    dynamicResolveLog: '/run/resolve.log'
  };
}

function createWordlistCoordinator() {
  return {
    async run() {
      return { status: 'success' };
    },

    getSourcePaths() {
      return {
        altdns: '/run/altdns-words.txt',
        dnsgen: '/run/dnsgen-words.txt',
        combined: '/run/combined-words.txt'
      };
    }
  };
}

test('runs all Dynamic DNS Brute Force phases in order', async () => {
  const calls = [];
  const files = createFiles();

  const manager = new DynamicBruteForceManager({
    wordlistCoordinator: createWordlistCoordinator(),

    inputBuilder: {
      async build(options) {
        calls.push('input');
        assert.equal(options.staticPath, '/run/static.txt');
        assert.equal(options.passivePath, '/run/passive.txt');
        assert.equal(options.outputPath, files.dynamicInput);

        return { status: 'success' };
      }
    },

    candidateGenerator: {
      async run(options) {
        calls.push('candidates');
        assert.equal(options.inputPath, files.dynamicInput);
        assert.equal(options.wordlistPaths.altdns, '/run/altdns-words.txt');
        return { status: 'success' };
      }
    },

    candidateCombiner: {
      async combine(options) {
        calls.push('combination');
        assert.equal(options.outputPath, files.combinedCandidates);
        return { status: 'success' };
      }
    },

    resolver: {
      async run(options) {
        calls.push('resolution');
        assert.equal(options.inputPath, files.combinedCandidates);
        assert.equal(options.wildcardOutputPath, files.dynamicWildcard);
        return { status: 'success' };
      }
    },

    resultCollector: {
      async collect(options) {
        calls.push('collection');
        assert.equal(options.staticPath, '/run/static.txt');
        assert.equal(options.dynamicPath, files.dynamicResolved);
        return { status: 'success' };
      }
    }
  });

  const result = await manager.run({
    staticResolvedPath: '/run/static.txt',
    passiveResolvedPath: '/run/passive.txt',
    passiveDiscoveredCount: 45,
    resolverPath: '/config/resolvers.txt',
    files
  });

  assert.equal(result.status, 'success');

  assert.deepEqual(calls, [
    'input',
    'candidates',
    'combination',
    'resolution',
    'collection'
  ]);

  assert.equal(result.outputs.newSubdomains, files.newSubdomains);
  assert.equal(result.outputs.final, files.mergedFinal);
});

test('skips Dynamic cleanly when no eligible input exists', async () => {
  let candidateGenerationCalled = false;

  const manager = new DynamicBruteForceManager({
    wordlistCoordinator: createWordlistCoordinator(),

    inputBuilder: {
      async build() {
        return { status: 'no_results' };
      }
    },

    candidateGenerator: {
      async run() {
        candidateGenerationCalled = true;
        return { status: 'success' };
      }
    }
  });

  const result = await manager.run({
    staticResolvedPath: '/run/static.txt',
    resolverPath: '/config/resolvers.txt',
    files: createFiles()
  });

  assert.equal(result.status, 'skipped');
  assert.equal(candidateGenerationCalled, false);
});

test('stops all downstream phases when candidate generation partially fails', async () => {
  const calls = [];

  const manager = new DynamicBruteForceManager({
    wordlistCoordinator: createWordlistCoordinator(),

    inputBuilder: {
      async build() {
        calls.push('input');
        return { status: 'success' };
      }
    },

    candidateGenerator: {
      async run() {
        calls.push('candidates');
        return {
          status: 'partial_failure',
          altdns: { status: 'failed', error: 'AltDNS failed' },
          dnsgen: { status: 'success', outputPath: '/run/dnsgen.txt' }
        };
      }
    },

    candidateCombiner: {
      async combine() {
        calls.push('combination');
        return { status: 'success' };
      }
    },

    resolver: {
      async run() {
        calls.push('resolution');
        return { status: 'success' };
      }
    },

    resultCollector: {
      async collect() {
        calls.push('collection');
        return { status: 'success' };
      }
    }
  });

  const result = await manager.run({
    staticResolvedPath: '/run/static.txt',
    passiveResolvedPath: '/run/passive.txt',
    resolverPath: '/config/resolvers.txt',
    files: createFiles()
  });

  assert.equal(result.status, 'failed');
  assert.match(result.error, /Dynamic candidate generation failed/);
  assert.equal(result.phases.candidates.status, 'partial_failure');

  assert.deepEqual(calls, [
    'input',
    'candidates'
  ]);

  assert.equal(result.phases.combination, undefined);
  assert.equal(result.phases.resolution, undefined);
  assert.equal(result.phases.collection, undefined);
});

test('stops before collection when Dynamic resolution fails', async () => {
  let collectionCalled = false;

  const manager = new DynamicBruteForceManager({
    wordlistCoordinator: createWordlistCoordinator(),

    inputBuilder: {
      async build() {
        return { status: 'success' };
      }
    },

    candidateGenerator: {
      async run() {
        return { status: 'success' };
      }
    },

    candidateCombiner: {
      async combine() {
        return { status: 'success' };
      }
    },

    resolver: {
      async run() {
        return {
          status: 'failed',
          error: 'ShuffleDNS execution failed'
        };
      }
    },

    resultCollector: {
      async collect() {
        collectionCalled = true;
        return { status: 'success' };
      }
    }
  });

  const result = await manager.run({
    staticResolvedPath: '/run/static.txt',
    resolverPath: '/config/resolvers.txt',
    files: createFiles()
  });

  assert.equal(result.status, 'failed');
  assert.match(result.error, /Dynamic resolution failed/);
  assert.equal(result.phases.resolution.status, 'failed');
  assert.equal(collectionCalled, false);
});

test('skips resolution and collection when combined candidates are empty', async () => {
  const calls = [];

  const manager = new DynamicBruteForceManager({
    wordlistCoordinator: createWordlistCoordinator(),

    inputBuilder: {
      async build() {
        return { status: 'success' };
      }
    },

    candidateGenerator: {
      async run() {
        return { status: 'success' };
      }
    },

    candidateCombiner: {
      async combine() {
        calls.push('combination');
        return { status: 'no_results' };
      }
    },

    resolver: {
      async run() {
        calls.push('resolution');
        return { status: 'success' };
      }
    },

    resultCollector: {
      async collect() {
        calls.push('collection');
        return { status: 'success' };
      }
    }
  });

  const result = await manager.run({
    staticResolvedPath: '/run/static.txt',
    resolverPath: '/config/resolvers.txt',
    files: createFiles()
  });

  assert.equal(result.status, 'success');
  assert.equal(result.phases.combination.status, 'no_results');
  assert.equal(result.phases.resolution, undefined);
  assert.equal(result.phases.collection, undefined);
  assert.equal(result.outputs.final, '/run/static.txt');

  assert.deepEqual(calls, ['combination']);
});
