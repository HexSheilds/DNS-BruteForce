'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const DynamicResolver = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/dynamic-resolver'
);

test('DynamicResolver delegates candidate resolution to ShuffleDNS', async () => {
  let receivedOptions;

  const mockShuffleDnsRunner = {
    async run(options) {
      receivedOptions = options;

      return {
        status: 'success',
        resolvedCount: 12
      };
    }
  };

  const resolver = new DynamicResolver({
    shuffleDnsRunner: mockShuffleDnsRunner
  });

  const result = await resolver.run({
    inputPath: '/tmp/dynamic-candidates.txt',
    outputPath: '/tmp/dynamic-resolved.txt',
    resolverPath: '/tmp/resolvers.txt',
    logPath: '/tmp/shuffledns.log'
  });

  assert.equal(receivedOptions.mode, 'resolve');
  assert.equal(receivedOptions.inputPath, '/tmp/dynamic-candidates.txt');
  assert.equal(receivedOptions.outputPath, '/tmp/dynamic-resolved.txt');
  assert.equal(receivedOptions.resolverPath, '/tmp/resolvers.txt');
  assert.equal(result.status, 'success');
});

test('DynamicResolver rejects missing required paths', async () => {
  const resolver = new DynamicResolver({
    shuffleDnsRunner: { run: async () => ({ status: 'success' }) }
  });

  await assert.rejects(
    resolver.run({
      inputPath: '/tmp/candidates.txt',
      outputPath: '/tmp/resolved.txt',
      logPath: '/tmp/shuffledns.log'
    }),
    /Input, output, resolver and log paths are required/
  );
});
