'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const DynamicCandidateGenerator = require(
  '../../../../../../src/discovery/dns/active/brute-force/dynamic/candidate-generator'
);

test('DynamicCandidateGenerator runs AltDNS before DNSGen', async () => {
  const events = [];
  const calls = [];

  const generator = new DynamicCandidateGenerator({
    altDnsRunner: {
      async run(options) {
        events.push('altdns:start');
        await Promise.resolve();
        events.push('altdns:end');
        calls.push({ runner: 'altdns', ...options });

        return {
          status: 'success',
          outputPath: options.outputPath,
          sizeBytes: 100
        };
      }
    },

    dnsgenRunner: {
      async run(options) {
        events.push('dnsgen:start');
        calls.push({ runner: 'dnsgen', ...options });

        return {
          status: 'success',
          outputPath: options.outputPath,
          sizeBytes: 200
        };
      }
    }
  });

  const result = await generator.run({
    inputPath: '/tmp/static-resolved.txt',
    altdnsOutputPath: '/tmp/altdns.txt',
    dnsgenOutputPath: '/tmp/dnsgen.txt',
    altdnsLogPath: '/tmp/altdns.log',
    dnsgenLogPath: '/tmp/dnsgen.log'
  });

  assert.equal(result.status, 'success');
  assert.equal(result.altdns.status, 'success');
  assert.equal(result.dnsgen.status, 'success');

  assert.deepEqual(events, [
    'altdns:start',
    'altdns:end',
    'dnsgen:start'
  ]);

  assert.equal(calls.length, 2);
  assert.equal(calls[0].runner, 'altdns');
  assert.equal(calls[1].runner, 'dnsgen');
  assert.equal(calls[0].inputPath, calls[1].inputPath);
});

test('DynamicCandidateGenerator runs DNSGen after AltDNS failure', async () => {
  const events = [];

  const generator = new DynamicCandidateGenerator({
    altDnsRunner: {
      async run() {
        events.push('altdns:start');
        throw new Error('AltDNS failed');
      }
    },

    dnsgenRunner: {
      async run(options) {
        events.push('dnsgen:start');

        return {
          status: 'success',
          outputPath: options.outputPath,
          sizeBytes: 200
        };
      }
    }
  });

  const result = await generator.run({
    inputPath: '/tmp/static-resolved.txt',
    altdnsOutputPath: '/tmp/altdns.txt',
    dnsgenOutputPath: '/tmp/dnsgen.txt',
    altdnsLogPath: '/tmp/altdns.log',
    dnsgenLogPath: '/tmp/dnsgen.log'
  });

  assert.deepEqual(events, [
    'altdns:start',
    'dnsgen:start'
  ]);

  assert.equal(result.status, 'partial_failure');
  assert.equal(result.altdns.status, 'failed');
  assert.equal(result.altdns.error, 'AltDNS failed');
  assert.equal(result.dnsgen.status, 'success');
});

test('DynamicCandidateGenerator preserves DNSGen failure', async () => {
  const events = [];

  const generator = new DynamicCandidateGenerator({
    altDnsRunner: {
      async run(options) {
        events.push('altdns');

        return {
          status: 'success',
          outputPath: options.outputPath,
          sizeBytes: 100
        };
      }
    },

    dnsgenRunner: {
      async run() {
        events.push('dnsgen');
        throw new Error('DNSGen failed');
      }
    }
  });

  const result = await generator.run({
    inputPath: '/tmp/static-resolved.txt',
    altdnsOutputPath: '/tmp/altdns.txt',
    dnsgenOutputPath: '/tmp/dnsgen.txt',
    altdnsLogPath: '/tmp/altdns.log',
    dnsgenLogPath: '/tmp/dnsgen.log'
  });

  assert.deepEqual(events, ['altdns', 'dnsgen']);
  assert.equal(result.status, 'partial_failure');
  assert.equal(result.altdns.status, 'success');
  assert.equal(result.dnsgen.status, 'failed');
  assert.equal(result.dnsgen.error, 'DNSGen failed');
});
