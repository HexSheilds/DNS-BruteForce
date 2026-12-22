'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseCliArgs } = require('../..//src/discovery/dns/active/brute-force/static/index');

test('preflight CLI accepts a domain and selected methods', () => {
  assert.deepEqual(parseCliArgs(['example.com', 'passive,crunch']), {
    domain: 'example.com', domainsFile: undefined,
    methods: ['passive', 'crunch'], dynamic: false, help: false
  });
});

test('preflight CLI accepts explicit Dynamic preflight', () => {
  assert.deepEqual(parseCliArgs(['example.com', 'passive', '--dynamic']), {
    domain: 'example.com', domainsFile: undefined,
    methods: ['passive'], dynamic: true, help: false
  });
});
