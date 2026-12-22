'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const InputValidator = require('../../../../../../src/discovery/dns/active/brute-force/static/input-validator');

test('Passive is always included when an optional Static method is selected', () => {
  const validator = new InputValidator();
  assert.deepEqual(validator.validateMethods(['crunch']), ['passive', 'crunch']);
  assert.deepEqual(validator.validateMethods(['assetnote']), ['passive', 'assetnote']);
});

test('Passive-only remains the default discovery method', () => {
  const validator = new InputValidator();
  assert.deepEqual(validator.validateMethods(['passive']), ['passive']);
});
