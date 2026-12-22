'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { PassiveDnsProviderManager } = require('../../../../src/discovery/dns/passive/provider-manager');

test('Passive DNS providers execute sequentially in registration order', async () => {
  const manager = new PassiveDnsProviderManager();
  const events = [];
  let active = 0;
  let maxActive = 0;

  for (const name of ['first', 'second', 'third']) {
    manager.register({
      name,
      async search() {
        active++;
        maxActive = Math.max(maxActive, active);
        events.push(`${name}:start`);
        await new Promise(resolve => setImmediate(resolve));
        events.push(`${name}:end`);
        active--;
        return [];
      }
    });
  }

  const result = await manager.discover('example.com');

  assert.equal(maxActive, 1);
  assert.deepEqual(events, [
    'first:start', 'first:end',
    'second:start', 'second:end',
    'third:start', 'third:end'
  ]);
  assert.deepEqual(result.providers.map(item => item.provider), [
    'first', 'second', 'third'
  ]);
});
