'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runProcess } = require('../../src/utils/process-runner');

test('runProcess reports timeout and terminates the process group', async () => {
  const result = await runProcess('sh', ['-c', 'sleep 20 & wait'], {
    timeoutMs: 250,
    killGraceMs: 100,
    maxOutputBytes: 1024
  });
  assert.equal(result.status, 'timeout');
  assert.equal(result.timedOut, true);
  assert.ok(result.durationMs < 5000);
});
