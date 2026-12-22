'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const PassiveDiscoveryManager = require('../../../../../../src/discovery/dns/active/brute-force/static/passive-discovery-manager');

test('PassiveDiscoveryManager runs enabled providers sequentially and merges unique names', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-passive-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const bin = path.join(root, 'bin');
  const output = path.join(root, 'discovered.txt');
  const logs = path.join(root, 'logs');
  await fs.mkdir(bin);
  const scripts = {
    subfinder: "#!/bin/sh\nprintf '%s\\n' 'one.example.com' 'two.example.com'\n",
    findomain: "#!/bin/sh\nprintf '%s\\n' 'two.example.com' 'three.example.com'\n"
  };
  for (const [name, scriptContent] of Object.entries(scripts)) {
    const script = path.join(bin, name);
    await fs.writeFile(script, scriptContent, 'utf8');
    await fs.chmod(script, 0o755);
  }
  const events = [];
  const oldPath = process.env.PATH;
  process.env.PATH = `${bin}${path.delimiter}${oldPath || ''}`;
  try {
    const result = await new PassiveDiscoveryManager().run({
      domain: 'example.com',
      config: { passiveDiscovery: { tools: {
        subfinder: { enabled: true, timeoutMs: 3000 },
        findomain: { enabled: true, timeoutMs: 3000 },
        amass: { enabled: false }
      } } },
      outputPath: output,
      logsDir: logs,
      onToolEvent: event => events.push(event)
    });
    assert.equal(result.status, 'success');
    assert.equal(result.discoveredCount, 3);
    assert.deepEqual(
      events.filter(event => event.event === 'toolStarted').map(event => event.tool),
      ['subfinder', 'findomain']
    );
    assert.match(await fs.readFile(output, 'utf8'), /three\.example\.com/);
  } finally {
    process.env.PATH = oldPath;
  }
});

test('PassiveDiscoveryManager reports an empty successful provider as no_results', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-passive-empty-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const bin = path.join(root, 'bin');
  const output = path.join(root, 'discovered.txt');
  const logs = path.join(root, 'logs');
  await fs.mkdir(bin);
  const script = path.join(bin, 'findomain');
  await fs.writeFile(script, '#!/bin/sh\nexit 0\n', 'utf8');
  await fs.chmod(script, 0o755);

  const oldPath = process.env.PATH;
  process.env.PATH = `${bin}${path.delimiter}${oldPath || ''}`;
  try {
    const events = [];
    const result = await new PassiveDiscoveryManager().run({
      domain: 'example.com',
      config: { passiveDiscovery: { tools: {
        subfinder: { enabled: false }, amass: { enabled: false }, findomain: { enabled: true }
      } } },
      outputPath: output,
      logsDir: logs,
      onToolEvent: event => events.push(event)
    });
    assert.equal(result.status, 'no_results');
    assert.equal(result.toolResults.findomain.status, 'no_results');
    assert.equal(result.toolResults.findomain.executionStatus, 'success');
    assert.equal(result.toolResults.findomain.discoveredCount, 0);
    const completed = events.find(event => event.event === 'toolCompleted');
    assert.equal(completed.status, 'no_results');
    assert.equal(completed.executionStatus, 'success');
    assert.equal((await fs.readFile(path.join(logs, 'findomain.log'), 'utf8')).includes('Status: no_results'), true);
  } finally {
    process.env.PATH = oldPath;
  }
});
