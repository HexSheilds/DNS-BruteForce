#!/usr/bin/env node

'use strict';

const fs = require('node:fs/promises');

async function displayStageResult(event = {}) {
  // Passive discovery output is intermediate.
  // Display passive results only after DNS resolution.
  if (event.stage === 'passiveDiscovery') {
    return;
  }

  const stage = event.stage || event.name || 'Unknown Stage';
  const status = event.status || 'unknown';
  const outputPath = event.outputPath;

  console.log('\n');
  console.log('='.repeat(60));
  console.log(`STAGE: ${String(stage).toUpperCase()}`);
  console.log(`STATUS: ${status}`);
  console.log('='.repeat(60));

  if (!outputPath) {
    console.log('Output file: Not provided');
    console.log('='.repeat(60));
    return;
  }

  console.log(`Output file: ${outputPath}`);

  try {
    const content = await fs.readFile(outputPath, 'utf8');
    const lines = content
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(Boolean);

    console.log(`Results: ${lines.length}`);

    if (lines.length === 0) {
      console.log('No results found.');
    } else {
      console.log('\nDiscovered Results:');
      for (const line of lines) {
        console.log(line);
      }
    }
  } catch (error) {
    console.error(`Could not read stage output: ${error.message}`);
  }

  console.log('='.repeat(60));
}

async function displayChunkEvent(event = {}) {
  const source = String(event.source || 'unknown').toUpperCase();
  const chunkIndex = event.chunkIndex ?? '?';
  const totalChunks = event.totalChunks ?? '?';

  if (event.event === 'chunkStarted') {
    console.log(
      `[${source}] Chunk ${chunkIndex}/${totalChunks} STARTED - ` +
      `Input: ${event.inputCount ?? 0}`
    );
    return;
  }

  if (event.event === 'chunkCompleted') {
    console.log(
      `[${source}] Chunk ${chunkIndex}/${totalChunks} COMPLETED - ` +
      `Status: ${event.status || 'unknown'} - ` +
      `Input: ${event.inputCount ?? 0} - ` +
      `Resolved: ${event.resolvedCount ?? 0} - ` +
      `Duration: ${event.durationMs ?? 0} ms - ` +
      `Progress: ${event.completedSoFar ?? 0}/${totalChunks} - ` +
      `Total Resolved: ${event.totalResolved ?? 0}`
    );

    if (event.error) {
      console.log(`Error: ${event.error}`);
    }
  }
}

function parseCliArgs(args) {
  const values = [...args];
  const help = values.includes('--help') || values.includes('-h');
  const flags = new Set(values.filter(value => value.startsWith('--')));
  const valueAfter = flag => {
    const index = values.indexOf(flag);
    return index >= 0 ? values[index + 1] : undefined;
  };
  const domainsFile = valueAfter('--domains-file');
  if (values.includes('--domains-file') && (!domainsFile || domainsFile.startsWith('--'))) {
    throw new Error('--domains-file requires a path to a TXT file.');
  }
  if (values.includes('--methods')) {
    const methodArgument = valueAfter('--methods');
    if (!methodArgument || methodArgument.startsWith('--')) throw new Error('--methods requires a comma-separated method list.');
  }
  const positional = values.filter((value, index) => {
    if (value.startsWith('--')) return false;
    if (index > 0 && ['--domains-file', '--methods'].includes(values[index - 1])) return false;
    return true;
  });
  const methodsValue = valueAfter('--methods') || positional[1];
  const methods = methodsValue
    ? methodsValue.split(',').map(value => value.trim().toLowerCase()).filter(Boolean)
    : undefined;
  const domain = positional[0];
  if (domainsFile && domain) throw new Error('Use either a single domain or --domains-file, not both.');
  if (!domainsFile && !domain && !help) throw new Error('A domain or --domains-file is required.');
  return { domain, domainsFile, methods, dynamic: flags.has('--dynamic'), help };
}

async function readDomainsFile(filePath) {
  const resolved = require('node:path').resolve(process.cwd(), filePath);
  const content = await fs.readFile(resolved, 'utf8');
  const values = content.split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line && !line.startsWith('#'));
  if (!values.length) throw new Error(`No domains found in file: ${resolved}`);
  const seen = new Set();
  const unique = [];
  for (const value of values) {
    const key = value.toLowerCase().replace(/\.+$/, '');
    if (!seen.has(key)) { seen.add(key); unique.push(value); }
  }
  return unique;
}

async function runFromCli() {
  let parsed;
  try {
    parsed = parseCliArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`[ARGUMENT ERROR] ${error.message}`);
    process.exitCode = 1;
    return;
  }
  if (parsed.help) {
    console.log('DNS BruteForce');
    console.log('Usage:');
    console.log('  npm run dns-bruteforce -- <domain> [--methods crunch,assetnote] [--dynamic]');
    console.log('  npm run dns-bruteforce -- --domains-file domains.txt [--methods crunch,assetnote] [--dynamic]');
    console.log('Passive Discovery always runs. Optional Static methods: crunch, assetnote.');
    console.log('Domains file: one root domain per line; blank lines and # comments are ignored.');
    console.log('All domains are processed sequentially with independent reports.');
    console.log('Dynamic discovery is OFF unless --dynamic is supplied.');
    return;
  }

  let domains;
  try {
    domains = parsed.domainsFile ? await readDomainsFile(parsed.domainsFile) : [parsed.domain];
  } catch (error) {
    console.error(`[INPUT ERROR] ${error.message}`);
    process.exitCode = 1;
    return;
  }

  const controller = new AbortController();
  let interruptCount = 0;
  const onInterrupt = () => {
    interruptCount++;
    if (interruptCount === 1) {
      console.log('\n[STOP] Cancellation requested. Stopping the active tool and its child processes...');
      controller.abort();
    } else {
      console.error('[STOP] Force exit requested.');
      process.exit(130);
    }
  };
  process.on('SIGINT', onInterrupt);
  process.on('SIGTERM', onInterrupt);

  const summaries = [];
  const onToolEvent = event => {
    if (event.event === 'toolStarted') {
      console.log(`[RUNNING] ${event.tool} started (timeout: ${Math.round(event.timeoutMs / 1000)}s)`);
    } else if (event.event === 'toolCompleted') {
      const seconds = (event.durationMs / 1000).toFixed(1);
      console.log(`[${String(event.status).toUpperCase()}] ${event.tool} finished in ${seconds}s`);
      if (event.status === 'timeout') console.log(`         Timed out after ${Math.round(event.timeoutMs / 1000)}s; child processes were terminated.`);
      if (event.error) console.log(`         Details: ${event.error}`);
    }
  };

  try {
    for (let index = 0; index < domains.length; index++) {
      if (controller.signal.aborted) break;
      const domain = domains[index];
      const startedAt = Date.now();
      console.log(`\n${'='.repeat(64)}`);
      console.log(`DOMAIN ${index + 1}/${domains.length}: ${domain}`);
      console.log(`Methods       : ${parsed.methods?.join(', ') || 'configured defaults'}`);
      console.log(`Dynamic       : ${parsed.dynamic ? 'ENABLED' : 'DISABLED'}`);
      console.log('-'.repeat(64));

      try {
        const StaticBruteForceManager = require('./static-brute-force-manager');
        const manager = new StaticBruteForceManager();
        const result = await manager.run(domain, {
          methods: parsed.methods,
          dynamic: parsed.dynamic,
          signal: controller.signal,
          onToolEvent,
          onStageComplete: async event => {
            if (event.stage === 'passiveDiscovery') {
              console.log(`[${String(event.status).toUpperCase()}] Passive discovery: ${event.discoveredCount ?? 0} unique names`);
            } else if (event.stage === 'passiveResolve') {
              console.log(`[${String(event.status).toUpperCase()}] Passive DNS resolution: ${event.count ?? 0} names resolved`);
            } else {
              console.log(`[${String(event.status || 'unknown').toUpperCase()}] ${event.stage || 'Stage'} completed`);
            }
            await displayStageResult(event);
          },
          onChunkEvent: displayChunkEvent
        });
        const passive = result.stages?.passiveResolve || {};
        summaries.push({ domain: result.domain, status: result.status, runId: result.runId, files: result.files });
        console.log('\nDNS DISCOVERY SUMMARY');
        console.log(`Domain          : ${result.domain}`);
        console.log(`Run ID          : ${result.runId}`);
        console.log(`Overall status  : ${String(result.status).toUpperCase()}`);
        console.log(`Selected methods: ${result.selectedMethods.join(', ')}`);
        console.log(`Resolved results: ${result.results.totalUnique}`);
        if (Number.isFinite(passive.discoveredCount)) {
          console.log(`Passive names   : ${passive.discoveredCount} discovered / ${passive.resolvedCount ?? 0} resolved / ${passive.unresolvedCount ?? 0} unresolved`);
        }
        console.log(`Elapsed         : ${((Date.now() - startedAt) / 1000).toFixed(1)}s`);
        if (result.warnings?.length) console.log('Warnings:\n' + result.warnings.map(item => `  - ${item.message || item}`).join('\n'));
        if (result.errors?.length) console.log('Errors:\n' + result.errors.map(item => `  - ${item.stage}: ${item.message}`).join('\n'));
        console.log(`JSON report     : ${result.files.reportJson}`);
        console.log(`TXT report      : ${result.files.reportText}`);
        if (result.status === 'failed') process.exitCode = 1;
      } catch (error) {
        console.error(`[FAILED] ${domain}: ${error.message}`);
        summaries.push({ domain, status: 'failed', error: error.message });
        process.exitCode = 1;
      }
    }

    console.log(`\n${'='.repeat(64)}`);
    console.log(`BATCH SUMMARY: ${summaries.length}/${domains.length} domains processed`);
    for (const item of summaries) console.log(`${String(item.status).toUpperCase().padEnd(16)} ${item.domain}${item.runId ? ` (${item.runId})` : ''}`);
    if (controller.signal.aborted) process.exitCode = 130;
  } finally {
    process.removeListener('SIGINT', onInterrupt);
    process.removeListener('SIGTERM', onInterrupt);
  }
}

module.exports = {
  get StaticBruteForceManager() {
    return require('./static-brute-force-manager');
  },
  displayStageResult,
  parseCliArgs,
  readDomainsFile
};

if (require.main === module) {
  runFromCli();
}
