'use strict';

const InputValidator = require('./discovery/dns/active/brute-force/static/input-validator');
const { parseCliArgs } = require('./discovery/dns/active/brute-force/static/index');

function printRow(label, status, detail = '') {
  const tag = status === 'READY' ? '[READY]' : status === 'WARNING' ? '[WARNING]' : status === 'INVALID' ? '[INVALID]' : '[MISSING]';
  console.log(`${tag.padEnd(10)} ${label}${detail ? ` — ${detail}` : ''}`);
}

async function main(argv = process.argv.slice(2)) {
  let parsed;
  try {
    parsed = parseCliArgs(argv);
  } catch (error) {
    console.error(`[PREFLIGHT INPUT ERROR] ${error.message}`);
    process.exitCode = 2;
    return;
  }
  if (parsed.help) {
    console.log('Usage: npm run preflight -- <domain> [methods] [--dynamic]');
    console.log('Example: npm run preflight -- example.com passive,crunch --dynamic');
    return;
  }

  console.log('DNS BruteForce — Preflight');
  console.log(`Target domain : ${parsed.domain || '(domains file)'} `);
  console.log(`Methods       : ${(parsed.methods || ['crunch', 'passive', 'assetnote']).join(', ')}`);
  console.log(`Dynamic       : ${parsed.dynamic ? 'enabled' : 'disabled'}`);
  console.log('Checking runtime, selected method tools, resolver configuration, writable paths and wordlists.');
  const validator = new InputValidator();
  try {
    const result = await validator.validate(parsed.domain, parsed.methods, { dynamic: parsed.dynamic });
    printRow(`Node.js ${process.versions.node}`, Number(process.versions.node.split('.')[0]) >= 22 ? 'READY' : 'MISSING');
    for (const tool of result.requiredTools || []) printRow(`Required executable: ${tool}`, 'READY');
    for (const tool of result.availableTools || []) {
      if (!(result.requiredTools || []).includes(tool)) printRow(`Optional executable: ${tool}`, 'READY');
    }
    printRow(`Resolver file (${result.resolverPath})`, 'READY', `${result.resolvers.length} valid resolver(s)`);
    printRow('Writable output directories', 'READY', result.writablePaths.join(', '));

    if (result.wordlists.assetnotePath) {
      printRow('Static Assetnote wordlist', 'READY', `${result.wordlists.assetnoteStats.nonEmptyLines} entries; ${result.wordlists.assetnotePath}`);
    }
    if (result.wordlists.crunchPath) {
      const generated = result.wordlists.crunchStats.generatedBy ? 'generated with Crunch' : 'existing and valid';
      printRow('Static Crunch wordlist', 'READY', `${result.wordlists.crunchStats.nonEmptyLines} entries; ${generated}; ${result.wordlists.crunchPath}`);
    }
    if (result.wordlists.combinedPath) {
      printRow('Combined Static wordlist', 'READY', `${result.wordlists.combinedStats.nonEmptyLines} unique entries from ${result.wordlists.combinedStats.sourceCount} source(s); ${result.wordlists.combinedPath}`);
    }
    if (result.dynamicWordlists) {
      for (const item of result.dynamicWordlists.downloads || []) {
        printRow(`Dynamic ${item.source} wordlist`, item.status === 'failed' ? 'MISSING' : 'READY', `${item.status}${item.outputPath ? `; ${item.outputPath}` : ''}`);
      }
    }
    for (const warning of result.warnings || []) printRow('Optional dependency', 'WARNING', warning);
    console.log('\n[PREFLIGHT PASSED] All required dependencies and selected wordlists are ready. No discovery scan was run.');
  } catch (error) {
    console.error(`\n[PREFLIGHT FAILED] ${error.message}`);
    console.error('Scanning was not started. Resolve the missing requirement and run again.');
    process.exitCode = 1;
  }
}

if (require.main === module) main();
module.exports = { main, printRow };
