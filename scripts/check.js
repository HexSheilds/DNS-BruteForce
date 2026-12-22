'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const excluded = new Set(['node_modules', '.git', 'results']);
const jsFiles = [];

function walk(directory) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!excluded.has(entry.name)) walk(path.join(directory, entry.name));
    } else if (entry.isFile() && entry.name.endsWith('.js')) {
      jsFiles.push(path.join(directory, entry.name));
    }
  }
}

walk(root);
let failures = 0;
for (const file of jsFiles) {
  const result = spawnSync(process.execPath, ['--check', file], { encoding: 'utf8' });
  if (result.status !== 0) {
    failures++;
    process.stderr.write(`${path.relative(root, file)}\n${result.stderr || result.stdout}`);
  }
}

for (const file of ['package.json', 'package-lock.json', 'config/dns-brute-force.json', 'config/dns-wordlists.json', 'config/dynamic-dns-wordlists.json']) {
  try { JSON.parse(fs.readFileSync(path.join(root, file), 'utf8')); }
  catch (error) {
    failures++;
    process.stderr.write(`${file}: ${error.message}\n`);
  }
}

if (failures) {
  console.error(`CHECK FAILED: ${failures} issue(s) across ${jsFiles.length} JavaScript files.`);
  process.exitCode = 1;
} else {
  console.log(`CHECK PASSED: ${jsFiles.length} JavaScript files and 5 JSON files validated.`);
}
