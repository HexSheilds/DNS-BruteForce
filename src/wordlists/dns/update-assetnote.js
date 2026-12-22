'use strict';

const DnsWordlistManager = require('./dns-wordlist-manager');

async function main() {
  const manager = new DnsWordlistManager();

  await manager.initialize();

  const result = await manager.updateAssetnoteWordlists();

  console.log('=== DNS BruteForce: Assetnote Wordlist Update ===');
  console.log(JSON.stringify(result, null, 2));
}

main().catch((error) => {
  console.error('Assetnote update failed:', error);
  process.exitCode = 1;
});
