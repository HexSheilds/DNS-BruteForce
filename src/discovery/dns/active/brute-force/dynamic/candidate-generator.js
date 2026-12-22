'use strict';

const AltDnsRunner = require('./runners/altdns-runner');
const DnsgenRunner = require('./runners/dnsgen-runner');

class DynamicCandidateGenerator {
  constructor(options = {}) {
    this.altDnsRunner = options.altDnsRunner || new AltDnsRunner();
    this.dnsgenRunner = options.dnsgenRunner || new DnsgenRunner();
  }

  async run({
    inputPath,
    altdnsOutputPath,
    dnsgenOutputPath,
    altdnsLogPath,
    dnsgenLogPath,
    wordlistPaths
  }) {
    const requiredPaths = [
      inputPath,
      altdnsOutputPath,
      dnsgenOutputPath,
      altdnsLogPath,
      dnsgenLogPath
    ];

    if (requiredPaths.some(value => !value)) {
      throw new Error('All input, output, log and wordlist paths are required');
    }

    let altdns;
    let dnsgen;

    // Run AltDNS first and wait for completion.
    try {
      altdns = await this.altDnsRunner.run({
        inputPath,
        outputPath: altdnsOutputPath,
        logPath: altdnsLogPath,
        wordlistPath: wordlistPaths?.altdns
      });
    } catch (error) {
      altdns = {
        status: 'failed',
        error: error?.message || String(error)
      };
    }

    // Run DNSGen only after AltDNS has completed.
    // It still runs when AltDNS fails, preserving independent execution.
    try {
      dnsgen = await this.dnsgenRunner.run({
        inputPath,
        outputPath: dnsgenOutputPath,
        logPath: dnsgenLogPath,
        wordlistPath: wordlistPaths?.dnsgen
      });
    } catch (error) {
      dnsgen = {
        status: 'failed',
        error: error?.message || String(error)
      };
    }

    const successful =
      altdns.status !== 'failed' &&
      dnsgen.status !== 'failed';

    return {
      status: successful ? 'success' : 'partial_failure',
      altdns,
      dnsgen
    };
  }
}

module.exports = DynamicCandidateGenerator;
