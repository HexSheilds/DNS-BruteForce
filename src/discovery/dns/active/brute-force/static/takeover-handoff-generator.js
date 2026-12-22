'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

class TakeoverHandoffGenerator {
  build({
    domain,
    runId,
    overallStatus,
    inventory,
    dnsRecordsReport = null,
    dnsEnumerationStatus = 'not_run',
    generatedAt = new Date().toISOString()
  }) {
    if (!domain || !runId || !Array.isArray(inventory?.items)) {
      throw new Error('Invalid input for Takeover handoff generation.');
    }

    const dnsResults = new Map(
      (dnsRecordsReport?.results || []).map(result => [
        String(result.hostname || '').toLowerCase().replace(/\.+$/, ''),
        result
      ])
    );

    const hosts = inventory.items.map(item => {
      const hostname = String(item.hostname)
        .toLowerCase()
        .replace(/\.+$/, '');

      const dnsResult = dnsResults.get(hostname) || null;
      const dnsStatus = item.dns?.status || 'not_checked';

      let enumeration;

      if (dnsResult) {
        enumeration = {
          status: 'completed',
          records: dnsResult.records || {},
          cnameChain: dnsResult.cnameChain || [],
          cnameAnalysis: dnsResult.cnameAnalysis || null
        };
      } else if (dnsStatus !== 'resolved') {
        enumeration = {
          status: 'not_run',
          reason: 'Hostname was not resolved during Phase 1.'
        };
      } else if (dnsEnumerationStatus === 'disabled') {
        enumeration = {
          status: 'not_run',
          reason: 'DNS record enumeration is disabled.'
        };
      } else {
        enumeration = {
          status: 'unavailable',
          reason: 'No DNS enumeration result is available for this hostname.'
        };
      }

      return {
        hostname,
        discoverySources: [...new Set(item.sources || [])],
        dnsStatus,
        dnsEnumeration: enumeration
      };
    });

    const counts = {
      discovered: hosts.length,
      resolved: hosts.filter(host => host.dnsStatus === 'resolved').length,
      unresolved: hosts.filter(host => host.dnsStatus === 'unresolved').length,
      notChecked: hosts.filter(host => host.dnsStatus === 'not_checked').length
    };

    return {
      schemaVersion: 1,
      contract: 'subdomain-takeover-handoff',
      sourcePhase: 'DNS-BruteForce',
      domain: domain.toLowerCase(),
      runId,
      generatedAt,
      overallStatus,
      counts,
      dnsEnumeration: {
        status: dnsEnumerationStatus,
        hostnameCount: dnsRecordsReport?.hostnameCount ?? 0
      },
      hosts
    };
  }

  async write({ handoff, outputPath }) {
    if (!outputPath) {
      throw new Error('Takeover handoff output path is required.');
    }

    await fs.mkdir(path.dirname(outputPath), { recursive: true });
    await fs.writeFile(
      outputPath,
      `${JSON.stringify(handoff, null, 2)}\n`,
      'utf8'
    );

    return outputPath;
  }
}

module.exports = TakeoverHandoffGenerator;
