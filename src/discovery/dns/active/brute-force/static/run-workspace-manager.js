'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

const PROJECT_ROOT = path.resolve(__dirname, '../../../../../../');

class RunWorkspaceManager {
  constructor(projectRoot = PROJECT_ROOT) {
    this.projectRoot = projectRoot;
  }

  async create(domain, config) {
    if (
      typeof domain !== 'string' ||
      !/^[a-z0-9.-]+$/i.test(domain)
    ) {
      throw new Error('Invalid domain for run workspace.');
    }

    if (!config?.outputs || !config?.passiveDiscovery?.output) {
      throw new Error('Invalid DNS Brute Force output configuration.');
    }

    const domainDir = path.join(
      this.projectRoot,
      'results',
      'dns',
      'brute-force',
      'static',
      domain.toLowerCase()
    );

    await fs.mkdir(domainDir, { recursive: true });

    const timestamp = new Date()
      .toISOString()
      .replace(/[-:.TZ]/g, '');

    let runId = `run-${timestamp}`;
    let runDir = path.join(domainDir, runId);
    let suffix = 1;

    while (true) {
      try {
        await fs.mkdir(runDir);
        break;
      } catch (error) {
        if (error.code !== 'EEXIST') {
          throw error;
        }

        runId = `run-${timestamp}-${suffix++}`;
        runDir = path.join(domainDir, runId);
      }
    }

    const logsDir = path.join(runDir, 'logs');
    await fs.mkdir(logsDir);

        const files = {
      // Static outputs
      assetnote: path.join(runDir, config.outputs.assetnote),
      crunch: path.join(runDir, config.outputs.crunch),
      staticCombined: path.join(runDir, 'static-combined-resolved.txt'),
      passiveDiscovered: path.join(
        runDir,
        config.passiveDiscovery.output
      ),
      subfinder: path.join(runDir, 'subfinder.txt'),
      findomain: path.join(runDir, 'findomain.txt'),
      amass: path.join(runDir, 'amass.txt'),
      passiveResolved: path.join(runDir, config.outputs.passive),
      passiveUnresolved: path.join(runDir, 'passive-unresolved.txt'),
      passiveCandidatesJson: path.join(runDir, 'passive-candidates.json'),
      finalInventoryJson: path.join(runDir, 'final-inventory.json'),
      finalResolvedInventory: path.join(runDir, 'final-resolved-subdomains.txt'),
      finalUnresolved: path.join(runDir, 'final-unresolved-subdomains.txt'),
      finalNotChecked: path.join(runDir, 'final-not-checked-subdomains.txt'),
      wildcardAssetnote: path.join(runDir, 'assetnote-wildcard-ips.txt'),
      wildcardCrunch: path.join(runDir, 'crunch-wildcard-ips.txt'),
      wildcardPassive: path.join(runDir, 'passive-wildcard-ips.txt'),
      final: path.join(runDir, config.outputs.final),

      // Dynamic outputs
      dynamicInput: path.join(runDir, 'dynamic-input-subdomains.txt'),
      altdnsCandidates: path.join(runDir, 'dynamic-altdns-candidates.txt'),
      dnsgenCandidates: path.join(runDir, 'dynamic-dnsgen-candidates.txt'),
      combinedCandidates: path.join(runDir, 'dynamic-combined-candidates.txt'),
      dynamicResolved: path.join(runDir, 'dynamic-resolved-subdomains.txt'),
// Dynamic chunking
dynamicChunksDir: path.join(runDir, 'chunks'),
dynamicChunkInputDir: path.join(runDir, 'chunks', 'input'),
dynamicChunkOutputDir: path.join(runDir, 'chunks', 'output'),
dynamicChunkManifest: path.join(runDir, 'chunks', 'manifest.json'),
dynamicChunkLogsDir: path.join(logsDir, 'chunks'),
      dynamicWildcard: path.join(runDir, 'dynamic-wildcard-ips.txt'),
      newSubdomains: path.join(runDir, 'dynamic-new-subdomains.txt'),
      staticOnly: path.join(runDir, 'static-only-subdomains.txt'),
      passiveOnly: path.join(runDir, 'passive-only-subdomains.txt'),
      common: path.join(runDir, 'static-dynamic-common-subdomains.txt'),
      mergedFinal: path.join(runDir, 'final-resolved-with-dynamic.txt'),

      // Logs
      altdnsLog: path.join(logsDir, 'dynamic-altdns.log'),
      dnsgenLog: path.join(logsDir, 'dynamic-dnsgen.log'),
      dynamicResolveLog: path.join(logsDir, 'dynamic-shuffledns-resolve.log'),

      // Reports and metadata
      metadata: path.join(runDir, 'metadata.json'),
      reportJson: path.join(runDir, 'report.json'),
      reportText: path.join(runDir, 'report.txt'),
      dnsRecordsJson: path.join(runDir, 'dns-records.json'),
      takeoverHandoffJson: path.join(runDir, 'takeover-handoff.json')
    };

    return {
      domain: domain.toLowerCase(),
      runId,
      rootDir: runDir,
      logsDir,
      files
    };
  }
}

module.exports = RunWorkspaceManager;
