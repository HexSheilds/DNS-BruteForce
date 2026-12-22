
'use strict';

const fs = require('node:fs/promises');

class ReportGenerator {
  async generate({
    domain,
    runId,
    startedAt,
    completedAt,
    overallStatus,
    stages = {},
    resultSummary = {},
    warnings = [],
    errors = [],
    reportJsonPath,
    reportTextPath
  }) {
    const report = {
      tool: 'DNS BruteForce',
      module: 'DNS Brute Force',
      mode: 'Passive Discovery + optional Static and Dynamic',
      domain,
      runId,
      startedAt,
      completedAt,
      overallStatus,
      stages,
      resultSummary,
      dnsRecords: resultSummary.dnsRecords || null,
      warnings,
      errors
    };

    await fs.writeFile(
      reportJsonPath,
      `${JSON.stringify(report, null, 2)}\n`,
      'utf8'
    );

    const lines = [
      'DNS BruteForce Report',
      '==================================',
      `Domain: ${domain}`,
      `Run ID: ${runId}`,
      `Started At: ${startedAt || 'N/A'}`,
      `Completed At: ${completedAt || 'N/A'}`,
      `Overall Status: ${overallStatus || 'unknown'}`,
      '',
      'Stage Results',
      '-------------'
    ];

    for (const [name, stage] of Object.entries(stages)) {
      lines.push(`${name}: ${stage.status || 'unknown'}`);

      if (name === 'staticCombined') {
        lines.push(`  Total Chunks: ${stage.totalChunks ?? 0}`);
        lines.push(`  Completed Chunks: ${stage.completedChunks ?? 0}`);
        lines.push(`  No Results Chunks: ${stage.noResultsChunks ?? 0}`);
        lines.push(`  Failed Chunks: ${stage.failedChunks ?? 0}`);
        lines.push(`  Timeout Chunks: ${stage.timeoutChunks ?? 0}`);
        lines.push(`  Aborted Chunks: ${stage.abortedChunks ?? 0}`);
        lines.push(`  Total Input Entries: ${stage.totalInputEntries ?? 0}`);
        lines.push(`  Total Resolved: ${stage.totalResolved ?? 0}`);
        lines.push(`  Total Duration: ${stage.totalDurationMs ?? 0} ms`);
      }
    }

    // Passive Discovery and Resolution Results.
    const passiveDiscovery = stages.passiveDiscovery || {};
    const passiveResolve = stages.passiveResolve || {};

    lines.push(
      '',
      'Passive Discovery Results',
      '-------------------------',
      `Discovery Status: ${passiveDiscovery.status || 'unknown'}`,
      `Discovered Subdomains: ${passiveDiscovery.discoveredCount ?? 0}`,
      `Resolve Status: ${passiveResolve.status || 'unknown'}`,
      `Resolved Subdomains: ${passiveResolve.resolvedCount ?? passiveResolve.count ?? 0}`,
      `Unresolved Subdomains: ${passiveResolve.unresolvedCount ?? 0}`
    );

    // General Result Summary.
    lines.push(
      '',
      'Result Summary',
      '--------------',
      `Static Unique Results: ${
        resultSummary.staticTotalUnique ?? resultSummary.totalUnique ?? 0
      }`,
      `Resolved Unique Results: ${resultSummary.totalUnique ?? 0}`,
      `Discovered Candidates: ${resultSummary.discoveredCount ?? 0}`,
      `Resolved Candidates: ${resultSummary.resolvedCount ?? 0}`,
      `Unresolved Candidates: ${resultSummary.unresolvedCount ?? 0}`,
      `Total Discovered Unique: ${resultSummary.totalDiscoveredUnique ?? resultSummary.discoveredCount ?? 0}`,
      `Total Resolved Unique: ${resultSummary.totalResolvedUnique ?? resultSummary.resolvedCount ?? 0}`,
      `Total Unresolved Unique: ${resultSummary.totalUnresolvedUnique ?? resultSummary.unresolvedCount ?? 0}`,
      `Total Not Checked Unique: ${resultSummary.totalNotCheckedUnique ?? 0}`,
      `New Subdomains: ${resultSummary.dynamic?.newCount ?? resultSummary.newSubdomains ?? 0}`,
      `Previously Known Subdomains: ${resultSummary.previouslyKnownSubdomains ?? 0}`,
      `Final Unique Results: ${resultSummary.dynamic?.finalCount ?? resultSummary.totalUnique ?? 0}`
    );

    if (resultSummary.inventory?.paths) {
      const paths = resultSummary.inventory.paths;
      lines.push(
        '',
        'Final Inventory Files',
        '---------------------',
        `Inventory JSON: ${paths.inventory || 'N/A'}`,
        `Resolved TXT: ${paths.resolved || 'N/A'}`,
        `Unresolved TXT: ${paths.unresolved || 'N/A'}`,
        `Not Checked TXT: ${paths.notChecked || 'N/A'}`
      );
    }

    if (Array.isArray(resultSummary.discoveredCandidates)) {
      lines.push('', 'Discovered Candidate Inventory', '------------------------------');
      for (const candidate of resultSummary.discoveredCandidates) {
        lines.push(`${candidate.hostname} [${candidate.dns?.status || 'unknown'}]${candidate.sources?.length ? ` sources=${candidate.sources.join(',')}` : ''}`);
      }
    }

    const dnsRecords = resultSummary.dnsRecords;
    if (dnsRecords) {
      lines.push('', 'DNS Record Enumeration', '-----------------------', `Hostnames inspected: ${dnsRecords.hostnameCount ?? 0}`, 'Record details: dns-records.json');
    }

    // Dynamic Results.
    if (resultSummary.dynamic) {
      const dynamic = resultSummary.dynamic;
      const outputs = dynamic.outputs || {};

      lines.push(
        '',
        'Dynamic Results',
        '---------------',
        `Static Resolved: ${dynamic.staticCount ?? 0}`,
        `Passive Resolved: ${dynamic.passiveCount ?? 0}`,
        `Static + Passive Unique: ${dynamic.baselineCount ?? 0}`,
        `Dynamic Resolved: ${dynamic.dynamicCount ?? 0}`,
        `Static Only (not in Dynamic): ${dynamic.staticOnlyCount ?? 0}`,
        `Passive Only (not in Dynamic): ${dynamic.passiveOnlyCount ?? 0}`,
        `Dynamic Only (not in Static or Passive): ${dynamic.dynamicOnlyCount ?? 0}`,
        `Dynamic Common (Static or Passive): ${dynamic.commonCount ?? 0}`,
        `Combined Unique (Static + Passive + Dynamic): ${dynamic.combinedCount ?? 0}`,
        `Static Only File: ${outputs.staticOnlyPath || 'N/A'}`,
        `Passive Only File: ${outputs.passiveOnlyPath || 'N/A'}`,
        `Dynamic Only File: ${outputs.dynamicOnlyPath || 'N/A'}`,
        `Common File: ${outputs.commonPath || 'N/A'}`,
        `Combined File: ${outputs.combinedPath || 'N/A'}`
      );
    }

    // Source Statistics.
    for (const [name, source] of Object.entries(
      resultSummary.sourceStats || {}
    )) {
      if (source.discoveredCount !== undefined || source.resolvedCount !== undefined) {
        lines.push(
          `${name}: ${source.status || 'unknown'} ` +
          `(discovered: ${source.discoveredCount ?? 0}, resolved: ${source.resolvedCount ?? source.count ?? 0}, unresolved: ${source.unresolvedCount ?? 0})` +
          (source.executionStatus ? ` [execution: ${source.executionStatus}]` : '')
        );
      } else {
        lines.push(`${name}: ${source.status || 'unknown'} (${source.count ?? 0})`);
      }
    }

    // Warnings.
    lines.push('', 'Warnings', '--------');

    lines.push(
      ...(warnings.length
        ? warnings.map(item => String(item))
        : ['None'])
    );

    // Errors.
    lines.push('', 'Errors', '------');

    lines.push(
      ...(errors.length
        ? errors.map(item => (
            typeof item === 'string' ? item : JSON.stringify(item)
          ))
        : ['None'])
    );

    await fs.writeFile(
      reportTextPath,
      `${lines.join('\n')}\n`,
      'utf8'
    );

    return {
      reportJsonPath,
      reportTextPath,
      status: 'success'
    };
  }
}

module.exports = ReportGenerator;
