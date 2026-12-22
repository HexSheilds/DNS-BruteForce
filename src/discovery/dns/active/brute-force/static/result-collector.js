
'use strict';

const fs = require('node:fs/promises');

class ResultCollector {
  async collect({
    assetnotePath,
    crunchPath,
    staticCombinedPath,
    domain,
    assetnoteWordlistPath,
    crunchWordlistPath,
    passivePath,
    passiveSourcePaths = {},
    passiveToolResults = {},
    finalPath
  }) {
    const sources = [
      { name: 'Assetnote', path: assetnotePath },
      { name: 'Crunch', path: crunchPath }
    ];

    const results = new Set();
    const provenance = {};
    const sourceStats = {};
    const errors = [];
    let passiveResolvedCount = 0;
    const passiveDiscovered = new Set();

    async function readEntries(filePath) {
      const content = await fs.readFile(filePath, 'utf8');

      return new Set(
        content.split(/\r?\n/)
          .map(line => line.trim().toLowerCase().replace(/\.$/, ''))
          .filter(Boolean)
      );
    }

    function addSource(entry, source) {
      results.add(entry);

      if (!provenance[entry]) {
        provenance[entry] = [];
      }

      if (!provenance[entry].includes(source)) {
        provenance[entry].push(source);
      }
    }

    if (staticCombinedPath) {
      try {
        const resolvedEntries = await readEntries(staticCombinedPath);
        const sourceWordlists = [
          { name: 'Assetnote', path: assetnoteWordlistPath },
          { name: 'Crunch', path: crunchWordlistPath }
        ];
        const sourceEntries = {};
        for (const source of sourceWordlists) {
          if (!source.path) continue;
          try {
            const rawEntries = await readEntries(source.path);
            sourceEntries[source.name] = new Set([...rawEntries].map(entry => {
              if (!domain || entry === domain || entry.endsWith(`.${domain}`)) return entry;
              return `${entry}.${domain}`;
            }));
          } catch (error) {
            sourceEntries[source.name] = new Set();
            if (error.code !== 'ENOENT') errors.push({ source: source.name, message: error.message });
          }
        }
        for (const entry of resolvedEntries) {
          addSource(entry, 'StaticCombined');
          for (const [sourceName, wordlistEntries] of Object.entries(sourceEntries)) {
            if (wordlistEntries.has(entry)) addSource(entry, sourceName);
          }
        }
        sourceStats.staticCombined = { status: 'success', count: resolvedEntries.size };
        for (const source of sourceWordlists) {
          if (!source.path) continue;
          const entries = sourceEntries[source.name] || new Set();
          const resolvedCount = [...entries].filter(entry => resolvedEntries.has(entry)).length;
          sourceStats[source.name] = { status: 'success', count: resolvedCount, inputCount: entries.size };
        }
      } catch (error) {
        sourceStats.staticCombined = { status: error.code === 'ENOENT' ? 'no_results' : 'failed', count: 0 };
        if (error.code !== 'ENOENT') errors.push({ source: 'StaticCombined', message: error.message });
      }
    } else {
      for (const source of sources) {
        if (!source.path) continue;
        try {
          const entries = await readEntries(source.path);
          sourceStats[source.name] = { status: 'success', count: entries.size };
          for (const entry of entries) addSource(entry, source.name);
        } catch (error) {
          sourceStats[source.name] = { status: error.code === 'ENOENT' ? 'no_results' : 'failed', count: 0 };
          if (error.code !== 'ENOENT') errors.push({ source: source.name, message: error.message });
        }
      }
    }

    if (passivePath) {
      try {
        const resolved = await readEntries(passivePath);
        passiveResolvedCount = resolved.size;
        for (const entry of resolved) addSource(entry, 'Passive');
        const toolSources = Object.entries(passiveSourcePaths);

        for (const [tool, filePath] of toolSources) {
          try {
            const discovered = await readEntries(filePath);
            for (const entry of discovered) passiveDiscovered.add(entry);
            let resolvedCount = 0;

            for (const entry of discovered) {
              if (resolved.has(entry)) {
                addSource(entry, tool);
                resolvedCount++;
              }
            }

            const toolResult = passiveToolResults[tool.toLowerCase()] || {};
            const status = toolResult.status || (discovered.size ? 'success' : 'no_results');
            sourceStats[tool] = {
              status,
              executionStatus: toolResult.executionStatus || (status === 'failed' || status === 'timeout' ? status : 'success'),
              discoveredCount: discovered.size,
              resolvedCount,
              unresolvedCount: Math.max(0, discovered.size - resolvedCount),
              // Legacy alias retained for existing consumers: count means resolved.
              count: resolvedCount
            };
          } catch (error) {
            sourceStats[tool] = {
              status: error.code === 'ENOENT' ? 'no_results' : 'failed',
              count: 0
            };

            if (error.code !== 'ENOENT') {
              errors.push({ source: tool, message: error.message });
            }
          }
        }
      } catch (error) {
        errors.push({ source: 'PassiveResolve', message: error.message });
      }
    }

    // Stable lowercase aliases are used by the report/metadata contract.
    if (sourceStats.Assetnote) sourceStats.assetnote = sourceStats.Assetnote;
    if (sourceStats.Crunch) sourceStats.crunch = sourceStats.Crunch;
    if (passivePath) {
      sourceStats.passive = {
        status: passiveDiscovered.size > 0 ? 'success' : 'no_results',
        discoveredCount: passiveDiscovered.size,
        resolvedCount: passiveResolvedCount,
        unresolvedCount: Math.max(0, passiveDiscovered.size - passiveResolvedCount),
        // Legacy alias retained for existing consumers.
        count: passiveResolvedCount
      };
    }

    const finalResults = [...results].sort();

    await fs.writeFile(
      finalPath,
      finalResults.length ? `${finalResults.join('\n')}\n` : '',
      'utf8'
    );

    return {
      status: errors.length
        ? (finalResults.length ? 'partial_success' : 'failed')
        : (finalResults.length ? 'success' : 'no_results'),
      totalUnique: finalResults.length,
      sourceStats,
      provenance,
      errors,
      finalPath
    };
  }
}

module.exports = ResultCollector;
