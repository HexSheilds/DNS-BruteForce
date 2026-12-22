
'use strict';

const DynamicInputBuilder = require('./dynamic-input-builder');
const DynamicCandidateGenerator = require('./candidate-generator');
const DynamicCandidateCombiner = require('./dynamic-candidate-combiner');
const DynamicResolver = require('./dynamic-resolver');
const DynamicResultCollector = require('./dynamic-result-collector');
const DynamicWordlistCoordinator = require('./dynamic-wordlist-manager');

class DynamicBruteForceManager {
  constructor(options = {}) {
    this.inputBuilder =
      options.inputBuilder || new DynamicInputBuilder();

    this.candidateGenerator =
      options.candidateGenerator || new DynamicCandidateGenerator();

    this.candidateCombiner =
      options.candidateCombiner || new DynamicCandidateCombiner();

    this.resolver =
      options.resolver || new DynamicResolver(options.shuffleDnsOptions);

    this.resultCollector =
      options.resultCollector || new DynamicResultCollector();

    this.wordlistCoordinator =
      options.wordlistCoordinator || new DynamicWordlistCoordinator();
  }

  async run({
    domain,
    staticResolvedPath,
    passiveResolvedPath,
    passiveDiscoveredCount = 0,
    resolverPath,
    files,
    onChunkCompleted
  }) {
    if (!staticResolvedPath || !resolverPath || !files) {
      throw new Error(
        'Static input, resolver and workspace files are required'
      );
    }

    const phases = {};

    try {
      // Build Dynamic input from the union of Static and Passive Resolved results.
      phases.input = await this.inputBuilder.build({
        staticPath: staticResolvedPath,
        passivePath: passiveResolvedPath,
        passiveDiscoveredCount,
        outputPath: files.dynamicInput
      });

      if (phases.input.status === 'success') {
        // Prepare Dynamic wordlists.
        phases.wordlists = await this.wordlistCoordinator.run();

        if (phases.wordlists.status !== 'success') {
          throw new Error(
            `Dynamic wordlist preparation failed: ${
              phases.wordlists.error || phases.wordlists.status
            }`
          );
        }

        const wordlistPaths =
          this.wordlistCoordinator.getSourcePaths();

        // Generate candidates using AltDNS and DNSGen.
        phases.candidates = await this.candidateGenerator.run({
          inputPath: files.dynamicInput,
          altdnsOutputPath: files.altdnsCandidates,
          dnsgenOutputPath: files.dnsgenCandidates,
          altdnsLogPath: files.altdnsLog,
          dnsgenLogPath: files.dnsgenLog,
          wordlistPaths
        });

        if (phases.candidates.status !== 'success') {
          throw new Error('Dynamic candidate generation failed');
        }

        // CandidateGenerator reports partial failure when either provider
        // fails. Preserve the partial artifacts for diagnosis, but do not
        // resolve an incomplete candidate set as if it were complete.

        // Combine generated candidates in source order.
        phases.combination = await this.candidateCombiner.combine({
          altdnsPath: files.altdnsCandidates,
          dnsgenPath: files.dnsgenCandidates,
          outputPath: files.combinedCandidates
        });

        // Empty candidate sets skip resolution and collection entirely.
        if (phases.combination.status === 'no_results') {
          phases.resolution = undefined;
        } else if (phases.combination.status === 'success') {
          phases.resolution = await this.resolver.run({
            domain,
            inputPath: files.combinedCandidates,
            outputPath: files.dynamicResolved,
            resolverPath,
            logPath: files.dynamicResolveLog,
            wildcardOutputPath: files.dynamicWildcard,

            // Dynamic chunking workspace.
            chunkInputDir: files.dynamicChunkInputDir,
            chunkOutputDir: files.dynamicChunkOutputDir,
            chunkLogsDir: files.dynamicChunkLogsDir,
            manifestPath: files.dynamicChunkManifest,

            chunkSize: 10000,
            onChunkCompleted
          });

          if (
  !['success', 'no_results', 'partial_failure'].includes(
    phases.resolution.status
  )
) {
            throw new Error(
              `Dynamic resolution failed: ${
                phases.resolution.error || phases.resolution.status
              }`
            );
          }
        } else {
          throw new Error(
            `Dynamic candidate combination failed: ${
              phases.combination.error || phases.combination.status
            }`
          );
        }
      } else if (phases.input.status === 'no_results') {
        return {
          status: 'skipped',
          reason: 'No eligible Static or Passive Resolved input is available.',
          phases,
          outputs: { final: files.final || staticResolvedPath }
        };
      } else {
        throw new Error(
          `Dynamic input generation failed: ${
            phases.input.error || phases.input.status
          }`
        );
      }

      // Preserve Static output unchanged when no Dynamic candidates exist.
      if (phases.combination?.status === 'no_results') {
        return {
          status: 'success',
          phases,
          outputs: {
            staticOnly: undefined,
            dynamicOnly: undefined,
            common: undefined,
            final: files.final || staticResolvedPath
          }
        };
      }

      // Collect and compare Static, Passive and Dynamic results.
      phases.collection = await this.resultCollector.collect({
        staticPath: staticResolvedPath,
        passivePath: passiveResolvedPath,
        dynamicPath: files.dynamicResolved,
        staticOnlyPath: files.staticOnly,
        passiveOnlyPath: files.passiveOnly,
        newSubdomainsPath: files.newSubdomains,
        commonPath: files.common,
        altdnsPath: files.altdnsCandidates,
        dnsgenPath: files.dnsgenCandidates,
        finalPath: files.mergedFinal
      });

      return {
        status: phases.resolution?.status === 'partial_failure'
          ? 'partial_failure'
          : 'success',
        phases,
        outputs: {
          staticOnly: files.staticOnly,
          dynamicOnly: files.newSubdomains,
          newSubdomains: files.newSubdomains,
          common: files.common,
          final: files.mergedFinal
        }
      };
    } catch (error) {
      return {
        status: 'failed',
        error: error.message,
        phases
      };
    }
  }
}

module.exports = DynamicBruteForceManager;
