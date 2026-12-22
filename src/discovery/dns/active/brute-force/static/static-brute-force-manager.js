
'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const InputValidator = require('./input-validator');
const RunWorkspaceManager = require('./run-workspace-manager');
const AssetnoteRunner = require('./runners/assetnote-runner');
const CrunchRunner = require('./runners/crunch-runner');
const ShuffleDnsRunner = require('./runners/shuffle-dns-runner');
const PassiveDiscoveryManager = require('./passive-discovery-manager');
const ResultCollector = require('./result-collector');
const ReportGenerator = require('./report-generator');
const ChunkManager = require('./chunk-manager');
const DynamicBruteForceManager = require('../dynamic/dynamic-brute-force-manager');
const LocalResultStore = require('./local-result-store');
const DnsRecordEnumerator = require('../../../records/dns-record-enumerator');
const FinalInventoryBuilder = require('./final-inventory-builder');
const TakeoverHandoffGenerator = require('./takeover-handoff-generator');

class StaticBruteForceManager {
  constructor(options = {}) {
    this.validator = options.validator || new InputValidator();
    this.workspaceManager =
      options.workspaceManager || new RunWorkspaceManager();

    this.assetnoteRunner =
      options.assetnoteRunner || new AssetnoteRunner();

    this.crunchRunner =
      options.crunchRunner || new CrunchRunner();

    this.shuffleDnsRunner = options.shuffleDnsRunner || null;

    this.passiveManager =
      options.passiveManager || new PassiveDiscoveryManager();

    this.resultCollector =
      options.resultCollector || new ResultCollector();

    this.reportGenerator =
      options.reportGenerator || new ReportGenerator();

    this.dynamicManager =
      options.dynamicManager || new DynamicBruteForceManager();

    this.chunkManager =
      options.chunkManager || null;
    this.localResultStore = options.localResultStore || new LocalResultStore();
    this.dnsRecordEnumerator = options.dnsRecordEnumerator || null;
    this.finalInventoryBuilder = options.finalInventoryBuilder || new FinalInventoryBuilder();
    this.takeoverHandoffGenerator = options.takeoverHandoffGenerator || new TakeoverHandoffGenerator();
  }

  async getOutputStatus(result, outputPath) {
    if (result.status === 'timeout') {
      return 'timeout';
    }

    if (result.status !== 'success') {
      return 'failed';
    }

    try {
      const stats = await fs.stat(outputPath);
      return stats.size > 0 ? 'success' : 'no_results';
    } catch {
      return 'no_results';
    }
  }

  async countLines(filePath) {
    try {
      const content = await fs.readFile(filePath, 'utf8');

      return content
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(Boolean).length;
    } catch (error) {
      if (error.code === 'ENOENT') {
        return 0;
      }

      throw error;
    }
  }

  normalizeFqdn(value) {
    return value.trim().toLowerCase().replace(/\.+$/, '');
  }

  async readCandidateSet(filePath) {
    if (typeof filePath !== 'string' || !filePath) return new Set();
    try {
      const content = await fs.readFile(filePath, 'utf8');

      return new Set(
        content
          .split(/\r?\n/)
          .map(value => this.normalizeFqdn(value))
          .filter(Boolean)
      );
    } catch (error) {
      if (error.code === 'ENOENT') {
        return new Set();
      }

      throw error;
    }
  }
////////////////
  async persistDynamicChunk({
    outputPath,
    altdnsSet = new Set(),
    dnsgenSet = new Set(),
    newSubdomainFqdns = new Set(),
    knownSubdomainFqdns = new Set(),
    counters = { newSubdomains: 0, previouslyKnownSubdomains: 0 }
  }) {
    return this.persistFileChunk({ outputPath, newSubdomainFqdns, knownSubdomainFqdns, counters });
  }

  async persistStaticChunk({
    outputPath,
    newSubdomainFqdns = new Set(),
    knownSubdomainFqdns = new Set(),
    counters = { newSubdomains: 0, previouslyKnownSubdomains: 0 }
  }) {
    return this.persistFileChunk({ outputPath, newSubdomainFqdns, knownSubdomainFqdns, counters });
  }

  async persistFileChunk({ outputPath, newSubdomainFqdns, knownSubdomainFqdns, counters }) {
    let content = '';
    try { content = await fs.readFile(outputPath, 'utf8'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const subdomains = [...new Set(content.split(/\r?\n/).map(value => this.normalizeFqdn(value)).filter(Boolean))];
    let added = 0;
    for (const fqdn of subdomains) {
      if (!newSubdomainFqdns.has(fqdn) && !knownSubdomainFqdns.has(fqdn)) {
        newSubdomainFqdns.add(fqdn);
        counters.newSubdomains++;
        added++;
      }
    }
    return { persisted: subdomains.length, newSubdomains: added, previouslyKnownSubdomains: 0 };
  }

  async runWordlistStage(runner, input) {
    try {
      const result = await runner.run(input);

      return {
        status: await this.getOutputStatus(result, input.outputPath),
        durationMs: result.durationMs,
        error: result.status === 'success' ? null : result.status
      };
    } catch (error) {
      return {
        status: 'failed',
        error: error.message
      };
    }
  }

  async runChunkedWordlistStage({
    source,
    runner,
    wordlistPath,
    outputPath,
    chunksRoot,
    checkpointPath,
    domain,
    resolverPath,
    onChunkEvent
  }) {
    const summary = await this.chunkManager.runWordlist({
      source,
      domain,
      wordlistPath,
      resolverPath,
      outputPath,
      chunksRoot,
      checkpointPath,
      runner,
      onChunkEvent
    });

    return {
      ...summary,
      durationMs: summary.totalDurationMs
    };
  }

  async writeMetadata({
    validation,
    workspace,
    startedAt,
    completedAt,
    overallStatus,
    stages,
    collected,
    inventoryCounts = {},
    inventoryPaths = {},
    dnsRecordsReport = null
  }) {
    const selectedMethods = validation.selectedMethods;

    const metadata = {
      schemaVersion: 1,
      tool: 'DNS BruteForce',
      module: 'DNS Brute Force',
      mode: 'Passive Discovery + optional Static and Dynamic',
      domain: validation.domain,
      runId: workspace.runId,
      startedAt,
      completedAt,
      overallStatus,
      selectedMethods,

      wordlists: {
        assetnote: selectedMethods.includes('assetnote')
          ? {
              path: validation.wordlists.assetnotePath,
              ...validation.wordlists.assetnoteStats
            }
          : null,

        crunch: selectedMethods.includes('crunch')
          ? {
              path: validation.wordlists.crunchPath,
              ...validation.wordlists.crunchStats
            }
          : null,
        staticCombined: validation.wordlists.combinedPath
          ? { path: validation.wordlists.combinedPath, ...validation.wordlists.combinedStats }
          : null
      },

      stages,
      dnsRecords: dnsRecordsReport,

      results: {
        assetnote: collected.sourceStats.assetnote?.count ?? 0,
        crunch: collected.sourceStats.crunch?.count ?? 0,
        staticCombined: collected.sourceStats.staticCombined?.count ?? 0,
        passive: stages.passiveResolve?.count ?? 0,

        staticTotalUnique:
          collected.staticTotalUnique ?? collected.totalUnique,
        totalDiscoveredUnique: inventoryCounts.discovered ?? stages.passiveResolve?.discoveredCount ?? 0,
        totalResolvedUnique: inventoryCounts.resolved ?? stages.passiveResolve?.resolvedCount ?? stages.passiveResolve?.count ?? 0,
        totalUnresolvedUnique: inventoryCounts.unresolved ?? stages.passiveResolve?.unresolvedCount ?? 0,
        totalNotCheckedUnique: inventoryCounts.notChecked ?? 0,
        inventory: inventoryPaths,

        dynamic: collected.dynamic
          ? {
              staticCount: collected.dynamic.staticCount,
              dynamicCount: collected.dynamic.dynamicCount,
              staticOnlyCount: collected.dynamic.staticOnlyCount,
              dynamicOnlyCount: collected.dynamic.dynamicOnlyCount,
              commonCount: collected.dynamic.commonCount,
              newCount: collected.dynamic.newCount,
              finalCount: collected.dynamic.finalCount,
              combinedCount: collected.dynamic.combinedCount ?? collected.dynamic.finalCount,
              outputs: collected.dynamic.outputs
            }
          : null,

        totalUnique: collected.totalUnique
      }
    };

    await fs.writeFile(
      workspace.files.metadata,
      `${JSON.stringify(metadata, null, 2)}\n`,
      'utf8'
    );
  }

  async run(domain, options = {}) {
    const startedAt = new Date().toISOString();

    const validation = await this.validator.validate(
      domain,
      options.methods,
      { dynamic: options.dynamic === true }
    );

    const selectedMethods = validation.selectedMethods;

    const useAssetnote = selectedMethods.includes('assetnote');
    const useCrunch = selectedMethods.includes('crunch');
    const usePassive = selectedMethods.includes('passive');

    const workspace = await this.workspaceManager.create(
      validation.domain,
      validation.config
    );

    const newSubdomainFqdns = new Set();
    const knownSubdomainFqdns = await this.localResultStore.getKnownSubdomains(validation.domain);
    const counters = { newSubdomains: 0, previouslyKnownSubdomains: 0 };

    try {
      const config = validation.config;
      const onStageComplete = options.onStageComplete;
      const onChunkEvent = options.onChunkEvent;

      if (
        config.chunking.enabled &&
        (useAssetnote || useCrunch)
      ) {
        this.chunkManager =
          this.chunkManager ||
          new ChunkManager({
            chunkSize: config.chunking.size,
            parallelChunks: config.chunking.parallelChunks
          });
      }

      this.shuffleDnsRunner =
        this.shuffleDnsRunner ||
        new ShuffleDnsRunner({
          timeoutMs: config.shuffleDns.timeoutMs,
          concurrency: config.shuffleDns.concurrency,
          wildcardConcurrency: config.shuffleDns.wildcardConcurrency,
          retries: config.shuffleDns.retries
        });

      this.assetnoteRunner.shuffleDnsRunner = this.shuffleDnsRunner;
      this.crunchRunner.shuffleDnsRunner = this.shuffleDnsRunner;

      const stages = {};
      const warnings = [...validation.warnings];
      const errors = [];

      const commonInput = {
        domain: validation.domain,
        resolverPath: validation.resolverPath
      };

      const notifyStage = async event => {
        if (typeof onStageComplete !== 'function') {
          return;
        }

        try {
          await onStageComplete(event);
        } catch (error) {
          warnings.push(
            `Stage notification failed: ${error.message}`
          );
        }
      };
const onStaticChunkPersist = async chunk => {
  await this.persistStaticChunk({ outputPath: chunk.outputPath, newSubdomainFqdns, knownSubdomainFqdns, counters });
};
      // Merge selected Static wordlists once and resolve the deduplicated set in one pass.
      const selectedWordlistMethods = config.execution.order.filter(stage =>
        ['crunch', 'assetnote'].includes(stage) && selectedMethods.includes(stage)
      );
      const combinedRunnerStage = selectedWordlistMethods[0] || null;
      let combinedWordlistExecuted = false;

      // Execute selected methods in configured order.
      for (const stage of config.execution.order) {
        if (!selectedMethods.includes(stage)) {
          continue;
        }

        // Crunch and Assetnote are merged/deduplicated by Preflight and resolved once.
        if (stage === 'crunch' || stage === 'assetnote') {
          if (stage !== combinedRunnerStage) {
            stages[stage] = { status: 'merged', mergedInto: 'staticCombined' };
            continue;
          }

          const runner = stage === 'crunch' ? this.crunchRunner : this.assetnoteRunner;
          const outputPath = workspace.files.staticCombined;
          const wordlistPath = validation.wordlists.combinedPath;
          let result;

          if (config.chunking.enabled) {
            result = await this.chunkManager.runWordlist({
              source: stage,
              ...commonInput,
              wordlistPath,
              outputPath,
              chunksRoot: path.join(workspace.rootDir, 'chunks', 'static-combined'),
              checkpointPath: path.join(workspace.rootDir, 'static-combined-checkpoint.json'),
              runner,
              onChunkEvent,
              onChunkPersist: onStaticChunkPersist
            });
          } else {
            result = await this.runWordlistStage(runner, {
              ...commonInput,
              wordlistPath,
              outputPath,
              wildcardOutputPath: workspace.files.wildcardAssetnote,
              logPath: `${workspace.logsDir}/static-combined.log`
            });
          }

          stages.staticCombined = result;
          for (const method of selectedWordlistMethods) {
            stages[method] = { status: 'merged', mergedInto: 'staticCombined' };
          }
          combinedWordlistExecuted = true;

          await notifyStage({
            stage: 'staticCombined',
            sourceMethods: selectedWordlistMethods,
            ...result,
            outputPath
          });

          continue;
        }

        // Passive Discovery followed by Passive Resolve
        if (stage === 'passive') {
          let passiveDiscovery = {
            status: 'no_results',
            discoveredCount: 0
          };

          try {
            passiveDiscovery = await this.passiveManager.run({
              domain: validation.domain,
              config,
              outputPath: workspace.files.passiveDiscovered,
              logsDir: workspace.logsDir,
              sourceOutputPaths: {
                subfinder: workspace.files.subfinder,
                findomain: workspace.files.findomain,
                amass: workspace.files.amass
              },
              signal: options.signal,
              onToolEvent: options.onToolEvent
            });

            stages.passiveDiscovery = {
              status: passiveDiscovery.status,
              discoveredCount: passiveDiscovery.discoveredCount,
              toolResults: passiveDiscovery.toolResults || {}
            };
          } catch (error) {
            stages.passiveDiscovery = {
              status: 'failed',
              error: error.message
            };
          }

          await notifyStage({
            stage: 'passiveDiscovery',
            ...stages.passiveDiscovery,
            outputPath: workspace.files.passiveDiscovered
          });

          await fs.writeFile(
            workspace.files.passiveResolved,
            '',
            { flag: 'a' }
          );

          if (passiveDiscovery.discoveredCount > 0) {
            try {
              const result = await this.shuffleDnsRunner.run({
                ...commonInput,
                mode: 'resolve',
                inputPath: workspace.files.passiveDiscovered,
                outputPath: workspace.files.passiveResolved,
                wildcardOutputPath: workspace.files.wildcardPassive,
                logPath: `${workspace.logsDir}/passive-resolve.log`
              });

              const passiveStatus = await this.getOutputStatus(
                result,
                workspace.files.passiveResolved
              );

              stages.passiveResolve = {
                status: passiveStatus,
                count: passiveStatus === 'success'
                  ? await this.countLines(workspace.files.passiveResolved)
                  : 0,
                durationMs: result.durationMs
              };
            } catch (error) {
              stages.passiveResolve = {
                status: 'failed',
                error: error.message
              };
            }
          } else {
            stages.passiveResolve = {
              status: 'no_results',
              skipped: true
            };
          }

          await notifyStage({
            stage: 'passiveResolve',
            ...stages.passiveResolve,
            outputPath: workspace.files.passiveResolved
          });
        }
      }

      // Preserve every passive candidate, including names that did not resolve.
      let passiveCandidates = [];
      if (usePassive) {
        workspace.files.passiveUnresolved ||= path.join(workspace.rootDir, 'passive-unresolved.txt');
        workspace.files.passiveCandidatesJson ||= path.join(workspace.rootDir, 'passive-candidates.json');
        const discoveredText = await fs.readFile(workspace.files.passiveDiscovered, 'utf8').catch(error => error.code === 'ENOENT' ? '' : Promise.reject(error));
        const resolvedText = await fs.readFile(workspace.files.passiveResolved, 'utf8').catch(error => error.code === 'ENOENT' ? '' : Promise.reject(error));
        const discovered = [...new Set(discoveredText.split(/\r?\n/).map(value => this.normalizeFqdn(value)).filter(Boolean))].sort();
        const resolved = new Set(resolvedText.split(/\r?\n/).map(value => this.normalizeFqdn(value)).filter(Boolean));
        const sourceNames = ['Subfinder', 'Findomain', 'Amass'];
        const sourceSets = await Promise.all([workspace.files.subfinder, workspace.files.findomain, workspace.files.amass].map(file => this.readCandidateSet(file)));
        const passiveResolutionCompleted = ['success', 'no_results'].includes(stages.passiveResolve?.status);
        passiveCandidates = discovered.map(hostname => ({
          hostname,
          dns: {
            status: resolved.has(hostname)
              ? 'resolved'
              : passiveResolutionCompleted ? 'unresolved' : 'not_checked'
          },
          sources: sourceNames.filter((name, index) => sourceSets[index].has(hostname))
        }));
        for (const candidate of passiveCandidates) {
          if (knownSubdomainFqdns.has(candidate.hostname)) {
            if (candidate.dns.status === 'unresolved') counters.previouslyKnownSubdomains++;
          } else if (!newSubdomainFqdns.has(candidate.hostname)) {
            newSubdomainFqdns.add(candidate.hostname);
            counters.newSubdomains++;
          }
        }
        const unresolved = passiveCandidates.filter(item => item.dns.status === 'unresolved').map(item => item.hostname);
        await fs.writeFile(workspace.files.passiveUnresolved, unresolved.length ? `${unresolved.join('\n')}\n` : '', 'utf8');
        await fs.writeFile(workspace.files.passiveCandidatesJson, `${JSON.stringify(passiveCandidates, null, 2)}\n`, 'utf8');
        stages.passiveResolve = {
          ...(stages.passiveResolve || {}),
          discoveredCount: discovered.length,
          resolvedCount: passiveCandidates.filter(item => item.dns.status === 'resolved').length,
          unresolvedCount: unresolved.length,
          unresolvedOutputPath: workspace.files.passiveUnresolved,
          candidatesOutputPath: workspace.files.passiveCandidatesJson
        };
      }

      // Collect only selected method outputs.
      const collected = await this.resultCollector.collect({
        staticCombinedPath: combinedWordlistExecuted ? workspace.files.staticCombined : null,
        domain: validation.domain,
        assetnoteWordlistPath: useAssetnote ? validation.wordlists.assetnotePath : null,
        crunchWordlistPath: useCrunch ? validation.wordlists.crunchPath : null,
        assetnotePath: null,
        crunchPath: null,
        passivePath: usePassive ? workspace.files.passiveResolved : null,

        passiveSourcePaths: usePassive
          ? {
              Subfinder: workspace.files.subfinder,
              Findomain: workspace.files.findomain,
              Amass: workspace.files.amass
            }
          : {},
        passiveToolResults: usePassive
          ? Object.fromEntries(Object.entries(stages.passiveDiscovery?.toolResults || {}).map(([name, value]) => [name.toLowerCase(), value]))
          : {},

        finalPath: workspace.files.final
      });

      collected.staticTotalUnique = collected.totalUnique;

      // Dynamic discovery is opt-in per run; config.enabled only permits the feature.
      if (config.dynamic?.enabled === true && options.dynamic === true) {
        try {
          // Candidate files are generated during Dynamic execution.
          // Load them lazily when the first successful chunk is delivered.
          let dynamicSourceSetsPromise;

          const getDynamicSourceSets = () => {
            if (!dynamicSourceSetsPromise) {
              dynamicSourceSetsPromise = Promise.all([
                this.readCandidateSet(workspace.files.altdnsCandidates),
                this.readCandidateSet(workspace.files.dnsgenCandidates)
              ]).then(([altdnsSet, dnsgenSet]) => ({
                altdnsSet,
                dnsgenSet
              }));
            }

            return dynamicSourceSetsPromise;
          };

          const onDynamicChunkCompleted = async chunk => {
            if (chunk.status !== 'success') {
              return;
            }

            const { altdnsSet, dnsgenSet } =
              await getDynamicSourceSets();

            await this.persistDynamicChunk({
              outputPath: chunk.outputPath,
              altdnsSet,
              dnsgenSet,
              newSubdomainFqdns,
              knownSubdomainFqdns,
              counters
            });
          };

          const dynamicResult = await this.dynamicManager.run({
            domain: validation.domain,
            staticResolvedPath: workspace.files.staticCombined,
            passiveResolvedPath: workspace.files.passiveResolved,
            passiveDiscoveredCount: stages.passiveDiscovery?.discoveredCount ?? 0,
            resolverPath: validation.resolverPath,
            files: workspace.files,
            
            onChunkCompleted: onDynamicChunkCompleted
          });

          stages.dynamic = {
            status: dynamicResult.status === 'partial_failure'
              ? 'partial_success'
              : dynamicResult.status,
            reason: dynamicResult.reason || null,
            error: dynamicResult.error || null,
            phases: dynamicResult.phases || {}
          };

          if (
            ['success', 'partial_failure'].includes(dynamicResult.status) &&
            dynamicResult.phases?.collection
          ) {
            const dynamicCollection = dynamicResult.phases.collection;

            stages.dynamic.input = dynamicResult.phases.input;
            stages.dynamic.candidates = dynamicResult.phases.candidates;
            stages.dynamic.resolution = dynamicResult.phases.resolution;
            stages.dynamic.collection = dynamicCollection;

            collected.staticTotalUnique = dynamicCollection.staticCount;
            collected.dynamic = dynamicCollection;
            collected.totalUnique = dynamicCollection.combinedCount ?? dynamicCollection.finalCount ?? dynamicCollection.totalUnique ?? collected.totalUnique;
            collected.finalPath = dynamicCollection.outputs?.combinedPath ?? dynamicCollection.finalPath ?? workspace.files.mergedFinal;
          } else if (['success', 'skipped'].includes(dynamicResult.status)) {
            stages.dynamic.input = dynamicResult.phases?.input;
            stages.dynamic.candidates = dynamicResult.phases?.candidates;
            stages.dynamic.combination = dynamicResult.phases?.combination;
          } else {
            warnings.push(
              `Dynamic DNS Brute Force failed: ${
                dynamicResult.error || 'Unknown error'
              }`
            );
          }

          await notifyStage({
            stage: 'dynamic',
            ...stages.dynamic,
            outputPath: workspace.files.mergedFinal
          });
        } catch (error) {
          stages.dynamic = {
            status: 'failed',
            error: error.message
          };

          warnings.push(
            `Dynamic DNS Brute Force failed: ${error.message}`
          );

          await notifyStage({
            stage: 'dynamic',
            ...stages.dynamic
          });
        }
      }

      if (config.dynamic?.enabled === true && options.dynamic !== true) {
        stages.dynamic = { status: 'skipped', reason: 'Dynamic mode was not explicitly selected.' };
        await notifyStage({ stage: 'dynamic', ...stages.dynamic });
      }

      // Read final collected subdomains.
      const finalContent = await fs.readFile(
        collected.finalPath,
        'utf8'
      );

      const finalSubdomains = [
        ...new Set(
          finalContent
            .split(/\r?\n/)
            .map(item => this.normalizeFqdn(item))
            .filter(Boolean)
        )
      ];

      // All run state and artifacts are persisted as local JSON/TXT files.
      for (const fqdn of finalSubdomains) {
        if (knownSubdomainFqdns.has(fqdn)) {
          if (!newSubdomainFqdns.has(fqdn)) counters.previouslyKnownSubdomains++;
        } else if (!newSubdomainFqdns.has(fqdn)) {
          newSubdomainFqdns.add(fqdn);
          counters.newSubdomains++;
        }
      }

      const finalInventory = await this.finalInventoryBuilder.build({
        domain: validation.domain,
        validation,
        workspace,
        passiveCandidates,
        stages,
        collected,
        finalPath: collected.finalPath
      });
      await this.finalInventoryBuilder.write({ inventory: finalInventory, files: workspace.files, rootDir: workspace.rootDir });
      const persistentInventory = finalInventory.items;

      const executionStatuses = [
        stages.crunch?.status,
        stages.assetnote?.status,
        stages.passiveDiscovery?.status,
        stages.passiveResolve?.status,
        stages.staticCombined?.status,
        stages.dynamic?.status
      ].filter(Boolean);

      const hasFailure = executionStatuses.some(status =>
        ['failed', 'timeout', 'partial_success'].includes(status)
      );
      const hasSuccessfulExecution = executionStatuses.some(status =>
        ['success', 'no_results', 'partial_success'].includes(status)
      );

      let overallStatus = finalInventory.counts.discovered > 0
        ? (hasFailure ? 'partial_success' : 'success')
        : (hasSuccessfulExecution ? 'no_results' : 'failed');

      let dnsRecordsReport = null;
      if (validation.config.dnsRecords?.enabled === true) {
        const resolvedHostnames = persistentInventory
          .filter(item => item.dns?.status === 'resolved')
          .map(item => item.hostname);

        if (resolvedHostnames.length === 0) {
          stages.dnsRecordEnumeration = {
            status: 'skipped',
            hostnameCount: 0,
            reason: 'No resolved hostnames are available for DNS record enumeration.'
          };
        } else {
          try {
            const dnsRecordEnumerator = this.dnsRecordEnumerator ||
              new DnsRecordEnumerator(validation.config.dnsRecords);

            dnsRecordsReport = await dnsRecordEnumerator.enumerate(
              resolvedHostnames,
              workspace.files.dnsRecordsJson,
              { domain: validation.domain }
            );

            stages.dnsRecordEnumeration = {
              status: 'success',
              inputCount: resolvedHostnames.length,
              hostnameCount: dnsRecordsReport.hostnameCount,
              outputPath: workspace.files.dnsRecordsJson
            };
          } catch (error) {
            stages.dnsRecordEnumeration = { status: 'failed', error: error.message };
            warnings.push(`DNS record enumeration failed: ${error.message}`);
          }
        }
      } else {
        stages.dnsRecordEnumeration = {
          status: 'skipped',
          reason: 'DNS record enumeration is disabled in configuration.'
        };
      }

      if (stages.dnsRecordEnumeration?.status === 'failed' && overallStatus === 'success') {
        overallStatus = 'partial_success';
      }

      // Generate the versioned, data-only contract consumed by Phase 2.
      try {
        const handoff = this.takeoverHandoffGenerator.build({
          domain: validation.domain,
          runId: workspace.runId,
          overallStatus,
          inventory: finalInventory,
          dnsRecordsReport,
          dnsEnumerationStatus:
            stages.dnsRecordEnumeration?.status || 'not_run'
        });

        await this.takeoverHandoffGenerator.write({
          handoff,
          outputPath: workspace.files.takeoverHandoffJson ||
            path.join(workspace.rootDir, 'takeover-handoff.json')
        });
      } catch (error) {
        overallStatus = 'failed';
        errors.push({
          stage: 'takeoverHandoff',
          message: error.message
        });
      }

      await this.localResultStore.saveRun({ domain: validation.domain, runId: workspace.runId, candidates: persistentInventory });

      const completedAt = new Date().toISOString();

      // Write metadata.
      try {
        await this.writeMetadata({
          validation,
          workspace,
          startedAt,
          completedAt,
          overallStatus,
          stages,
          collected,
          inventoryCounts: finalInventory.counts,
          inventoryPaths: {
            inventory: workspace.files.finalInventoryJson || path.join(workspace.rootDir, 'final-inventory.json'),
            resolved: workspace.files.finalResolvedInventory || path.join(workspace.rootDir, 'final-resolved-subdomains.txt'),
            unresolved: workspace.files.finalUnresolved || path.join(workspace.rootDir, 'final-unresolved-subdomains.txt'),
            notChecked: workspace.files.finalNotChecked || path.join(workspace.rootDir, 'final-not-checked-subdomains.txt')
          },
          dnsRecordsReport
        });
      } catch (error) {
        errors.push({
          stage: 'metadata',
          message: error.message
        });
      }

      // Generate final reports.
      try {
        await this.reportGenerator.generate({
          domain: validation.domain,
          runId: workspace.runId,
          startedAt,
          completedAt,
          overallStatus,
          stages,
          warnings,
          errors,

          resultSummary: {
            selectedMethods,

            staticTotalUnique:
              collected.staticTotalUnique ?? collected.totalUnique,

            totalUnique: collected.totalUnique,
            // Keep Passive discovery metrics separate from the full local
            // inventory, which also contains active brute-force results.
            discoveredCount: passiveCandidates.length,
            resolvedCount: passiveCandidates.filter(item => item.dns?.status === 'resolved').length,
            unresolvedCount: passiveCandidates.filter(item => item.dns?.status === 'unresolved').length,
            totalDiscoveredUnique: finalInventory.counts.discovered,
            totalResolvedUnique: finalInventory.counts.resolved,
            totalUnresolvedUnique: finalInventory.counts.unresolved,
            totalNotCheckedUnique: finalInventory.counts.notChecked,
            discoveredCandidates: persistentInventory,
            inventory: {
              counts: finalInventory.counts,
              paths: {
                inventory: workspace.files.finalInventoryJson || path.join(workspace.rootDir, 'final-inventory.json'),
                resolved: workspace.files.finalResolvedInventory || path.join(workspace.rootDir, 'final-resolved-subdomains.txt'),
                unresolved: workspace.files.finalUnresolved || path.join(workspace.rootDir, 'final-unresolved-subdomains.txt'),
                notChecked: workspace.files.finalNotChecked || path.join(workspace.rootDir, 'final-not-checked-subdomains.txt')
              }
            },
            newSubdomains: counters.newSubdomains,
            previouslyKnownSubdomains: counters.previouslyKnownSubdomains,
            dynamic: collected.dynamic || null,

            sourceStats: collected.sourceStats,
            provenance: finalInventory.provenance,
            dnsRecords: dnsRecordsReport
          },

          reportJsonPath: workspace.files.reportJson,
          reportTextPath: workspace.files.reportText
        });
      } catch (error) {
        errors.push({
          stage: 'report',
          message: error.message
        });
      }

      return {
        domain: validation.domain,
        runId: workspace.runId,
        status: overallStatus,
        selectedMethods,
        stages,
        warnings,
        errors,
        results: collected,
        files: workspace.files
      };
    } catch (error) {
      throw error;
    }
  }
}

module.exports = StaticBruteForceManager;
