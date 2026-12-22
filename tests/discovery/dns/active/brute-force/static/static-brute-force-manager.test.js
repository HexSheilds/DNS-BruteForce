
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const StaticBruteForceManager = require(
  '../../../../../../src/discovery/dns/active/brute-force/static/static-brute-force-manager'
);




const ResultCollector = require(
  '../../../../../../src/discovery/dns/active/brute-force/static/result-collector'
);
const LocalResultStore = require(
  '../../../../../../src/discovery/dns/active/brute-force/static/local-result-store'
);

test('StaticBruteForceManager integrates chunked sources and independent passive discovery', async t => {
  const tempRoot = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-static-integration-')
  );

  t.after(async () => {
    await fs.rm(tempRoot, { recursive: true, force: true });
  });

  const config = {
    execution: {
      domainPerRun: 1,
      order: ['crunch', 'passive', 'assetnote']
    },
    chunking: {
      enabled: true,
      size: 2,
      parallelChunks: 1,
      resume: true
    },
    shuffleDns: {
      timeoutMs: 1000,
      concurrency: 1,
      wildcardConcurrency: 1,
      retries: 0
    },
    passiveDiscovery: {
      output: 'passive-discovered.txt'
    },
    outputs: {
      assetnote: 'assetnote-resolved.txt',
      crunch: 'crunch-resolved.txt',
      passive: 'passive-resolved.txt',
      final: 'final-resolved-subdomains.txt'
    },
    dnsRecords: { enabled: true }
  };

  const workspaceRoot = path.join(tempRoot, 'workspace');
  const logsDir = path.join(workspaceRoot, 'logs');

  await fs.mkdir(logsDir, { recursive: true });

  const files = {
    assetnote: path.join(workspaceRoot, config.outputs.assetnote),
    crunch: path.join(workspaceRoot, config.outputs.crunch),
    staticCombined: path.join(workspaceRoot, 'static-combined-resolved.txt'),
    passiveDiscovered: path.join(
      workspaceRoot,
      config.passiveDiscovery.output
    ),
    passiveResolved: path.join(workspaceRoot, config.outputs.passive),
    wildcardAssetnote: path.join(workspaceRoot, 'assetnote-wildcard-ips.txt'),
    wildcardCrunch: path.join(workspaceRoot, 'crunch-wildcard-ips.txt'),
    wildcardPassive: path.join(workspaceRoot, 'passive-wildcard-ips.txt'),
    final: path.join(workspaceRoot, config.outputs.final),
    metadata: path.join(workspaceRoot, 'metadata.json'),
    reportJson: path.join(workspaceRoot, 'report.json'),
    reportText: path.join(workspaceRoot, 'report.txt')
  };

  const workspace = {
    domain: 'example.com',
    runId: 'run-integration-test',
    rootDir: workspaceRoot,
    logsDir,
    files
  };

  const wordlists = {
    crunch: path.join(tempRoot, 'crunch.txt'),
    assetnote: path.join(tempRoot, 'assetnote.txt')
  };

  await fs.writeFile(
    wordlists.crunch,
    'www\napi\nmail\n',
    'utf8'
  );

  await fs.writeFile(
    wordlists.assetnote,
    'dev\nstage\nadmin\n',
    'utf8'
  );
  const combinedWordlist = path.join(tempRoot, 'static-combined.txt');
  await fs.writeFile(combinedWordlist, 'admin\napi\ndev\nmail\nstage\nwww\n', 'utf8');

  const validation = {
    valid: true,
    domain: 'example.com',
    config,
    selectedMethods: config.execution.order,
    resolverPath: path.join(tempRoot, 'resolvers.txt'),
    warnings: [],
    wordlists: {
      crunchPath: wordlists.crunch,
      assetnotePath: wordlists.assetnote,
      crunchStats: { count: 3 },
      assetnoteStats: { count: 3 },
      combinedPath: combinedWordlist,
      combinedStats: { nonEmptyLines: 6, sourceCount: 2 }
    }
  };

  const executionOrder = [];
  const chunkEvents = [];
  const stageEvents = [];
  const passiveResolveCalls = [];

  const validator = {
    async validate(domain) {
      assert.equal(domain, 'example.com');
      return validation;
    }
  };

  const workspaceManager = {
    async create(domain, receivedConfig) {
      assert.equal(domain, 'example.com');
      assert.equal(receivedConfig, config);
      return workspace;
    }
  };

  const makeWordlistRunner = source => ({
    shuffleDnsRunner: null,

    async run(input) {
      executionOrder.push(
        `${source}:chunk-${path.basename(path.dirname(input.wordlistPath))}`
      );

      const entries = (
        await fs.readFile(input.wordlistPath, 'utf8')
      )
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(Boolean);

      const resolved = entries.map(
        entry => `${entry}.${input.domain}`
      );

      await fs.writeFile(
        input.outputPath,
        resolved.length ? `${resolved.join('\n')}\n` : '',
        'utf8'
      );

      await fs.writeFile(
        input.logPath,
        'mock runner completed\n',
        'utf8'
      );

      return {
        status: 'success',
        durationMs: 5
      };
    }
  });

  const crunchRunner = makeWordlistRunner('crunch');
  const assetnoteRunner = makeWordlistRunner('assetnote');

  const passiveManager = {
    async run(input) {
      executionOrder.push('passive:discovery');

      await fs.writeFile(
        input.outputPath,
        `passive.${input.domain}\nunresolved.${input.domain}\n`,
        'utf8'
      );

      return {
        status: 'success',
        discoveredCount: 2
      };
    }
  };

  const shuffleDnsRunner = {
    async run(input) {
      assert.equal(input.mode, 'resolve');

      executionOrder.push('passive:resolve');
      passiveResolveCalls.push(input);

      await fs.writeFile(
        input.outputPath,
        `passive.${input.domain}\n`,
        'utf8'
      );

      return {
        status: 'success',
        durationMs: 3
      };
    }
  };

  const reportGenerator = {
    async generate(input) {
      executionOrder.push('report:generate');

      assert.equal(input.domain, 'example.com');
      assert.equal(input.overallStatus, 'success');
      assert.equal(input.resultSummary.discoveredCount, 2);
      assert.equal(input.resultSummary.resolvedCount, 1);
      assert.equal(input.resultSummary.unresolvedCount, 1);
      assert.equal(input.resultSummary.discoveredCandidates.find(item => item.hostname === 'unresolved.example.com').dns.status, 'unresolved');

      await fs.writeFile(
        input.reportJsonPath,
        JSON.stringify({
          overallStatus: input.overallStatus,
          stages: input.stages
        }, null, 2),
        'utf8'
      );

      await fs.writeFile(
        input.reportTextPath,
        'Mock integration report\n',
        'utf8'
      );
    }
  };
////////////////////////////1//////

/////////////////1///////////////
  const dnsRecordEnumerationCalls = [];

  const dnsRecordEnumerator = {
    async enumerate(hostnames, outputPath, options) {
      dnsRecordEnumerationCalls.push({ hostnames, outputPath, options });
      return { hostnameCount: hostnames.length, results: [] };
    }
  };

  const manager = new StaticBruteForceManager({
    validator,
    workspaceManager,
    crunchRunner,
    assetnoteRunner,
    shuffleDnsRunner,
    passiveManager,
    resultCollector: new ResultCollector(),
    reportGenerator,
    localResultStore: new LocalResultStore(path.join(tempRoot, 'dns-subdomains.json')),
    dnsRecordEnumerator
  });

  const result = await manager.run('example.com', {
    onChunkEvent(event) {
      chunkEvents.push(event);
    },

    onStageComplete(event) {
      stageEvents.push(event);
    }
  });

  assert.equal(result.status, 'success');

  assert.equal(dnsRecordEnumerationCalls.length, 1);
  assert.equal(dnsRecordEnumerationCalls[0].options.domain, 'example.com');
  assert.ok(dnsRecordEnumerationCalls[0].hostnames.length > 0);
  assert.equal(
    dnsRecordEnumerationCalls[0].outputPath,
    workspace.files.dnsRecordsJson
  );

  assert.equal(result.stages.staticCombined.status, 'success');
  assert.equal(result.stages.crunch.status, 'merged');
  assert.equal(result.stages.assetnote.status, 'merged');
  assert.equal(result.stages.passiveDiscovery.status, 'success');
  assert.equal(result.stages.passiveResolve.status, 'success');

  assert.equal(passiveResolveCalls.length, 1);

  assert.deepEqual(
    executionOrder.filter(item => item.startsWith('passive:')),
    ['passive:discovery', 'passive:resolve']
  );

  assert.ok(
    executionOrder.indexOf('crunch:chunk-chunk-000001') <
    executionOrder.indexOf('passive:discovery')
  );

  assert.equal(executionOrder.filter(item => item.startsWith('assetnote:') || item.startsWith('crunch:')).length, 3);
  assert.ok(executionOrder.indexOf('crunch:chunk-chunk-000001') < executionOrder.indexOf('passive:discovery'));

  assert.equal(result.results.sourceStats.crunch.count, 3);
  assert.equal(result.results.sourceStats.assetnote.count, 3);
  assert.equal(result.results.sourceStats.passive.count, 1);
  const candidateInventory = JSON.parse(await fs.readFile(files.passiveCandidatesJson, 'utf8'));
  assert.equal(candidateInventory.length, 2);
  assert.equal(candidateInventory.find(item => item.hostname === 'unresolved.example.com').dns.status, 'unresolved');
  assert.equal(result.stages.passiveResolve.unresolvedCount, 1);

  assert.equal(result.results.totalUnique, 7);

  const finalContent = await fs.readFile(files.final, 'utf8');

  assert.deepEqual(
    finalContent.trim().split(/\r?\n/),
    [
      'admin.example.com',
      'api.example.com',
      'dev.example.com',
      'mail.example.com',
      'passive.example.com',
      'stage.example.com',
      'www.example.com'
    ]
  );

  assert.equal(
    chunkEvents.filter(event => event.event === 'chunkStarted').length,
    3
  );

  assert.equal(
    chunkEvents.filter(event => event.event === 'chunkCompleted').length,
    3
  );

  assert.ok(
    stageEvents.some(event => event.stage === 'passiveDiscovery')
  );

  assert.ok(
    stageEvents.some(event => event.stage === 'passiveResolve')
  );

  const metadata = JSON.parse(
    await fs.readFile(files.metadata, 'utf8')
  );

  assert.equal(metadata.overallStatus, 'success');
  assert.equal(metadata.results.totalUnique, 7);

  const handoffPath = path.join(workspaceRoot, 'takeover-handoff.json');
  const handoff = JSON.parse(await fs.readFile(handoffPath, 'utf8'));

  assert.equal(handoff.schemaVersion, 1);
  assert.equal(handoff.contract, 'subdomain-takeover-handoff');
  assert.equal(handoff.overallStatus, 'success');
  assert.equal(handoff.counts.discovered, 8);
  assert.equal(handoff.counts.unresolved, 1);
  assert.ok(
    handoff.hosts.some(host =>
      host.hostname === 'unresolved.example.com' &&
      host.dnsStatus === 'unresolved'
    )
  );

  assert.equal(
    (await fs.readFile(files.reportText, 'utf8')).trim(),
    'Mock integration report'
  );
});

test('StaticBruteForceManager runs Dynamic after Static collection and merges results', async t => {
  const tempRoot = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-dynamic-integration-')
  );

  t.after(async () => {
    await fs.rm(tempRoot, { recursive: true, force: true });
  });

  const config = {
    execution: {
      domainPerRun: 1,
      order: ['crunch']
    },
    chunking: {
      enabled: false,
      size: 2,
      parallelChunks: 1,
      resume: false
    },
    shuffleDns: {
      timeoutMs: 1000,
      concurrency: 1,
      wildcardConcurrency: 1,
      retries: 0
    },
    passiveDiscovery: {
      output: 'passive-discovered.txt'
    },
    dynamic: {
      enabled: true
    },
    outputs: {
      assetnote: 'assetnote-resolved.txt',
      crunch: 'crunch-resolved.txt',
      passive: 'passive-resolved.txt',
      final: 'final-resolved-subdomains.txt'
    }
  };

  const workspaceRoot = path.join(tempRoot, 'workspace');
  const logsDir = path.join(workspaceRoot, 'logs');

  await fs.mkdir(logsDir, { recursive: true });

  const files = {
    assetnote: path.join(workspaceRoot, 'assetnote-resolved.txt'),
    crunch: path.join(workspaceRoot, 'crunch-resolved.txt'),
    staticCombined: path.join(workspaceRoot, 'static-combined-resolved.txt'),
    passiveDiscovered: path.join(workspaceRoot, 'passive-discovered.txt'),
    passiveResolved: path.join(workspaceRoot, 'passive-resolved.txt'),
    wildcardAssetnote: path.join(workspaceRoot, 'assetnote-wildcard-ips.txt'),
    wildcardCrunch: path.join(workspaceRoot, 'crunch-wildcard-ips.txt'),
    wildcardPassive: path.join(workspaceRoot, 'passive-wildcard-ips.txt'),
    final: path.join(workspaceRoot, 'final-resolved-subdomains.txt'),
    dynamicInput: path.join(workspaceRoot, 'dynamic-input-subdomains.txt'),
    altdnsCandidates: path.join(workspaceRoot, 'dynamic-altdns-candidates.txt'),
    dnsgenCandidates: path.join(workspaceRoot, 'dynamic-dnsgen-candidates.txt'),
    combinedCandidates: path.join(workspaceRoot, 'dynamic-combined-candidates.txt'),
    dynamicResolved: path.join(workspaceRoot, 'dynamic-resolved-subdomains.txt'),
    dynamicWildcard: path.join(workspaceRoot, 'dynamic-wildcard-ips.txt'),
    newSubdomains: path.join(workspaceRoot, 'dynamic-new-subdomains.txt'),
    mergedFinal: path.join(workspaceRoot, 'final-resolved-with-dynamic.txt'),
    metadata: path.join(workspaceRoot, 'metadata.json'),
    reportJson: path.join(workspaceRoot, 'report.json'),
    reportText: path.join(workspaceRoot, 'report.txt'),
    altdnsLog: path.join(logsDir, 'altdns.log'),
    dnsgenLog: path.join(logsDir, 'dnsgen.log'),
    dynamicResolveLog: path.join(logsDir, 'dynamic-resolve.log')
  };

  const workspace = {
    domain: 'example.com',
    runId: 'dynamic-integration-test',
    rootDir: workspaceRoot,
    logsDir,
    files
  };

  const wordlistPath = path.join(tempRoot, 'crunch.txt');
  await fs.writeFile(wordlistPath, 'www\napi\n', 'utf8');

  const validation = {
    valid: true,
    domain: 'example.com',
    config,
    selectedMethods: config.execution.order,
    resolverPath: path.join(tempRoot, 'resolvers.txt'),
    warnings: [],
    wordlists: {
      crunchPath: wordlistPath,
      assetnotePath: path.join(tempRoot, 'assetnote.txt'),
      crunchStats: { count: 2 },
      assetnoteStats: { count: 0 },
      combinedPath: wordlistPath,
      combinedStats: { nonEmptyLines: 2, sourceCount: 1 }
    }
  };

  const executionOrder = [];
  let dynamicInput = null;

  const validator = {
    async validate(domain) {
      assert.equal(domain, 'example.com');
      return validation;
    }
  };

  const workspaceManager = {
    async create(domain) {
      assert.equal(domain, 'example.com');
      return workspace;
    }
  };

  const crunchRunner = {
    shuffleDnsRunner: null,

    async run(input) {
      executionOrder.push('static:crunch');

      await fs.writeFile(
        input.outputPath,
        'api.example.com\nwww.example.com\n',
        'utf8'
      );

      await fs.writeFile(input.logPath, 'mock static run\n', 'utf8');

      return {
        status: 'success',
        durationMs: 5
      };
    }
  };

  const assetnoteRunner = {
    shuffleDnsRunner: null
  };

  const shuffleDnsRunner = {
    async run() {
      throw new Error('Unexpected ShuffleDNS call');
    }
  };

  const passiveManager = {
    async run(input) {
      await fs.writeFile(
        input.outputPath,
        'passive.example.com\n',
        'utf8'
      );

      return {
        status: 'success',
        discoveredCount: 1
      };
    }
  };

  const dynamicManager = {
    async run(input) {
      executionOrder.push('dynamic:run');

      assert.equal(input.staticResolvedPath, files.staticCombined);
      assert.equal(input.passiveResolvedPath, files.passiveResolved);
      assert.equal(input.resolverPath, validation.resolverPath);
      assert.equal(input.files, files);

      dynamicInput = input;

      await fs.writeFile(
        files.dynamicInput,
        'api.example.com\nwww.example.com\npassive.example.com\n',
        'utf8'
      );

      await fs.writeFile(
        files.newSubdomains,
        'dev.example.com\n',
        'utf8'
      );

      await fs.writeFile(
        files.mergedFinal,
        'api.example.com\ndev.example.com\nwww.example.com\n',
        'utf8'
      );

      return {
        status: 'success',
        phases: {
          input: {
            status: 'success',
            staticCount: 2,
            passiveCount: 1,
            passiveInputIncluded: true,
            inputCount: 3
          },
          candidates: { status: 'success' },
          resolution: { status: 'success' },
          collection: {
            status: 'success',
            staticCount: 2,
            dynamicCount: 2,
            newCount: 1,
            finalCount: 3,
            newSubdomainsPath: files.newSubdomains,
            finalPath: files.mergedFinal
          }
        },
        outputs: {
          newSubdomains: files.newSubdomains,
          final: files.mergedFinal
        }
      };
    }
  };

  const reportGenerator = {
    async generate(input) {
      executionOrder.push('report:generate');

      assert.equal(input.resultSummary.staticTotalUnique, 2);
      assert.equal(input.resultSummary.totalUnique, 3);
      assert.equal(input.resultSummary.dynamic.newCount, 1);

      await fs.writeFile(
        input.reportJsonPath,
        JSON.stringify(input.resultSummary, null, 2),
        'utf8'
      );

      await fs.writeFile(
        input.reportTextPath,
        'Dynamic integration report\n',
        'utf8'
      );
    }
  };

  const manager = new StaticBruteForceManager({
  validator,
  workspaceManager,
  crunchRunner,
  assetnoteRunner,
  shuffleDnsRunner,
  passiveManager,
  dynamicManager,
  resultCollector: new ResultCollector(),
  reportGenerator,
  localResultStore: new LocalResultStore(path.join(tempRoot, 'dns-subdomains.json'))
});

const result = await manager.run('example.com', { dynamic: true });
  assert.equal(result.status, 'success');
  assert.equal(result.stages.dynamic.status, 'success');

  assert.ok(dynamicInput);
  assert.ok(
    executionOrder.indexOf('static:crunch') <
    executionOrder.indexOf('dynamic:run')
  );
  assert.ok(
    executionOrder.indexOf('dynamic:run') <
    executionOrder.indexOf('report:generate')
  );

  assert.equal(result.results.staticTotalUnique, 2);
  assert.equal(result.results.dynamic.newCount, 1);
  assert.equal(result.results.totalUnique, 3);

  const finalContent = await fs.readFile(files.mergedFinal, 'utf8');

  assert.deepEqual(
    finalContent.trim().split(/\r?\n/),
    [
      'api.example.com',
      'dev.example.com',
      'www.example.com'
    ]
  );

  const metadata = JSON.parse(
    await fs.readFile(files.metadata, 'utf8')
  );

  assert.equal(metadata.results.staticTotalUnique, 2);
  assert.equal(metadata.results.dynamic.newCount, 1);
  assert.equal(metadata.results.totalUnique, 3);
});
test('StaticBruteForceManager preserves Static results when Dynamic has no candidates', async t => {
  const tempRoot = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-dynamic-no-results-')
  );

  t.after(async () => {
    await fs.rm(tempRoot, { recursive: true, force: true });
  });

  const config = {
    execution: {
      domainPerRun: 1,
      order: ['crunch']
    },
    chunking: {
      enabled: false,
      size: 2,
      parallelChunks: 1,
      resume: false
    },
    shuffleDns: {
      timeoutMs: 1000,
      concurrency: 1,
      wildcardConcurrency: 1,
      retries: 0
    },
    dynamic: {
      enabled: true
    },
    outputs: {
      assetnote: 'assetnote-resolved.txt',
      crunch: 'crunch-resolved.txt',
      passive: 'passive-resolved.txt',
      final: 'final-resolved-subdomains.txt'
    }
  };

  const workspaceRoot = path.join(tempRoot, 'workspace');
  const logsDir = path.join(workspaceRoot, 'logs');

  await fs.mkdir(logsDir, { recursive: true });

  const files = {
    assetnote: path.join(workspaceRoot, config.outputs.assetnote),
    crunch: path.join(workspaceRoot, config.outputs.crunch),
    staticCombined: path.join(workspaceRoot, 'static-combined-resolved.txt'),
    passiveDiscovered: path.join(workspaceRoot, 'passive-discovered.txt'),
    passiveResolved: path.join(workspaceRoot, config.outputs.passive),
    wildcardAssetnote: path.join(workspaceRoot, 'assetnote-wildcard-ips.txt'),
    wildcardCrunch: path.join(workspaceRoot, 'crunch-wildcard-ips.txt'),
    wildcardPassive: path.join(workspaceRoot, 'passive-wildcard-ips.txt'),
    final: path.join(workspaceRoot, config.outputs.final),
    dynamicInput: path.join(workspaceRoot, 'dynamic-input.txt'),
    altdnsCandidates: path.join(workspaceRoot, 'altdns-candidates.txt'),
    dnsgenCandidates: path.join(workspaceRoot, 'dnsgen-candidates.txt'),
    combinedCandidates: path.join(workspaceRoot, 'combined-candidates.txt'),
    dynamicResolved: path.join(workspaceRoot, 'dynamic-resolved.txt'),
    newSubdomains: path.join(workspaceRoot, 'new-subdomains.txt'),
    mergedFinal: path.join(workspaceRoot, 'merged-final.txt'),
    metadata: path.join(workspaceRoot, 'metadata.json'),
    reportJson: path.join(workspaceRoot, 'report.json'),
    reportText: path.join(workspaceRoot, 'report.txt')
  };

  const workspace = {
    domain: 'example.com',
    runId: 'dynamic-no-results-test',
    rootDir: workspaceRoot,
    logsDir,
    files
  };

  const wordlistPath = path.join(tempRoot, 'crunch.txt');
  await fs.writeFile(wordlistPath, 'www\napi\n', 'utf8');

  const validation = {
    valid: true,
    domain: 'example.com',
    config,
    selectedMethods: config.execution.order,
    resolverPath: path.join(tempRoot, 'resolvers.txt'),
    warnings: [],
    wordlists: {
      crunchPath: wordlistPath,
      assetnotePath: path.join(tempRoot, 'assetnote.txt'),
      crunchStats: { count: 2 },
      assetnoteStats: { count: 0 },
      combinedPath: wordlistPath,
      combinedStats: { nonEmptyLines: 2, sourceCount: 1 }
    }
  };

  const validator = {
    async validate() {
      return validation;
    }
  };

  const workspaceManager = {
    async create() {
      return workspace;
    }
  };

  const crunchRunner = {
    shuffleDnsRunner: null,

    async run(input) {
      await fs.writeFile(
        input.outputPath,
        'api.example.com\nwww.example.com\n',
        'utf8'
      );

      await fs.writeFile(input.logPath, 'mock static run\n', 'utf8');

      return {
        status: 'success',
        durationMs: 5
      };
    }
  };

  const dynamicManager = {
    async run() {
      return {
        status: 'success',
        phases: {
          input: { status: 'success', inputCount: 2 },
          candidates: { status: 'success' },
          combination: { status: 'no_results' }
        },
        outputs: {
          newSubdomains: files.newSubdomains,
          final: files.final
        }
      };
    }
  };

  const reportGenerator = {
    async generate(input) {
      assert.equal(input.overallStatus, 'success');
      assert.equal(input.resultSummary.staticTotalUnique, 2);
      assert.equal(input.resultSummary.totalUnique, 2);

      await fs.writeFile(input.reportJsonPath, '{}', 'utf8');
      await fs.writeFile(input.reportTextPath, 'No Dynamic candidates\n', 'utf8');
    }
  };

  const manager = new StaticBruteForceManager({
    validator,
    workspaceManager,
    crunchRunner,
    assetnoteRunner: { shuffleDnsRunner: null },
    shuffleDnsRunner: {
      async run() {
        throw new Error('Unexpected ShuffleDNS call');
      }
    },
    dynamicManager,
    resultCollector: new ResultCollector(),
    reportGenerator,
    localResultStore: new LocalResultStore(path.join(tempRoot, 'dns-subdomains.json'))
  });

  const result = await manager.run('example.com', { dynamic: true });

  assert.equal(result.status, 'success');
  assert.equal(result.stages.dynamic.status, 'success');
  assert.equal(result.warnings.length, 0);
  assert.equal(result.results.staticTotalUnique, 2);
  assert.equal(result.results.totalUnique, 2);

  assert.equal(
    await fs.readFile(files.final, 'utf8'),
    'api.example.com\nwww.example.com\n'
  );

  const metadata = JSON.parse(
    await fs.readFile(files.metadata, 'utf8')
  );

  assert.equal(metadata.stages.dynamic.status, 'success');
  assert.equal(metadata.results.totalUnique, 2);
});
