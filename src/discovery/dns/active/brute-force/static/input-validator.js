
'use strict';

const fs = require('node:fs/promises');
const { constants } = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const readline = require('node:readline/promises');
const { createWriteStream } = require('node:fs');
const { pipeline } = require('node:stream/promises');
const { Readable } = require('node:stream');
const { parse } = require('tldts');

const DnsWordlistManager = require('../../../../../wordlists/dns/dns-wordlist-manager');
const DynamicWordlistCoordinator = require('../dynamic/dynamic-wordlist-manager');
const { runProcess } = require('../../../../../utils/process-runner');

const PROJECT_ROOT = path.resolve(__dirname, '../../../../../../');

const CONFIG_PATH = path.join(
  PROJECT_ROOT,
  'config',
  'dns-brute-force.json'
);

const SUPPORTED_METHODS = ['assetnote', 'crunch', 'passive'];

class InputValidator {
  constructor(wordlistManager = new DnsWordlistManager()) {
    this.wordlistManager = wordlistManager;
  }

  validateDomain(domain) {
    if (typeof domain !== 'string' || !domain.trim()) {
      throw new Error('A root domain is required.');
    }

    const normalized = domain.trim().toLowerCase().replace(/\.$/, '');

    if (
      normalized.includes('://') ||
      normalized.includes('/') ||
      normalized.includes(':') ||
      net.isIP(normalized)
    ) {
      throw new Error('Invalid root domain.');
    }

    const result = parse(normalized, {
      allowPrivateDomains: true
    });

    if (
      !result.domain ||
      result.isIp ||
      result.hostname !== normalized
    ) {
      throw new Error('Invalid root domain.');
    }

    return normalized;
  }

  validateMethods(methods) {
    if (!Array.isArray(methods) || methods.length === 0) {
      throw new Error(
        'At least one DNS Brute Force method must be selected.'
      );
    }

    if (
      methods.some(method => !SUPPORTED_METHODS.includes(method)) ||
      new Set(methods).size !== methods.length
    ) {
      throw new Error(
        'Invalid DNS Brute Force method selection.'
      );
    }



    // Passive Discovery is the baseline and always runs. Static wordlist
    // methods are opt-in additions, never replacements for Passive.
    return ['passive', ...methods.filter(method => method !== 'passive')];
  }

  async loadConfig() {
    const raw = await fs.readFile(CONFIG_PATH, 'utf8');
    const config = JSON.parse(raw);

    const order = config.execution?.order;
    const defaultMethods = config.execution?.defaultMethods ?? order;

    if (
      config.execution?.domainPerRun !== 1 ||
      !Array.isArray(order) ||
      order.length !== SUPPORTED_METHODS.length ||
      new Set(order).size !== SUPPORTED_METHODS.length ||
      !SUPPORTED_METHODS.every(stage => order.includes(stage)) ||
      !Array.isArray(defaultMethods) ||
      defaultMethods.length === 0 ||
      new Set(defaultMethods).size !== defaultMethods.length ||
      defaultMethods.some(stage => !SUPPORTED_METHODS.includes(stage))
    ) {
      throw new Error('Invalid DNS Brute Force execution configuration.');
    }

    const dnsRecords = config.dnsRecords;
    if (
      !dnsRecords ||
      typeof dnsRecords.enabled !== 'boolean' ||
      !Number.isInteger(dnsRecords.concurrency) || dnsRecords.concurrency < 1 || dnsRecords.concurrency > 100 ||
      !Number.isInteger(dnsRecords.timeoutMs) || dnsRecords.timeoutMs < 100 ||
      !Number.isInteger(dnsRecords.tries) || dnsRecords.tries < 1 || dnsRecords.tries > 5 ||
      !Number.isInteger(dnsRecords.maxCnameDepth) || dnsRecords.maxCnameDepth < 1 || dnsRecords.maxCnameDepth > 20
    ) {
      throw new Error('Invalid DNS record enumeration configuration.');
    }

    const chunking = config.chunking;

    if (
      !chunking ||
      typeof chunking.enabled !== 'boolean' ||
      !Number.isInteger(chunking.size) ||
      chunking.size < 1 ||
      !Number.isInteger(chunking.parallelChunks) ||
      chunking.parallelChunks < 1 ||
      typeof chunking.resume !== 'boolean'
    ) {
      throw new Error('Invalid DNS Brute Force chunking configuration.');
    }

    return config;
  }

  async validateWritablePaths() {
    const directories = [
      path.join(PROJECT_ROOT, 'results', 'dns', 'brute-force', 'static'),
      path.join(PROJECT_ROOT, 'data'),
      path.join(PROJECT_ROOT, 'wordlists', 'dns', 'brute-force')
    ];
    const checked = [];
    for (const directory of directories) {
      await fs.mkdir(directory, { recursive: true });
      const probe = path.join(directory, `.hexsheild-preflight-${process.pid}-${Date.now()}.tmp`);
      const handle = await fs.open(probe, 'wx');
      await handle.writeFile('preflight');
      await handle.close();
      await fs.rm(probe, { force: true });
      checked.push(directory);
    }
    return checked;
  }

  async validateResolvers(config) {
    const resolverPath = path.resolve(
      PROJECT_ROOT,
      config.shuffleDns.resolverFile
    );

    const content = await fs.readFile(resolverPath, 'utf8');

    const resolvers = content
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(line => line && !line.startsWith('#'))
      .filter(line => net.isIP(line));

    if (resolvers.length === 0) {
      throw new Error('No valid DNS resolvers found.');
    }

    return {
      resolverPath,
      resolvers
    };
  }

  async ensureCrunchWordlist(outputPath) {
    try {
      return await this.wordlistManager.validateWordlist(outputPath);
    } catch (error) {
      const executable = await this.findExecutable('crunch').catch(() => null);
      if (!executable) {
        throw new Error(`Crunch wordlist is missing or invalid (${outputPath}) and the crunch generator is not installed. Install crunch and rerun preflight.`, { cause: error });
      }

      await fs.mkdir(path.dirname(outputPath), { recursive: true });
      const tempPath = `${outputPath}.${process.pid}.${Date.now()}.tmp`;
      const generated = await runProcess(executable, [
        '1', '4', 'abcdefghijklmnopqrstuvwxyz0123456789', '-o', tempPath
      ], { timeoutMs: 20 * 60 * 1000, killGraceMs: 2000, maxOutputBytes: 1024 * 1024 });

      if (generated.status !== 'success') {
        await fs.rm(tempPath, { force: true }).catch(() => {});
        throw new Error(`Crunch wordlist generation failed: ${generated.error || generated.stderr || generated.status}`);
      }

      try {
        const stats = await this.wordlistManager.validateWordlist(tempPath);
        await fs.rename(tempPath, outputPath);
        return { ...stats, generatedBy: 'crunch', charset: 'a-z0-9', minLength: 1, maxLength: 4 };
      } catch (validationError) {
        await fs.rm(tempPath, { force: true }).catch(() => {});
        throw new Error(`Generated Crunch wordlist failed validation: ${validationError.message}`, { cause: validationError });
      }
    }
  }

  async downloadAlternateWordlist(label, outputPath) {
    let url = process.env.HEXSHEILD_ASSETNOTE_WORDLIST_URL;
    if (!url && process.stdin.isTTY && process.stderr.isTTY) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      try {
        url = (await rl.question(`Automatic Assetnote download failed. Enter an alternate HTTPS wordlist URL (blank to stop): `)).trim();
      } finally {
        rl.close();
      }
    }
    if (!url) return false;
    let parsed;
    try { parsed = new URL(url); } catch { throw new Error('Alternate Assetnote URL is invalid.'); }
    if (parsed.protocol !== 'https:') throw new Error('Alternate Assetnote URL must use HTTPS.');

    const response = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(10 * 60 * 1000) });
    if (!response.ok || !response.body) throw new Error(`Alternate Assetnote download failed: HTTP ${response.status}`);
    await fs.mkdir(path.dirname(outputPath), { recursive: true });
    const tempPath = `${outputPath}.${process.pid}.${Date.now()}.tmp`;
    try {
      await pipeline(Readable.fromWeb(response.body), createWriteStream(tempPath, { flags: 'wx' }));
      const stats = await this.wordlistManager.validateWordlist(tempPath);
      await fs.rename(tempPath, outputPath);
      return stats;
    } catch (error) {
      await fs.rm(tempPath, { force: true }).catch(() => {});
      throw error;
    }
  }

  async validateWordlists(methods) {
    const needsAssetnote = methods.includes('assetnote');
    const needsCrunch = methods.includes('crunch');

    const result = {
      assetnotePath: null,
      crunchPath: null,
      assetnoteStats: null,
      crunchStats: null
    };

    if (!needsAssetnote && !needsCrunch) {
      return result;
    }

    await this.wordlistManager.initialize();

    if (needsAssetnote) {
      const assetnote = this.wordlistManager.getAssetnoteConfig();

      if (!assetnote?.enabled) {
        throw new Error('Assetnote wordlist is not enabled.');
      }

      result.assetnotePath = path.resolve(
        PROJECT_ROOT,
        assetnote.output
      );

      // Reuse a valid local Assetnote list. Acquire it only when it is
      // missing, empty, or invalid so normal scans do not redownload it.
      let assetnoteReady = false;
      try {
        result.assetnoteStats =
          await this.wordlistManager.validateWordlist(
            result.assetnotePath
          );
        assetnoteReady = true;
      } catch {
        assetnoteReady = false;
      }

      if (!assetnoteReady) {
        try {
          for (const executableName of ['curl', 'sort']) {
            await this.findExecutable(executableName).catch(() => {
              throw new Error(`Required executable not found for Assetnote acquisition: ${executableName}`);
            });
          }
          await this.wordlistManager.updateAssetnoteWordlists();
          result.assetnoteStats = await this.wordlistManager.validateWordlist(result.assetnotePath);
        } catch (downloadError) {
          try {
            result.assetnoteStats = await this.downloadAlternateWordlist('Assetnote', result.assetnotePath);
            if (!result.assetnoteStats) throw downloadError;
          } catch (alternateError) {
            throw new Error(`Assetnote wordlist preparation failed: ${downloadError.message}; alternate source: ${alternateError.message}`, { cause: alternateError });
          }
        }
      }
    }

    if (needsCrunch) {
      const crunch = this.wordlistManager.getCrunchConfig();

      if (!crunch?.enabled) {
        throw new Error('Crunch wordlist is not enabled.');
      }

      const configuredCrunchPath = path.resolve(
        PROJECT_ROOT,
        crunch.source
      );

      result.crunchPath = configuredCrunchPath;
      result.crunchStats = await this.ensureCrunchWordlist(result.crunchPath);
    }

    const staticSources = [result.assetnotePath, result.crunchPath].filter(Boolean);
    if (staticSources.length > 0) {
      const combinedConfig = this.wordlistManager.getConfig().staticCombined;
      if (!combinedConfig?.enabled || !combinedConfig.deduplicate || !combinedConfig.output) {
        throw new Error('Static combined wordlist configuration is invalid or disabled.');
      }
      result.combinedPath = path.resolve(PROJECT_ROOT, combinedConfig.output);
      result.combinedStats = await this.wordlistManager.mergeStaticWordlists(staticSources, result.combinedPath);
    }

    return result;
  }

  async validateTools({ methods = [], dynamic = false, config = null } = {}) {
    const required = new Set(['shuffledns', 'massdns']);
    if (methods.includes('assetnote') || methods.includes('crunch')) required.add('sort');
    if (dynamic) {
      required.add('altdns');
      required.add('dnsgen');
    }

    const optional = methods.includes('passive')
      ? Object.entries(config?.passiveDiscovery?.tools || {})
          .filter(([, value]) => value?.enabled)
          .map(([name]) => name)
      : [];
    const errors = [];
    const warnings = [];
    const available = new Set();

    if (Number(process.versions.node.split('.')[0]) < 22) {
      errors.push(`Node.js 22 or newer is required (found ${process.versions.node}).`);
    }

    for (const tool of [...required, ...optional]) {
      try {
        const executable = await this.findExecutable(tool);
        await fs.access(executable, constants.X_OK);
        available.add(tool);
      } catch {
        if (required.has(tool)) errors.push(`Required tool not found: ${tool}`);
        else warnings.push(`Optional tool not found: ${tool}`);
      }
    }

    if (methods.includes('passive') && config?.passiveDiscovery?.tools) {
      const enabledProviders = Object.entries(config.passiveDiscovery.tools)
        .filter(([, value]) => value?.enabled)
        .map(([name]) => name);
      const readyProviders = enabledProviders.filter(name => available.has(name));
      if (readyProviders.length === 0) {
        errors.push('The passive method is selected, but none of its enabled providers (subfinder/findomain/amass) is installed. Install at least one provider or disable the passive method.');
      } else if (readyProviders.length < enabledProviders.length) {
        warnings.push(`Only some passive providers are installed: ${readyProviders.join(', ')}.`);
      }
    }

    return { errors, warnings, available: [...available], required: [...required] };
  }

  async findExecutable(name) {
    const directories = (process.env.PATH || '').split(path.delimiter);

    for (const directory of directories) {
      const candidate = path.join(directory, name);

      try {
        await fs.access(candidate, constants.X_OK);
        return candidate;
      } catch {
        // Continue searching PATH.
      }
    }

    throw new Error(`Executable not found: ${name}`);
  }

  async validate(domain, methods, options = {}) {
    const normalizedDomain = this.validateDomain(domain);
    const config = await this.loadConfig();

    const selectedMethods = this.validateMethods(
      methods === undefined
        ? (config.execution.defaultMethods || config.execution.order)
        : methods
    );

    // Check core runtime and filesystem requirements before downloads or generation.
    const [resolverData, tools, writablePaths] = await Promise.all([
      this.validateResolvers(config),
      this.validateTools({ methods: selectedMethods, dynamic: options.dynamic === true, config }),
      this.validateWritablePaths()
    ]);
    if (tools.errors.length > 0) {
      throw new Error(tools.errors.join('\n'));
    }

    const wordlists = await this.validateWordlists(selectedMethods);
    let dynamicWordlists = null;
    if (options.dynamic === true) {
      const coordinator = options.dynamicWordlistCoordinator || new DynamicWordlistCoordinator();
      dynamicWordlists = await coordinator.run();
      if (!['success', 'skipped'].includes(dynamicWordlists.status)) {
        throw new Error(`Dynamic wordlist preflight failed: ${dynamicWordlists.error || dynamicWordlists.status}`);
      }
    }

    return {
      valid: true,
      domain: normalizedDomain,
      config,
      selectedMethods,
      wordlists,
      dynamicWordlists,
      writablePaths,
      ...resolverData,
      warnings: tools.warnings,
      availableTools: tools.available,
      requiredTools: tools.required
    };
  }
}

module.exports = InputValidator;
