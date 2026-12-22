
'use strict';

const fs = require('node:fs');
const fsPromises = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { createReadStream, createWriteStream } = require('node:fs');
const { pipeline } = require('node:stream/promises');
const readline = require('node:readline/promises');

class DynamicWordlistManager {
  constructor(options = {}) {
    this.projectRoot = options.projectRoot || path.resolve(__dirname, '../../../../../../');

    this.configPath = path.resolve(
      this.projectRoot,
      options.configPath || 'config/dynamic-dns-wordlists.json'
    );

    this.config = null;
  }

  loadConfig() {
    if (!fs.existsSync(this.configPath)) {
      throw new Error(`Config file not found: ${this.configPath}`);
    }

    const raw = fs.readFileSync(this.configPath, 'utf8');

    this.config = JSON.parse(raw);

    this.validateConfig();

    return this.config;
  }

  validateConfig() {
    const config = this.config;

    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new Error('Invalid configuration object');
    }

    if (!config.sources || typeof config.sources !== 'object') {
      throw new Error('Missing sources configuration');
    }

    for (const sourceName of ['altdns', 'dnsgen']) {
      const source = config.sources[sourceName];

      if (!source || typeof source !== 'object') {
        throw new Error(`Missing source configuration: ${sourceName}`);
      }

      if (typeof source.enabled !== 'boolean') {
        throw new Error(`Invalid enabled flag: ${sourceName}`);
      }

      if (
        typeof source.url !== 'string' ||
        !this.isValidHttpsUrl(source.url)
      ) {
        throw new Error(`Invalid HTTPS URL: ${sourceName}`);
      }

      if (
        typeof source.output !== 'string' ||
        !source.output.trim()
      ) {
        throw new Error(`Invalid output path: ${sourceName}`);
      }
    }

    if (
      !config.updatePolicy ||
      config.updatePolicy.frequency !== 'manual'
    ) {
      throw new Error('Unsupported update policy');
    }

    if (
      typeof config.metadata !== 'string' ||
      !config.metadata.trim()
    ) {
      throw new Error('Invalid metadata path');
    }

    return true;
  }

  async downloadSource(sourceName, sourceConfig) {
    const outputPath = path.resolve(
      this.projectRoot,
      sourceConfig.output
    );

    const tempPath = [
      outputPath,
      process.pid,
      Date.now(),
      crypto.randomUUID()
    ].join('.') + '.tmp';

    await fsPromises.mkdir(
      path.dirname(outputPath),
      { recursive: true }
    );

    const controller = new AbortController();

    const timeout = setTimeout(() => {
      controller.abort();
    }, 10 * 60 * 1000);

    try {
      const response = await fetch(sourceConfig.url, {
        signal: controller.signal,
        redirect: 'follow',
        headers: {
          'User-Agent': 'DNS-BruteForce-Dynamic-Wordlist-Manager/1.0'
        }
      });

      if (!response.ok) {
        throw new Error(
          `HTTP ${response.status} for ${sourceName}`
        );
      }

      if (!response.body) {
        throw new Error(
          `Empty response body for ${sourceName}`
        );
      }

      await pipeline(
        response.body,
        createWriteStream(tempPath, { flags: 'wx' }),
        { signal: controller.signal }
      );

      const stat = await fsPromises.stat(tempPath);

      if (stat.size === 0) {
        throw new Error(
          `Downloaded file is empty: ${sourceName}`
        );
      }

      await fsPromises.rename(tempPath, outputPath);

      return {
        source: sourceName,
        status: 'success',
        outputPath,
        sizeBytes: stat.size
      };

    } catch (error) {
      await fsPromises.rm(tempPath, {
        force: true
      }).catch(() => {});

      throw new Error(
        `Failed to download ${sourceName}: ${error.message}`,
        { cause: error }
      );

    } finally {
      clearTimeout(timeout);
    }
  }

  async isUsableWordlist(filePath) {
    try {
      const stat = await fsPromises.stat(filePath);
      if (!stat.isFile() || stat.size === 0) return false;

      let firstBytes = '';
      let lineCount = 0;
      let pending = '';
      for await (const chunk of createReadStream(filePath, { encoding: 'utf8' })) {
        if (firstBytes.length < 1024) firstBytes += chunk.slice(0, 1024 - firstBytes.length);
        const lines = (pending + chunk).split(/\r?\n/);
        pending = lines.pop() || '';
        lineCount += lines.filter(line => line.trim().length > 0).length;
      }
      if (pending.trim()) lineCount++;
      if (!lineCount) return false;
      if (/^(?:<!doctype\s+html|<html|<head|<body)/i.test(firstBytes.trimStart())) return false;
      return true;
    } catch {
      return false;
    }
  }

  async promptAlternateSource(sourceName, sourceConfig) {
    const envKey = `HEXSHEILD_${sourceName.toUpperCase()}_WORDLIST_URL`;
    let alternateUrl = process.env[envKey];
    if (!alternateUrl && process.stdin.isTTY && process.stderr.isTTY) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      try {
        alternateUrl = (await rl.question(`Automatic download failed for ${sourceName}. Enter an alternate HTTPS wordlist URL (blank to stop): `)).trim();
      } finally {
        rl.close();
      }
    }
    if (!alternateUrl) return null;
    if (!this.isValidHttpsUrl(alternateUrl)) {
      return { source: sourceName, status: 'failed', error: 'Alternate URL must use HTTPS.' };
    }
    try {
      const result = await this.downloadSource(sourceName, { ...sourceConfig, url: alternateUrl });
      if (!(await this.isUsableWordlist(result.outputPath))) {
        throw new Error('Downloaded alternate file failed wordlist validation.');
      }
      return { ...result, status: 'success', alternateUrlUsed: true };
    } catch (error) {
      return { source: sourceName, status: 'failed', error: `Alternate URL failed: ${error.message}` };
    }
  }

  async downloadSources() {
    if (!this.config) {
      this.loadConfig();
    }

    const enabledSources = Object.entries(this.config.sources)
      .filter(([, sourceConfig]) => sourceConfig.enabled);

    const downloadWithRetry = async (sourceName, sourceConfig) => {
      const outputPath = path.resolve(this.projectRoot, sourceConfig.output);
      if (await this.isUsableWordlist(outputPath)) {
        const stat = await fsPromises.stat(outputPath);
        return {
          source: sourceName,
          status: 'existing',
          outputPath,
          sizeBytes: stat.size,
          downloaded: false
        };
      }
      const delays = [2000, 5000];
      let lastError;

      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          return await this.downloadSource(
            sourceName,
            sourceConfig
          );

        } catch (error) {
          lastError = error;

          if (attempt < 2) {
            await new Promise(resolve =>
              setTimeout(resolve, delays[attempt])
            );
          }
        }
      }

      const errorDetails = [];
      let currentError = lastError;

      while (currentError) {
        errorDetails.push(currentError.message);
        currentError = currentError.cause;
      }

      const alternate = await this.promptAlternateSource(sourceName, sourceConfig);
      if (alternate) return alternate;
      return {
        source: sourceName,
        status: 'failed',
        attempts: 3,
        error: errorDetails.join(' | ')
      };
    };

    // Keep acquisition deterministic and gentle on upstream providers.
    const results = [];
    for (const [name, sourceConfig] of enabledSources) {
      results.push(await downloadWithRetry(name, sourceConfig));
    }
    return results;
  }

  isValidHttpsUrl(value) {
    try {
      return new URL(value).protocol === 'https:';
    } catch {
      return false;
    }
  }
}

module.exports = DynamicWordlistManager;
