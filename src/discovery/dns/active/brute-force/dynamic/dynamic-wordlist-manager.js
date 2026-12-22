'use strict';
const path = require('node:path');
const DynamicWordlistManager = require('./wordlist-manager');

class DynamicWordlistCoordinator {
  constructor(options = {}) {
    this.projectRoot = options.projectRoot || path.resolve(__dirname, '../../../../../../');

    this.configPath =
      options.configPath || 'config/dynamic-dns-wordlists.json';

    this.wordlistManager = new DynamicWordlistManager({
      projectRoot: this.projectRoot,
      configPath: this.configPath
    });

    this.config = null;
  }

  loadConfig() {
    this.config = this.wordlistManager.loadConfig();

    return this.config;
  }
  getSourcePaths() {
    if (!this.config) {
      this.loadConfig();
    }

    return {
      altdns: path.resolve(this.projectRoot, this.config.sources.altdns.output),
      dnsgen: path.resolve(this.projectRoot, this.config.sources.dnsgen.output)
    };
  }
  async run() {
    let downloads = [];
    let phase = 'initialization';

    try {
      this.loadConfig();

      phase = 'validation';

      const enabledSources = Object.entries(this.config.sources)
        .filter(([, source]) => source.enabled)
        .map(([name]) => name);

      if (enabledSources.length === 0) {
        return {
          status: 'failed',
          phase: 'validation',
          error: 'No enabled Dynamic wordlist sources',
          downloads: []
        };
      }

      phase = 'download';

      downloads = await this.wordlistManager.downloadSources();

      const failedDownloads = downloads.filter(
        result => result.status === 'failed'
      );

      if (failedDownloads.length > 0) {
        return {
          status: 'failed',
          phase: 'download',
          error: 'One or more source downloads failed',
          downloads
        };
      }

      // Dynamic source wordlists intentionally remain independent.
      // No AltDNS/DNSGen wordlist merge is performed.
      return {
        status: 'success',
        phase: 'completed',
        downloads
      };

    } catch (error) {
      return {
        status: 'failed',
        phase,
        error: error.message,
        downloads
      };
    }
  }
}

module.exports = DynamicWordlistCoordinator;
