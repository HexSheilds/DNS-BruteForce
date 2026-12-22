'use strict';

const {
  normalizeDnsRecord
} = require('./dns-record-normalizer');

class PassiveDnsProviderManager {
  constructor() {
    this.providers = new Map();
  }

  register(provider) {
    if (!provider || typeof provider !== 'object') {
      throw new TypeError('Provider must be an object');
    }

    if (typeof provider.name !== 'string' || !provider.name.trim()) {
      throw new Error('Provider name is required');
    }

    if (typeof provider.search !== 'function') {
      throw new Error('Provider must implement search()');
    }

    const name = provider.name.trim();

    if (this.providers.has(name)) {
      throw new Error(`Provider already registered: ${name}`);
    }

    this.providers.set(name, provider);
  }

  listProviders() {
    return [...this.providers.keys()];
  }

  async discover(domain, options = {}) {
    const startedAt = new Date().toISOString();
    const results = [];

    // Provider requests are deliberately sequential to keep the discovery
    // workflow predictable and avoid concurrent load on external services.
    for (const provider of this.providers.values()) {
      const providerStarted = Date.now();
      const providerResult = {
        provider: provider.name,
        status: 'success',
        startedAt: new Date(providerStarted).toISOString(),
        completedAt: null,
        durationMs: null,
        recordsReceived: 0,
        normalizedRecords: 0,
        metadata: {},
        records: [],
        errors: []
      };

      try {
        const response = await provider.search(domain, options);
        let rawRecords;
        let metadata = {};

        if (Array.isArray(response)) {
          rawRecords = response;
        } else if (
          response &&
          typeof response === 'object' &&
          Array.isArray(response.records)
        ) {
          rawRecords = response.records;

          if (
            response.metadata &&
            typeof response.metadata === 'object' &&
            !Array.isArray(response.metadata)
          ) {
            metadata = response.metadata;
          }
        } else {
          throw new TypeError(
            'Provider must return an array or an object containing records'
          );
        }

        providerResult.metadata = metadata;
        providerResult.recordsReceived = rawRecords.length;

        for (const rawRecord of rawRecords) {
          try {
            const normalized = normalizeDnsRecord(rawRecord, provider.name);
            providerResult.records.push(normalized);
            providerResult.normalizedRecords++;
          } catch (error) {
            providerResult.errors.push(error.message);
          }
        }

        if (providerResult.errors.length > 0) {
          providerResult.status = providerResult.normalizedRecords > 0
            ? 'partial'
            : 'error';
        }
      } catch (error) {
        providerResult.status = 'error';
        providerResult.errors.push(error.message);
      }

      providerResult.completedAt = new Date().toISOString();
      providerResult.durationMs = Date.now() - providerStarted;
      results.push(providerResult);
    }

    return {
      domain,
      startedAt,
      completedAt: new Date().toISOString(),
      providers: results
    };
  }

}

module.exports = {
  PassiveDnsProviderManager
};
