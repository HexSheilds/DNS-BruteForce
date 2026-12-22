'use strict';

const {
  createMnemonicProvider
} = require('./mnemonic-provider');
const {
  PassiveDnsProviderManager
} = require('./provider-manager');

const {
  normalizeDnsRecord,
  normalizeRecordType,
  normalizeTimestamp
} = require('./dns-record-normalizer');

const {
  validatePassiveDnsRecords
} = require('./scope-validator');

const {
  buildProviderEvidence
} = require('./evidence-builder');

function createPassiveDnsDiscovery() {
  const providerManager = new PassiveDnsProviderManager();

  return {
    registerProvider(provider) {
      providerManager.register(provider);
    },

    listProviders() {
      return providerManager.listProviders();
    },

    async discover(domain, options = {}) {
      const result = await providerManager.discover(domain, options);

      for (const providerResult of result.providers) {
        const validation = validatePassiveDnsRecords(
          domain,
          providerResult.records
        );

        providerResult.accepted = validation.accepted;
        providerResult.rejected = validation.rejected;

        providerResult.evidence = buildProviderEvidence(
          providerResult
        );
      }

      return result;
    }
  };
}

module.exports = {
  createPassiveDnsDiscovery,
  PassiveDnsProviderManager,
  normalizeDnsRecord,
  normalizeRecordType,
  normalizeTimestamp,
  validatePassiveDnsRecords,
  buildProviderEvidence,
createMnemonicProvider
};


