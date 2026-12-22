'use strict';

function buildProviderEvidence(providerResult) {
  if (!providerResult || typeof providerResult !== 'object') {
    throw new TypeError('Provider result must be an object');
  }

  if (!Array.isArray(providerResult.records)) {
    throw new TypeError('Provider records must be an array');
  }

  return providerResult.records.map((record) => ({
    hostname: record.hostname,
    recordType: record.recordType,
    value: record.value,

    source: {
      provider: providerResult.provider,
      metadata: providerResult.metadata ?? {}
    },

    observation: {
      observedAt: record.observedAt,
      firstSeen: record.firstSeen,
      lastSeen: record.lastSeen
    },

    collection: {
      startedAt: providerResult.startedAt,
      completedAt: providerResult.completedAt,
      durationMs: providerResult.durationMs
    },

    evidence: {
      raw: record.evidence?.raw ?? null,
      query: record.evidence?.query ?? null
    }
  }));
}

module.exports = {
  buildProviderEvidence
};
