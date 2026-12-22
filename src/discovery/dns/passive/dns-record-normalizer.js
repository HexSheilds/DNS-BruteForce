'use strict';

const { normalizeHostname } = require('../../domain-scope');

const SUPPORTED_RECORD_TYPES = new Set([
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'NS',
  'TXT',
  'SOA',
  'PTR',
  'SRV',
  'CAA',
  'HTTPS',
  'SVCB'
]);

function normalizeRecordType(type) {
  if (typeof type !== 'string') {
    return null;
  }

  const normalized = type.trim().toUpperCase();

  return SUPPORTED_RECORD_TYPES.has(normalized)
    ? normalized
    : null;
}

function normalizeTimestamp(value) {
  if (value === undefined || value === null) {
    return null;
  }

  const timestamp = new Date(value);

  return Number.isNaN(timestamp.getTime())
    ? null
    : timestamp.toISOString();
}

function normalizeDnsRecord(record, provider) {
  if (!record || typeof record !== 'object') {
    throw new TypeError('DNS record must be an object');
  }

  if (typeof provider !== 'string' || !provider.trim()) {
    throw new TypeError('Provider name is required');
  }

  const hostname = normalizeHostname(record.hostname);

  if (!hostname) {
    throw new Error('Invalid DNS hostname');
  }

  const recordType = normalizeRecordType(record.type);

  if (!recordType) {
    throw new Error('Unsupported DNS record type');
  }

  return {
    hostname,
    recordType,
    value: record.value ?? null,

    source: {
      provider: provider.trim()
    },

    observedAt: normalizeTimestamp(record.observedAt),
    firstSeen: normalizeTimestamp(record.firstSeen),
    lastSeen: normalizeTimestamp(record.lastSeen),

    evidence: {
      raw: record.raw ?? record,
      query: record.query ?? null
    }
  };
}

module.exports = {
  normalizeRecordType,
  normalizeTimestamp,
  normalizeDnsRecord
};
