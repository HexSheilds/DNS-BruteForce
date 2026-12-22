'use strict';

const {
  normalizeHostname,
  isWithinDomainScope
} = require('../../domain-scope');

function validatePassiveDnsRecords(domain, records) {
  const normalizedDomain = normalizeHostname(domain);

  if (!normalizedDomain) {
    throw new Error('Invalid target domain');
  }

  if (!Array.isArray(records)) {
    throw new TypeError('Records must be an array');
  }

  const accepted = [];
  const rejected = [];

    for (const record of records) {
    let hostname = null;

    try {
      if (record && typeof record.hostname === 'string') {
        hostname = normalizeHostname(record.hostname);
      }
    } catch {
      hostname = null;
    }

    if (
      hostname &&
      isWithinDomainScope(hostname, normalizedDomain)
    ) {
      accepted.push(record);
    } else {
      rejected.push({
        record,
        reason: 'Invalid hostname or hostname is outside the target domain scope'
      });
    }
  }

  return {
    domain: normalizedDomain,
    accepted,
    rejected
  };
}

module.exports = {
  validatePassiveDnsRecords
};
