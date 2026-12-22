'use strict';

const net = require('node:net');
const { getDomain } = require('tldts');

function normalizeHostname(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new TypeError('A valid URL or hostname is required');
  }

  let hostname;

  try {
    const url = new URL(
      input.includes('://') ? input : `http://${input}`
    );

    hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    throw new Error(`Invalid URL or hostname: ${input}`);
  }

  if (!hostname) {
    throw new Error('Hostname could not be resolved');
  }

  return hostname;
}

function getRootDomain(input) {
  const hostname = normalizeHostname(input);

  if (net.isIP(hostname) || hostname === 'localhost') {
    return hostname;
  }

  const domain = getDomain(hostname, {
    allowPrivateDomains: true
  });

  return (domain || hostname).toLowerCase();
}

function isWithinDomainScope(input, rootDomain) {
  const hostname = normalizeHostname(input);
  const root = normalizeHostname(rootDomain);

  return (
    hostname === root ||
    hostname.endsWith(`.${root}`)
  );
}

function getDomainScope(input) {
  const rootDomain = getRootDomain(input);

  return {
    rootDomain,
    hostname: normalizeHostname(input),
    isRootDomain: normalizeHostname(input) === rootDomain
  };
}

module.exports = {
  normalizeHostname,
  getRootDomain,
  isWithinDomainScope,
  getDomainScope
};
