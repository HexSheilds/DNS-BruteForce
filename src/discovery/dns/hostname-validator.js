'use strict';

function normalize(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/\.+$/, '');
}

function isValidHostname(value) {
  const hostname = normalize(value);

  if (!hostname || hostname.length > 253) return false;

  const labels = hostname.split('.');
  if (labels.some(label =>
    !label ||
    label.length > 63 ||
    !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  )) {
    return false;
  }

  return true;
}

function isInDomain(hostname, domain) {
  const name = normalize(hostname);
  const root = normalize(domain);

  return Boolean(
    name &&
    root &&
    (name === root || name.endsWith(`.${root}`))
  );
}

module.exports = {
  normalize,
  isValidHostname,
  isInDomain
};
