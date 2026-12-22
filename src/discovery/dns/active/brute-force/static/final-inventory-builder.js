'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const {
  normalize: normalizeHostname,
  isValidHostname,
  isInDomain
} = require('../../../hostname-validator');

class FinalInventoryBuilder {
  normalize(value) {
    return normalizeHostname(value);
  }

  async readLines(filePath) {
    if (!filePath) return [];
    try {
      const content = await fs.readFile(filePath, 'utf8');
      return [...new Set(
        content
          .split(/\r?\n/)
          .map(value => value.trim())
          .filter(value => value && !value.startsWith('#'))
          .map(value => this.normalize(value))
          .filter(value => isValidHostname(value))
      )];
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  toFqdn(value, domain) {
    const normalized = this.normalize(value);
    const root = this.normalize(domain);

    if (!normalized || !isValidHostname(normalized) ||
        !isValidHostname(root)) return '';

    if (isInDomain(normalized, root)) return normalized;

    // A dotted name outside the target scope is treated as an external FQDN,
    // not as a relative wordlist entry.
    if (normalized.includes('.')) return '';

    const fqdn = `${normalized}.${root}`;
    return isValidHostname(fqdn) && isInDomain(fqdn, root) ? fqdn : '';
  }

  add(map, hostname, status, source, domain) {
    const name = this.normalize(hostname);
    if (!name || !isValidHostname(name) || !isInDomain(name, domain)) return;
    const current = map.get(name) || { hostname: name, dns: { status: 'not_checked' }, sources: [] };
    const rank = { not_checked: 0, unresolved: 1, resolved: 2 };
    const nextStatus = rank[status] > rank[current.dns.status] ? status : current.dns.status;
    if (source && !current.sources.includes(source)) current.sources.push(source);
    current.dns = { status: nextStatus };
    map.set(name, current);
  }

  async build({
    domain,
    validation,
    workspace,
    passiveCandidates = [],
    stages = {},
    collected = {},
    finalPath
  }) {
    const inventory = new Map();
    for (const candidate of passiveCandidates) {
      this.add(inventory, candidate.hostname, candidate.dns?.status || 'not_checked', null, domain);
      const current = inventory.get(this.normalize(candidate.hostname));
      for (const source of candidate.sources || []) this.add(inventory, candidate.hostname, candidate.dns?.status || 'not_checked', source, domain);
      if (current && candidate.dns?.status === 'resolved') current.dns = { status: 'resolved' };
    }

    const staticResolved = new Set(await this.readLines(workspace.files.staticCombined));
    const dynamicResolved = new Set(await this.readLines(workspace.files.dynamicResolved));
    const finalResolved = new Set(await this.readLines(finalPath || collected.finalPath || workspace.files.final));

    const selectedMethods = validation.selectedMethods || [];
    if (selectedMethods.some(method => ['assetnote', 'crunch'].includes(method))) {
      const wordlists = [
        ['Assetnote', validation.wordlists?.assetnotePath],
        ['Crunch', validation.wordlists?.crunchPath]
      ];
      const combined = await this.readLines(validation.wordlists?.combinedPath);
      const sourceEntries = await Promise.all(wordlists.map(async ([source, file]) => [
        source,
        new Set((await this.readLines(file)).map(value => this.toFqdn(value, domain)))
      ]));
      const sourceMap = new Map(sourceEntries);
      const staticStageComplete = ['success', 'no_results'].includes(stages.staticCombined?.status);
      for (const word of combined) {
        const hostname = this.toFqdn(word, domain);
        const status = staticResolved.has(hostname)
          ? 'resolved'
          : staticStageComplete ? 'unresolved' : 'not_checked';
        if (!hostname) continue;
      this.add(inventory, hostname, status, 'StaticCombined', domain);
        for (const [source, entries] of sourceMap) {
          if (entries.has(hostname)) this.add(inventory, hostname, status, source, domain);
        }
      }
    }

    const dynamicEnabled = validation.config?.dynamic?.enabled === true &&
      stages.dynamic && stages.dynamic.status !== 'skipped';
    if (dynamicEnabled) {
      const dynamicResolutionComplete = ['success', 'no_results'].includes(stages.dynamic.resolution?.status);
      const dynamicSources = [
        ['AltDNS', workspace.files.altdnsCandidates],
        ['DNSGen', workspace.files.dnsgenCandidates]
      ];
      for (const [source, filePath] of dynamicSources) {
        const candidates = await this.readLines(filePath);
        for (const hostname of candidates) {
          const status = dynamicResolved.has(hostname)
            ? 'resolved'
            : dynamicResolutionComplete ? 'unresolved' : 'not_checked';
          this.add(inventory, hostname, status, source, domain);
        }
      }
    }

    for (const hostname of finalResolved) {
      const sources = [
        ...(collected.provenance?.[hostname] || []),
        ...(collected.dynamic?.provenance?.[hostname] || [])
      ];
      this.add(inventory, hostname, 'resolved', sources.length ? null : 'Resolved', domain);
      for (const source of sources) this.add(inventory, hostname, 'resolved', source, domain);
    }

    const items = [...inventory.values()].sort((a, b) => a.hostname.localeCompare(b.hostname));
    const resolved = items.filter(item => item.dns.status === 'resolved').map(item => item.hostname);
    const unresolved = items.filter(item => item.dns.status === 'unresolved').map(item => item.hostname);
    const notChecked = items.filter(item => item.dns.status === 'not_checked').map(item => item.hostname);
    const provenance = Object.fromEntries(items.map(item => [item.hostname, item.sources]));

    return {
      items,
      provenance,
      counts: {
        discovered: items.length,
        resolved: resolved.length,
        unresolved: unresolved.length,
        notChecked: notChecked.length
      },
      resolved,
      unresolved,
      notChecked
    };
  }

  async write({ inventory, files, rootDir = process.cwd() }) {
    const targets = {
      finalInventoryJson: files.finalInventoryJson || path.join(rootDir, 'final-inventory.json'),
      finalUnresolved: files.finalUnresolved || path.join(rootDir, 'final-unresolved-subdomains.txt'),
      finalNotChecked: files.finalNotChecked || path.join(rootDir, 'final-not-checked-subdomains.txt'),
      finalResolvedInventory: files.finalResolvedInventory || path.join(rootDir, 'final-resolved-subdomains.txt')
    };
    await fs.writeFile(targets.finalInventoryJson, `${JSON.stringify(inventory.items, null, 2)}\n`, 'utf8');
    await fs.writeFile(targets.finalUnresolved, inventory.unresolved.length ? `${inventory.unresolved.join('\n')}\n` : '', 'utf8');
    await fs.writeFile(targets.finalNotChecked, inventory.notChecked.length ? `${inventory.notChecked.join('\n')}\n` : '', 'utf8');
    await fs.writeFile(targets.finalResolvedInventory, inventory.resolved.length ? `${inventory.resolved.join('\n')}\n` : '', 'utf8');
  }
}

module.exports = FinalInventoryBuilder;
