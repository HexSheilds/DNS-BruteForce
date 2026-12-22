'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

class DynamicResultCollector {
  normalize(value) {
    return value.trim().toLowerCase().replace(/\.+$/, '');
  }

  async readSubdomains(filePath) {
    try {
      const content = await fs.readFile(filePath, 'utf8');

      return content
        .split(/\r?\n/)
        .map(value => this.normalize(value))
        .filter(Boolean);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  async writeSubdomains(filePath, values) {
    if (!filePath) return;

    await fs.mkdir(path.dirname(filePath), { recursive: true });

    const content = values.length > 0
      ? `${values.join('\n')}\n`
      : '';

    await fs.writeFile(filePath, content, 'utf8');
  }

  async collect({
    staticPath,
    passivePath,
    dynamicPath,
    altdnsPath,
    dnsgenPath,
    staticOnlyPath,
    passiveOnlyPath,
    newSubdomainsPath,
    commonPath,
    finalPath
  }) {
    if (!staticPath || !dynamicPath || !newSubdomainsPath || !finalPath) {
      throw new Error(
        'Static, Dynamic, new-subdomains and final paths are required'
      );
    }

    const [
      staticResults,
      passiveResults,
      dynamicResults,
      altdnsResults,
      dnsgenResults
    ] = await Promise.all([
      this.readSubdomains(staticPath),
      passivePath ? this.readSubdomains(passivePath) : [],
      this.readSubdomains(dynamicPath),
      altdnsPath ? this.readSubdomains(altdnsPath) : [],
      dnsgenPath ? this.readSubdomains(dnsgenPath) : []
    ]);

    const staticSet = new Set(staticResults);
    const passiveSet = new Set(passiveResults);
    const dynamicSet = new Set(dynamicResults);

    const altdnsSet = new Set(altdnsResults);
    const dnsgenSet = new Set(dnsgenResults);

    // Static and Passive together form the baseline.
    const baselineSet = new Set([
      ...staticSet,
      ...passiveSet
    ]);

    const staticOnly = [...staticSet]
      .filter(value => !dynamicSet.has(value))
      .sort();

    const passiveOnly = [...passiveSet]
      .filter(value => !dynamicSet.has(value))
      .sort();

    // Dynamic Only means absent from BOTH Static and Passive.
    const dynamicOnly = [...dynamicSet]
      .filter(value => !baselineSet.has(value))
      .sort();

    // Common means present in Dynamic and at least one baseline source.
    const common = [...dynamicSet]
      .filter(value => baselineSet.has(value))
      .sort();

    // Final output preserves all three sources.
    const combined = [...new Set([
      ...staticSet,
      ...passiveSet,
      ...dynamicSet
    ])].sort();

    const provenance = {};

    for (const value of dynamicSet) {
      const sources = [];

      if (altdnsSet.has(value)) sources.push('AltDNS');
      if (dnsgenSet.has(value)) sources.push('DNSGen');

      provenance[value] = sources;
    }

    const writes = [
      this.writeSubdomains(staticOnlyPath, staticOnly),
      this.writeSubdomains(passiveOnlyPath, passiveOnly),
      this.writeSubdomains(newSubdomainsPath, dynamicOnly),
      this.writeSubdomains(commonPath, common),
      this.writeSubdomains(finalPath, combined)
    ];

    await Promise.all(writes);

    return {
      status: 'success',

      staticCount: staticSet.size,
      passiveCount: passiveSet.size,
      baselineCount: baselineSet.size,
      dynamicCount: dynamicSet.size,

      staticOnlyCount: staticOnly.length,
      passiveOnlyCount: passiveOnly.length,
      dynamicOnlyCount: dynamicOnly.length,
      commonCount: common.length,

      combinedCount: combined.length,
      newCount: dynamicOnly.length,
      finalCount: combined.length,

      provenance,

      outputs: {
        staticOnlyPath,
        passiveOnlyPath,
        dynamicOnlyPath: newSubdomainsPath,
        commonPath,
        combinedPath: finalPath
      }
    };
  }
}

module.exports = DynamicResultCollector;
