'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

class DynamicInputBuilder {
  normalize(value) {
    return value.trim().toLowerCase().replace(/\.+$/, '');
  }

  async readSubdomains(filePath) {
    if (!filePath) {
      return [];
    }

    let content;

    try {
      content = await fs.readFile(filePath, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }

    return content
      .split(/\r?\n/)
      .map(value => this.normalize(value))
      .filter(Boolean);
  }

  async build({
    staticPath,
    passivePath,
    passiveDiscoveredCount = 0,
    outputPath
  }) {
    if (!staticPath || !outputPath) {
      throw new Error('Static input and output paths are required');
    }

    // Always include Static Resolved results.
    const staticResults = await this.readSubdomains(staticPath);

    // Always include Passive Resolved results when available.
    const passiveResults = await this.readSubdomains(passivePath);

    // Merge and deduplicate both sources.
    const uniqueResults = [
      ...new Set([...staticResults, ...passiveResults])
    ].sort();

    await fs.mkdir(path.dirname(outputPath), {
      recursive: true
    });

    await fs.writeFile(
      outputPath,
      uniqueResults.length > 0
        ? `${uniqueResults.join('\n')}\n`
        : '',
      'utf8'
    );

    return {
      status: uniqueResults.length > 0 ? 'success' : 'no_results',
      staticCount: new Set(staticResults).size,
      passiveDiscoveredCount,
      passiveCount: new Set(passiveResults).size,
      passiveInputIncluded: passiveResults.length > 0,
      inputCount: uniqueResults.length,
      outputPath
    };
  }
}

module.exports = DynamicInputBuilder;
