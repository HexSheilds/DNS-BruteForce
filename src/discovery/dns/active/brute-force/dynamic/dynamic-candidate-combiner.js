
'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

class DynamicCandidateCombiner {
  async combine({ altdnsPath, dnsgenPath, outputPath }) {
    if (!altdnsPath || !dnsgenPath || !outputPath) {
      throw new Error('All input and output paths are required');
    }

    const [altdnsContent, dnsgenContent] = await Promise.all([
      fs.readFile(altdnsPath, 'utf8'),
      fs.readFile(dnsgenPath, 'utf8')
    ]);

    // Preserve source order, casing and duplicates: these are generator
    // outputs, and provenance/debugging depends on their original content.
    const combined = `${altdnsContent}${altdnsContent && !altdnsContent.endsWith('\n') ? '\n' : ''}${dnsgenContent}`
      .split(/\r?\n/)
      .filter(value => value.trim().length > 0);
    const output = combined.length > 0
      ? `${combined.join('\n')}\n`
      : '';

    await fs.mkdir(path.dirname(outputPath), { recursive: true });

    const tempPath = `${outputPath}.tmp`;

    try {
      await fs.writeFile(tempPath, output, 'utf8');
      await fs.rename(tempPath, outputPath);
    } catch (error) {
      await fs.rm(tempPath, { force: true });
      throw error;
    }

    return {
      status: combined.length > 0 ? 'success' : 'no_results',
      outputPath,
      totalCandidates: combined.length,
      totalUnique: new Set(combined).size,
      sizeBytes: Buffer.byteLength(output, 'utf8')
    };
  }
}

module.exports = DynamicCandidateCombiner;
