
'use strict';

const fs = require('node:fs/promises');
const { spawn } = require('node:child_process');
const path = require('node:path');

class AltDnsRunner {
  constructor(options = {}) {
    this.binary = options.binary || 'altdns';
    this.threads = options.threads || 100;
  }

  async run({ inputPath, outputPath, logPath, wordlistPath }) {
    if (!inputPath || !outputPath || !logPath) {
      throw new Error('Input, output and log paths are required');
    }

    await fs.access(inputPath);
    if (wordlistPath) await fs.access(wordlistPath);

    await fs.mkdir(path.dirname(outputPath), { recursive: true });
    await fs.mkdir(path.dirname(logPath), { recursive: true });

    await fs.rm(outputPath, { force: true });

    const args = ['-i', inputPath];
    if (wordlistPath) args.push('-w', wordlistPath);
    args.push('-o', outputPath, '-t', String(this.threads));

    const logHandle = await fs.open(logPath, 'w');

    try {
      await new Promise((resolve, reject) => {
        const child = spawn(this.binary, args, {
          stdio: ['ignore', logHandle.fd, logHandle.fd]
        });

        child.once('error', reject);

        child.once('close', code => {
          if (code === 0) {
            resolve();
          } else {
            reject(new Error(`AltDNS exited with code ${code}`));
          }
        });
      });
    } finally {
      await logHandle.close();
    }

    const stat = await fs.stat(outputPath);

    if (!stat.isFile()) {
      throw new Error('AltDNS output is not a regular file');
    }

    return {
      status: stat.size > 0 ? 'success' : 'no_results',
      outputPath,
      sizeBytes: stat.size
    };
  }
}

module.exports = AltDnsRunner;
