
'use strict';

const fs = require('node:fs/promises');
const nodeFs = require('node:fs');
const { spawn } = require('node:child_process');
const path = require('node:path');

class DnsgenRunner {
  constructor(options = {}) {
    this.binary = options.binary || 'dnsgen';
    this.fast = options.fast !== false;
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

    const args = [];

    if (this.fast) {
      args.push('--fast');
    }

    if (wordlistPath) args.push('-w', wordlistPath);
    args.push(inputPath);

    const logHandle = await fs.open(logPath, 'w');

    try {
      await new Promise((resolve, reject) => {
        const outputHandle = nodeFs.createWriteStream(outputPath);

        let settled = false;
        let childClosed = false;
        let outputFinished = false;
        let exitCode = null;

        const cleanup = () => {
          child.stdout?.unpipe(outputHandle);
        };

        const fail = error => {
          if (settled) return;

          settled = true;
          cleanup();
          outputHandle.destroy();
          reject(error);
        };

        const complete = () => {
          if (settled || !childClosed || !outputFinished) {
            return;
          }

          if (exitCode !== 0) {
            fail(new Error(`dnsgen exited with code ${exitCode}`));
            return;
          }

          settled = true;
          resolve();
        };

        const child = spawn(this.binary, args, {
          stdio: ['ignore', 'pipe', logHandle.fd]
        });

        outputHandle.once('error', fail);
        outputHandle.once('finish', () => {
          outputFinished = true;
          complete();
        });

        child.once('error', fail);

        child.stdout.once('error', fail);

        child.once('close', code => {
          childClosed = true;
          exitCode = code;
          complete();
        });

        child.stdout.pipe(outputHandle);
      });
    } finally {
      await logHandle.close();
    }

    const stat = await fs.stat(outputPath);

    if (!stat.isFile()) {
      throw new Error('dnsgen output is not a regular file');
    }

    return {
      status: stat.size > 0 ? 'success' : 'no_results',
      outputPath,
      sizeBytes: stat.size
    };
  }
}

module.exports = DnsgenRunner;
