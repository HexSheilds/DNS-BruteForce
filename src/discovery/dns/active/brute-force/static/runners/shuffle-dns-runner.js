
'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

const { runProcess } = require('../../../../../../utils/process-runner');

class ShuffleDnsRunner {
  constructor(options = {}) {
    this.binary = options.binary || 'shuffledns';
    this.timeoutMs = options.timeoutMs || 1800000;

    this.concurrency = options.concurrency ?? 100;
    this.wildcardConcurrency = options.wildcardConcurrency ?? 25;
    this.retries = options.retries ?? 2;

    if (!Number.isInteger(this.concurrency) || this.concurrency < 1) {
      throw new Error('Invalid ShuffleDNS concurrency value.');
    }

    if (!Number.isInteger(this.wildcardConcurrency) || this.wildcardConcurrency < 1) {
      throw new Error('Invalid ShuffleDNS wildcard concurrency value.');
    }

    if (!Number.isInteger(this.retries) || this.retries < 0) {
      throw new Error('Invalid ShuffleDNS retries value.');
    }
  }

  async run({
    mode,
    domain,
    resolverPath,
    inputPath,
    wordlistPath,
    outputPath,
    logPath,
    wildcardOutputPath
  }) {
    if (!['bruteforce', 'resolve'].includes(mode)) {
      throw new Error('Unsupported ShuffleDNS mode.');
    }

    if (!domain || !resolverPath || !outputPath || !logPath) {
      throw new Error('Missing required ShuffleDNS arguments.');
    }

    await fs.access(resolverPath);

    const args = [
      '-d', domain,
      '-r', resolverPath,
      '-o', outputPath,
      '-mode', mode,
      '-t', String(this.concurrency),
      '-wt', String(this.wildcardConcurrency),
      '-retries', String(this.retries),
      '-sw'
    ];

    if (mode === 'bruteforce') {
      if (!wordlistPath) {
        throw new Error('Wordlist path is required for bruteforce mode.');
      }

      await fs.access(wordlistPath);
      args.push('-w', wordlistPath);
    } else {
      if (!inputPath) {
        throw new Error('Input file is required for resolve mode.');
      }

      await fs.access(inputPath);
      args.push('-list', inputPath);
    }

    if (wildcardOutputPath) {
      args.push('-wo', wildcardOutputPath);
    }

    const result = await runProcess(this.binary, args, {
      timeoutMs: this.timeoutMs,
      maxOutputBytes: 10 * 1024 * 1024
    });

    const hasToolError = /^\s*\[ERR\]/mi.test(result.stderr || '');

    const status =
      result.status === 'success' && hasToolError
        ? 'failed'
        : result.status;

    await fs.mkdir(path.dirname(logPath), { recursive: true });

    await fs.writeFile(
      logPath,
      [
        `Mode: ${mode}`,
        `Domain: ${domain}`,
        `Concurrency: ${this.concurrency}`,
        `Wildcard Concurrency: ${this.wildcardConcurrency}`,
        `Retries: ${this.retries}`,
        `Status: ${status}`,
        `Exit Code: ${result.exitCode}`,
        `Duration: ${result.durationMs}ms`,
        '',
        'STDOUT:',
        result.stdout || '',
        '',
        'STDERR:',
        result.stderr || ''
      ].join('\n'),
      'utf8'
    );

    return {
  mode,
  status,
  exitCode: result.exitCode,
  timedOut: result.timedOut,
  error: hasToolError
    ? (result.stderr || '').trim()
    : (result.error || null),
  outputPath,
  logPath,
  durationMs: result.durationMs
};
  }
}

module.exports = ShuffleDnsRunner;
