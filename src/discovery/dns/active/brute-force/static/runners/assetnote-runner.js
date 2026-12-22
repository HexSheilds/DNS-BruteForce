'use strict';

const ShuffleDnsRunner = require('./shuffle-dns-runner');

class AssetnoteRunner {
  constructor(options = {}) {
    this.shuffleDnsRunner = options.shuffleDnsRunner ||
      new ShuffleDnsRunner(options);
  }

  async run({ domain, wordlistPath, resolverPath, outputPath, logPath, wildcardOutputPath }) {
    return this.shuffleDnsRunner.run({
      mode: 'bruteforce',
      domain,
      wordlistPath,
      resolverPath,
      outputPath,
      logPath,
      wildcardOutputPath
    });
  }
}

module.exports = AssetnoteRunner;
