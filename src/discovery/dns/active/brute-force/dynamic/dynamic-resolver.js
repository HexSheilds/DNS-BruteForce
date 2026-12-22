
'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const readline = require('node:readline');

const ShuffleDnsRunner = require('../static/runners/shuffle-dns-runner');
const DynamicChunkManager = require('./dynamic-chunk-manager');

class DynamicResolver {
  constructor(options = {}) {
    // Dedicated runner: Dynamic settings do not affect Static.
    this.shuffleDnsRunner =
      options.shuffleDnsRunner ||
      new ShuffleDnsRunner({
        ...options,
        timeoutMs: options.timeoutMs ?? 300000
      });

    this.chunkManager =
      options.chunkManager || new DynamicChunkManager({
        chunkSize: options.chunkSize ?? 10000
      });

    this.chunkTimeoutMs = options.timeoutMs ?? 300000;
  }

  async aggregateResults({
    chunks,
    outputPath,
    wildcardOutputPath
  }) {
    await fs.mkdir(path.dirname(outputPath), {
      recursive: true
    });

    const output = new Set();
    const wildcard = new Set();

    for (const chunk of chunks) {
      if (!['success', 'no_results'].includes(chunk.status)) {
        continue;
      }

      if (chunk.status === 'success') {
        try {
          const content = await fs.readFile(
            chunk.outputPath,
            'utf8'
          );

          for (const line of content.split(/\r?\n/)) {
            const value = line.trim();

            if (value) output.add(value);
          }
        } catch {
          chunk.status = 'failed';
          chunk.error = 'Successful chunk output file is missing.';
        }
      }

      if (chunk.wildcardOutputPath) {
        try {
          const content = await fs.readFile(
            chunk.wildcardOutputPath,
            'utf8'
          );

          for (const line of content.split(/\r?\n/)) {
            const value = line.trim();

            if (value) wildcard.add(value);
          }
        } catch {
          // Wildcard output is optional.
        }
      }
    }

    await fs.writeFile(
      outputPath,
      output.size > 0
        ? `${[...output].join('\n')}\n`
        : '',
      'utf8'
    );

    if (wildcardOutputPath) {
      await fs.mkdir(path.dirname(wildcardOutputPath), {
        recursive: true
      });

      await fs.writeFile(
        wildcardOutputPath,
        wildcard.size > 0
          ? `${[...wildcard].join('\n')}\n`
          : '',
        'utf8'
      );
    }

    return {
      resolvedCount: output.size,
      wildcardCount: wildcard.size
    };
  }

  async run({
    domain,
    inputPath,
    outputPath,
    resolverPath,
    logPath,
    wildcardOutputPath,
    chunkInputDir,
    chunkOutputDir,
    chunkLogsDir,
    manifestPath,
    chunkSize = 10000,
    onChunkCompleted
  }) {
    if (!inputPath || !outputPath || !resolverPath || !logPath) {
      throw new Error('Input, output, resolver and log paths are required');
    }

    // Lightweight direct mode is useful for small standalone runs and tests.
    // Production manager supplies chunk paths and uses resumable chunking.
    if (!chunkInputDir || !chunkOutputDir || !chunkLogsDir || !manifestPath) {
      return this.shuffleDnsRunner.run({
        mode: 'resolve', domain, inputPath, outputPath, resolverPath, logPath,
        wildcardOutputPath
      });
    }

    if (
      onChunkCompleted !== undefined &&
      typeof onChunkCompleted !== 'function'
    ) {
      throw new TypeError(
        'onChunkCompleted must be a function.'
      );
    }

    const prepared = await this.chunkManager.prepare({
      inputPath,
      inputDir: chunkInputDir,
      outputDir: chunkOutputDir,
      logsDir: chunkLogsDir,
      manifestPath,
      chunkSize
    });

    if (prepared.status === 'no_results') {
      await fs.writeFile(outputPath, '', 'utf8');

      return {
        status: 'no_results',
        totalCandidates: 0,
        totalChunks: 0,
        successfulChunks: 0,
        failedChunks: 0,
        resumed: prepared.resumed,
        outputPath
      };
    }

    const { manifest, chunks } = prepared;

    for (const chunk of chunks) {
      const chunkWildcardPath = wildcardOutputPath
        ? path.join(
            chunkOutputDir,
            `${chunk.id}-wildcard.txt`
          )
        : undefined;

      chunk.wildcardOutputPath = chunkWildcardPath;

      // Replay completed chunks so interrupted local file
      // persistence can be recovered during resume.
      if (chunk.status === 'success') {
        if (typeof onChunkCompleted === 'function') {
          await onChunkCompleted({
            domain,
            chunkId: chunk.id,
            status: chunk.status,
            inputPath: chunk.inputPath,
            outputPath: chunk.outputPath
          });
        }

        continue;
      }

      if (chunk.status === 'no_results') {
        continue;
      }

      const startedAt = Date.now();

      try {
        const result = await this.shuffleDnsRunner.run({
          mode: 'resolve',
          domain,
          inputPath: chunk.inputPath,
          outputPath: chunk.outputPath,
          resolverPath,
          logPath: chunk.logPath,
          wildcardOutputPath: chunkWildcardPath
        });

        let status = result.status;

        if (status === 'success') {
          try {
            const stat = await fs.stat(chunk.outputPath);

            status = stat.size > 0
              ? 'success'
              : 'no_results';
          } catch {
            status = 'no_results';
          }
        }

        if (!['success', 'no_results'].includes(status)) {
          await this.chunkManager.markChunk({
            manifestPath,
            manifest,
            chunkId: chunk.id,
            status: status === 'timeout'
              ? 'timeout'
              : 'failed',
            error: result.error || status,
            durationMs:
              result.durationMs ?? Date.now() - startedAt
          });

          continue;
        }

        await this.chunkManager.markChunk({
          manifestPath,
          manifest,
          chunkId: chunk.id,
          status,
          durationMs:
            result.durationMs ?? Date.now() - startedAt
        });

        // Persist successful chunk output through the parent manager.
        // Callback errors propagate without changing the chunk's
        // successful resolution status.
        if (
          status === 'success' &&
          typeof onChunkCompleted === 'function'
        ) {
          await onChunkCompleted({
            domain,
            chunkId: chunk.id,
            status,
            inputPath: chunk.inputPath,
            outputPath: chunk.outputPath
          });
        }
      } catch (error) {
        // Do not overwrite a successfully resolved chunk if
        // the persistence callback itself fails.
        if (chunk.status === 'success') {
          throw error;
        }

        await this.chunkManager.markChunk({
          manifestPath,
          manifest,
          chunkId: chunk.id,
          status: 'failed',
          error: error.message,
          durationMs: Date.now() - startedAt
        });
      }
    }

    const summary = await this.aggregateResults({
      chunks,
      outputPath,
      wildcardOutputPath
    });

    // Recalculate final chunk states after aggregation.
    const successfulChunks = chunks.filter(
      chunk => ['success', 'no_results'].includes(chunk.status)
    ).length;

    const failedChunks = chunks.length - successfulChunks;

    const status = failedChunks > 0
      ? 'partial_failure'
      : summary.resolvedCount > 0
        ? 'success'
        : 'no_results';

    // Save aggregation-related status corrections.
    manifest.updatedAt = new Date().toISOString();

    await this.chunkManager.saveManifest(
      manifestPath,
      manifest
    );

    await fs.mkdir(path.dirname(logPath), {
      recursive: true
    });

    await fs.writeFile(
      logPath,
      [
        `Domain: ${domain}`,
        `Chunk Size: ${chunkSize}`,
        `Total Candidates: ${prepared.totalCandidates}`,
        `Total Chunks: ${chunks.length}`,
        `Successful Chunks: ${successfulChunks}`,
        `Failed Chunks: ${failedChunks}`,
        `Resolved Subdomains: ${summary.resolvedCount}`,
        `Status: ${status}`,
        `Resumed: ${prepared.resumed}`
      ].join('\n'),
      'utf8'
    );

    return {
      status,
      totalCandidates: prepared.totalCandidates,
      totalChunks: chunks.length,
      successfulChunks,
      failedChunks,
      resolvedCount: summary.resolvedCount,
      resumed: prepared.resumed,
      outputPath,
      logPath,
      manifestPath,
      error: failedChunks > 0
        ? `${failedChunks} chunk(s) failed or timed out.`
        : null
    };
  }
}

module.exports = DynamicResolver;
