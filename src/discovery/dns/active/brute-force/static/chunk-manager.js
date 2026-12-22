'use strict';

const fs = require('node:fs/promises');
const { createReadStream, createWriteStream } = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { finished, pipeline } = require('node:stream/promises');

class ChunkManager {
  constructor(options = {}) {
    this.chunkSize = options.chunkSize ?? 10000;
    this.parallelChunks = options.parallelChunks ?? 1;

    if (!Number.isInteger(this.chunkSize) || this.chunkSize < 1) {
      throw new Error('Chunk size must be a positive integer.');
    }

    if (this.parallelChunks !== 1) {
      throw new Error(
        'This ChunkManager version supports sequential execution only.'
      );
    }
  }

  async writeToStream(stream, data) {
    if (!stream.write(data)) {
      await once(stream, 'drain');
    }
  }

  async closeStream(stream, completion) {
    stream.end();
    await completion;
  }

  async countLines(filePath) {
    let count = 0;
    let buffer = '';

    for await (const chunk of createReadStream(filePath, {
      encoding: 'utf8'
    })) {
      buffer += chunk;

      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop();

      count += lines.filter(line => line.length > 0).length;
    }

    if (buffer.length > 0) {
      count++;
    }

    return count;
  }

  async createChunks(wordlistPath, chunksRoot) {
    await fs.access(wordlistPath);
    await fs.mkdir(chunksRoot, { recursive: true });

    const chunks = [];

    let chunkIndex = 0;
    let entryCount = 0;
    let output = null;
    let completion = null;
    let currentChunk = null;
    let buffer = '';

    const openChunk = () => {
      chunkIndex++;

      const directory = path.join(
        chunksRoot,
        `chunk-${String(chunkIndex).padStart(6, '0')}`
      );

      currentChunk = {
        index: chunkIndex,
        directory,
        inputPath: path.join(directory, 'input.txt'),
        outputPath: path.join(directory, 'resolved.txt'),
        logPath: path.join(directory, 'log.txt'),
        summaryPath: path.join(directory, 'summary.json'),
        wildcardOutputPath: path.join(directory, 'wildcard-ips.txt'),
        inputCount: 0
      };

      return fs.mkdir(directory, { recursive: true }).then(() => {
        output = createWriteStream(currentChunk.inputPath, {
          flags: 'wx',
          encoding: 'utf8'
        });

        completion = finished(output, { cleanup: true });
        completion.catch(() => {});
      });
    };

    const finishChunk = async () => {
      if (!currentChunk) return;

      await this.closeStream(output, completion);

      chunks.push(currentChunk);

      output = null;
      completion = null;
      currentChunk = null;
      entryCount = 0;
    };

    const addEntry = async line => {
      const entry = line.trim();

      if (!entry) return;

      if (!currentChunk) {
        await openChunk();
      }

      await this.writeToStream(output, `${entry}\n`);

      entryCount++;
      currentChunk.inputCount = entryCount;

      if (entryCount >= this.chunkSize) {
        await finishChunk();
      }
    };

    try {
      for await (const data of createReadStream(wordlistPath, {
        encoding: 'utf8'
      })) {
        buffer += data;

        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop();

        for (const line of lines) {
          await addEntry(line);
        }
      }

      if (buffer.length > 0) {
        await addEntry(buffer);
      }

      await finishChunk();

      return {
        chunks,
        totalChunks: chunks.length,
        totalEntries: chunks.reduce(
          (total, chunk) => total + chunk.inputCount,
          0
        )
      };

    } catch (error) {
      if (output) {
        output.destroy();
        await completion.catch(() => {});
      }

      throw error;
    }
  }

  async updateCheckpoint(checkpointPath, source, chunk, status, totalChunks) {
    let checkpoint = {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      sources: {}
    };

    try {
      checkpoint = JSON.parse(
        await fs.readFile(checkpointPath, 'utf8')
      );
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }

    if (!checkpoint.sources) {
      checkpoint.sources = {};
    }

    if (!checkpoint.sources[source]) {
      checkpoint.sources[source] = {
        totalChunks: 0,
        chunks: {}
      };
    }

    checkpoint.sources[source].totalChunks = totalChunks;

    checkpoint.sources[source].chunks[
      String(chunk.index)
    ] = {
      status,
      inputCount: chunk.inputCount,
      updatedAt: new Date().toISOString()
    };

    checkpoint.updatedAt = new Date().toISOString();

    await fs.mkdir(path.dirname(checkpointPath), {
      recursive: true
    });

    const temporaryPath = `${checkpointPath}.tmp`;

    await fs.writeFile(
      temporaryPath,
      `${JSON.stringify(checkpoint, null, 2)}\n`,
      'utf8'
    );

    await fs.rename(temporaryPath, checkpointPath);
  }

  async appendResults(sourcePath, destinationPath) {
    await pipeline(
      createReadStream(sourcePath),
      createWriteStream(destinationPath, { flags: 'a' })
    );
  }

  async runWordlist({
  source,
  domain,
  wordlistPath,
  resolverPath,
  outputPath,
  chunksRoot,
  checkpointPath,
  runner,
  onChunkEvent,
  onChunkPersist
}) {
    if (!['assetnote', 'crunch'].includes(source)) {
      throw new Error('Unsupported wordlist source.');
    }

    if (!runner || typeof runner.run !== 'function') {
      throw new Error('A valid wordlist runner is required.');
    }

    const startedAt = new Date().toISOString();

    await fs.mkdir(path.dirname(outputPath), {
      recursive: true
    });

    await fs.writeFile(outputPath, '', 'utf8');

    const generated = await this.createChunks(
      wordlistPath,
      chunksRoot
    );

    const summary = {
      source,
      domain,
      startedAt,
      completedAt: null,
      status: 'success',
      totalChunks: generated.totalChunks,
      completedChunks: 0,
      noResultsChunks: 0,
      failedChunks: 0,
      timeoutChunks: 0,
      abortedChunks: 0,
      totalInputEntries: generated.totalEntries,
      totalResolved: 0,
      totalDurationMs: 0
    };

    await fs.mkdir(path.dirname(checkpointPath), {
      recursive: true
    });

    const emit = async event => {
      if (typeof onChunkEvent !== 'function') return;

      try {
        await onChunkEvent(event);
      } catch {
        // Reporting callback failures must not stop DNS execution.
      }
    };

    for (const chunk of generated.chunks) {
      const chunkStartedAt = Date.now();

      await this.updateCheckpoint(
        checkpointPath,
        source,
        chunk,
        'running',
        generated.totalChunks
      );

      await emit({
        event: 'chunkStarted',
        source,
        domain,
        chunkIndex: chunk.index,
        totalChunks: generated.totalChunks,
        inputCount: chunk.inputCount
      });

      let status = 'failed';
      let errorMessage = null;
      let durationMs = 0;
      let resolvedCount = 0;

      try {
        const result = await runner.run({
          domain,
          wordlistPath: chunk.inputPath,
          resolverPath,
          outputPath: chunk.outputPath,
          wildcardOutputPath: chunk.wildcardOutputPath,
          logPath: chunk.logPath
        });

        durationMs = result.durationMs ?? (
          Date.now() - chunkStartedAt
        );

        if (result.status === 'timeout') {
          status = 'timeout';
        } else if (result.status === 'aborted') {
          status = 'aborted';
        } else if (result.status === 'success') {
          try {
            const stats = await fs.stat(chunk.outputPath);

            if (stats.size > 0) {
              resolvedCount = await this.countLines(
                chunk.outputPath
              );

              status = resolvedCount > 0
                ? 'completed'
                : 'no_results';

//////////////////////
            } else {
              status = 'no_results';
            }
          } catch (error) {
            if (error.code === 'ENOENT') {
              status = 'no_results';
            } else {
              throw error;
            }
          }
        } else {
          status = 'failed';
          errorMessage = result.error || result.status;
        }

      } catch (error) {
        durationMs = Date.now() - chunkStartedAt;
        status = 'failed';
        errorMessage = error.message;
      }


if (
  status === 'completed' &&
  typeof onChunkPersist === 'function'
) {
  await onChunkPersist({
    source,
    domain,
    chunkIndex: chunk.index,
    status,
    inputCount: chunk.inputCount,
    resolvedCount,
    outputPath: chunk.outputPath
  });
}

if (status === 'completed') {
  await this.appendResults(
    chunk.outputPath,
    outputPath
  );
}
///////////////
      const chunkSummary = {
  source,
  chunkIndex: chunk.index,
  status,
  inputCount: chunk.inputCount,
  resolvedCount,
  outputPath: chunk.outputPath,
  durationMs,
  error: errorMessage,
  completedAt: new Date().toISOString()
};
////////////////////
      await fs.writeFile(
        chunk.summaryPath,
        `${JSON.stringify(chunkSummary, null, 2)}\n`,
        'utf8'
      );

      await this.updateCheckpoint(
        checkpointPath,
        source,
        chunk,
        status,
        generated.totalChunks
      );

      summary.totalDurationMs += durationMs;
      summary.totalResolved += resolvedCount;

      if (status === 'completed') {
        summary.completedChunks++;
      } else if (status === 'no_results') {
        summary.noResultsChunks++;
      } else if (status === 'timeout') {
        summary.timeoutChunks++;
      } else if (status === 'aborted') {
        summary.abortedChunks++;
      } else {
        summary.failedChunks++;
      }

      await emit({
        event: 'chunkCompleted',
        source,
        domain,
        ...chunkSummary,
        totalChunks: generated.totalChunks,
        completedSoFar:
          summary.completedChunks +
          summary.noResultsChunks +
          summary.failedChunks +
          summary.timeoutChunks +
          summary.abortedChunks,
        totalResolved: summary.totalResolved
      });
    }

    summary.completedAt = new Date().toISOString();

    if (
      summary.failedChunks ||
      summary.timeoutChunks ||
      summary.abortedChunks
    ) {
      summary.status = summary.totalResolved > 0
        ? 'partial_success'
        : 'failed';
    } else if (summary.totalResolved === 0) {
      summary.status = 'no_results';
    }

    return summary;
  }
}

module.exports = ChunkManager;
