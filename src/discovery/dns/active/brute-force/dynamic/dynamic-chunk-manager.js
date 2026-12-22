'use strict';

const fs = require('node:fs/promises');
const nodeFs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');

class DynamicChunkManager {
  constructor(options = {}) {
    this.chunkSize = options.chunkSize ?? 10000;

    if (!Number.isInteger(this.chunkSize) || this.chunkSize < 1) {
      throw new Error('Invalid Dynamic chunk size.');
    }
  }

  async calculateHash(filePath) {
    const hash = crypto.createHash('sha256');
    const stream = nodeFs.createReadStream(filePath);

    for await (const chunk of stream) {
      hash.update(chunk);
    }

    return hash.digest('hex');
  }

  async loadManifest(manifestPath) {
    try {
      const content = await fs.readFile(manifestPath, 'utf8');
      const manifest = JSON.parse(content);

      if (manifest.version !== 1 || !Array.isArray(manifest.chunks)) {
        return null;
      }

      return manifest;
    } catch {
      return null;
    }
  }

  async saveManifest(manifestPath, manifest) {
    await fs.mkdir(path.dirname(manifestPath), { recursive: true });

    const temporaryPath = `${manifestPath}.tmp`;

    await fs.writeFile(
      temporaryPath,
      `${JSON.stringify(manifest, null, 2)}\n`,
      'utf8'
    );

    await fs.rename(temporaryPath, manifestPath);
  }

  async buildChunks({
    inputPath,
    inputDir,
    outputDir,
    logsDir,
    chunkSize
  }) {
    await fs.mkdir(inputDir, { recursive: true });
    await fs.mkdir(outputDir, { recursive: true });
    await fs.mkdir(logsDir, { recursive: true });

    const chunks = [];
    let buffer = [];
    let totalCandidates = 0;

    const writeChunk = async () => {
      if (buffer.length === 0) return;

      const index = chunks.length + 1;
      const id = `chunk-${String(index).padStart(4, '0')}`;

      const chunkInputPath = path.join(inputDir, `${id}.txt`);
      const chunkOutputPath = path.join(outputDir, `${id}.txt`);
      const logPath = path.join(logsDir, `${id}.log`);

      await fs.writeFile(
        chunkInputPath,
        `${buffer.join('\n')}\n`,
        'utf8'
      );

      chunks.push({
        id,
        index,
        candidateCount: buffer.length,
        inputPath: chunkInputPath,
        outputPath: chunkOutputPath,
        logPath,
        status: 'pending',
        attempts: 0,
        error: null,
        durationMs: null
      });

      buffer = [];
    };

    const stream = nodeFs.createReadStream(inputPath);
    const lines = readline.createInterface({
      input: stream,
      crlfDelay: Infinity
    });

    for await (const line of lines) {
      const candidate = line.trim().toLowerCase();

      if (!candidate) continue;

      buffer.push(candidate);
      totalCandidates++;

      if (buffer.length >= chunkSize) {
        await writeChunk();
      }
    }

    await writeChunk();

    return { chunks, totalCandidates };
  }

  async prepare({
    inputPath,
    inputDir,
    outputDir,
    logsDir,
    manifestPath,
    chunkSize = this.chunkSize
  }) {
    if (!inputPath || !inputDir || !outputDir || !logsDir || !manifestPath) {
      throw new Error('Dynamic chunk paths are required.');
    }

    if (!Number.isInteger(chunkSize) || chunkSize < 1) {
      throw new Error('Invalid Dynamic chunk size.');
    }

    await fs.access(inputPath);

    const inputHash = await this.calculateHash(inputPath);
    const existing = await this.loadManifest(manifestPath);

    if (
      existing &&
      existing.inputHash === inputHash &&
      existing.chunkSize === chunkSize
    ) {
      let valid = true;

      for (const chunk of existing.chunks) {
        try {
          await fs.access(chunk.inputPath);

          if (['success', 'no_results'].includes(chunk.status)) {
            await fs.access(chunk.outputPath);
          }
        } catch {
          valid = false;
          break;
        }
      }

      if (valid) {
        return {
          status: existing.chunks.length > 0 ? 'success' : 'no_results',
          resumed: true,
          inputHash,
          totalCandidates: existing.totalCandidates,
          totalChunks: existing.chunks.length,
          chunks: existing.chunks,
          manifest: existing,
          manifestPath
        };
      }
    }

    await Promise.all([
      fs.rm(inputDir, { recursive: true, force: true }),
      fs.rm(outputDir, { recursive: true, force: true }),
      fs.rm(logsDir, { recursive: true, force: true })
    ]);

    const generated = await this.buildChunks({
      inputPath,
      inputDir,
      outputDir,
      logsDir,
      chunkSize
    });

    const manifest = {
      version: 1,
      inputHash,
      chunkSize,
      totalCandidates: generated.totalCandidates,
      totalChunks: generated.chunks.length,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      chunks: generated.chunks
    };

    await this.saveManifest(manifestPath, manifest);

    return {
      status: generated.chunks.length > 0 ? 'success' : 'no_results',
      resumed: false,
      inputHash,
      totalCandidates: generated.totalCandidates,
      totalChunks: generated.chunks.length,
      chunks: generated.chunks,
      manifest,
      manifestPath
    };
  }

  async markChunk({
    manifestPath,
    manifest,
    chunkId,
    status,
    error = null,
    durationMs = null
  }) {
    const allowedStatuses = ['success', 'no_results', 'failed', 'timeout'];

    if (!allowedStatuses.includes(status)) {
      throw new Error('Invalid Dynamic chunk status.');
    }

    const chunk = manifest.chunks.find(item => item.id === chunkId);

    if (!chunk) {
      throw new Error(`Unknown Dynamic chunk: ${chunkId}`);
    }

    chunk.status = status;
    chunk.attempts++;
    chunk.error = error;
    chunk.durationMs = durationMs;

    manifest.updatedAt = new Date().toISOString();

    await this.saveManifest(manifestPath, manifest);

    return chunk;
  }
}

module.exports = DynamicChunkManager;
