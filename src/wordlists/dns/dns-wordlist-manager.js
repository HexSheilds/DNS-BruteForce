
'use strict';

const fs = require('node:fs/promises');
const { createReadStream } = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const os = require('node:os');
const { once } = require('node:events');
const { finished } = require('node:stream/promises');

const PROJECT_ROOT = path.resolve(__dirname, '../../..');

const CONFIG_PATH = path.join(
  PROJECT_ROOT,
  'config',
  'dns-wordlists.json'
);

class DnsWordlistManager {
  constructor() {
    this.config = null;
  }

  async initialize() {
    const rawConfig = await fs.readFile(CONFIG_PATH, 'utf8');
    this.config = JSON.parse(rawConfig);

    return this.config;
  }

  getConfig() {
    if (!this.config) {
      throw new Error('DNS Wordlist Manager is not initialized.');
    }

    return this.config;
  }

  getAssetnoteConfig() {
    return this.getConfig().assetnote;
  }

  getCrunchConfig() {
    return this.getConfig().crunch;
  }

  async hashFile(filePath) {
    const hash = crypto.createHash('sha256');

    for await (const chunk of createReadStream(filePath)) {
      hash.update(chunk);
    }

    return hash.digest('hex');
  }

  async validateWordlist(filePath) {
    const stream = createReadStream(filePath, {
      encoding: 'utf8'
    });

    let lineCount = 0;
    let emptyLines = 0;
    let buffer = '';
    let sample = '';

    for await (const chunk of stream) {
      if (sample.length < 2048) sample += chunk.slice(0, 2048 - sample.length);
      if (chunk.includes('\u0000')) {
        throw new Error('Invalid wordlist: binary/NUL bytes detected.');
      }
      buffer += chunk;

      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop();

      for (const line of lines) {
        lineCount++;

        if (line.trim().length === 0) {
          emptyLines++;
        }
      }
    }

    if (buffer.length > 0) {
      lineCount++;

      if (buffer.trim().length === 0) {
        emptyLines++;
      }
    }

    const nonEmptyLines = lineCount - emptyLines;
    const firstContent = sample.trimStart();
    if (/^(?:<!doctype\s+html|<html|<head|<body)/i.test(firstContent)) {
      throw new Error('Invalid wordlist: server returned an HTML page instead of a text wordlist.');
    }

    if (nonEmptyLines === 0) {
      throw new Error(
        'Invalid wordlist: no non-empty entries found.'
      );
    }

    return {
      lineCount,
      emptyLines,
      nonEmptyLines
    };
  }

  async mergeAssetnoteWordlists(sourceFiles, outputFile) {
    if (!Array.isArray(sourceFiles) || sourceFiles.length === 0) {
      throw new Error('No Assetnote source files provided.');
    }

    const directory = path.dirname(outputFile);
    const id = `${process.pid}-${Date.now()}`;

    const combinedFile = path.join(
      directory,
      `.assetnote-combined-${id}.tmp`
    );

    const sortedFile = path.join(
      directory,
      `.assetnote-sorted-${id}.tmp`
    );

    let totalLines = 0;
    let emptyLines = 0;

    await fs.mkdir(directory, { recursive: true });

    const output = require('node:fs').createWriteStream(
      combinedFile,
      { flags: 'wx' }
    );

    // Register one persistent completion/error handler.
    // This prevents accumulating error listeners on every write.
    const outputCompletion = finished(output, {
      cleanup: true
    });

    // Prevent an unhandled rejection before completion is awaited.
    outputCompletion.catch(() => {});

    const write = async data => {
      if (!output.write(data)) {
        // events.once removes its temporary listeners after settlement.
        await once(output, 'drain');
      }
    };

    try {
      for (const sourceFile of sourceFiles) {
        let buffer = '';

        for await (const chunk of createReadStream(sourceFile, {
          encoding: 'utf8'
        })) {
          buffer += chunk;

          const lines = buffer.split(/\r?\n/);
          buffer = lines.pop();

          for (const line of lines) {
            totalLines++;

            if (!line.trim()) {
              emptyLines++;
              continue;
            }

            await write(`${line}\n`);
          }
        }

        if (buffer.length > 0) {
          totalLines++;

          if (!buffer.trim()) {
            emptyLines++;
          } else {
            await write(`${buffer}\n`);
          }
        }
      }

      output.end();

      await outputCompletion;

      // Deduplicate and sort using the system sort utility.
      await new Promise((resolve, reject) => {
        const child = spawn('sort', [
          '-u',
          '-S', '512M',
          '-T', directory,
          '-o', sortedFile,
          combinedFile
        ], {
          env: {
            ...process.env,
            LC_ALL: 'C'
          },
          stdio: ['ignore', 'ignore', 'pipe']
        });

        let stderr = '';
        let settled = false;

        child.stderr.setEncoding('utf8');

        child.stderr.on('data', chunk => {
          stderr += chunk;
        });

        child.once('error', error => {
          if (settled) return;
          settled = true;
          reject(error);
        });

        child.once('close', code => {
          if (settled) return;
          settled = true;

          if (code !== 0) {
            reject(
              new Error(
                `Assetnote sorting failed: ${stderr.trim()}`
              )
            );
          } else {
            resolve();
          }
        });
      });

      const validation = await this.validateWordlist(sortedFile);

      await fs.rename(sortedFile, outputFile);

      return {
        totalLines,
        emptyLines,
        uniqueLines: validation.nonEmptyLines,
        duplicates:
          totalLines -
          emptyLines -
          validation.nonEmptyLines,
        outputFile
      };

    } catch (error) {
      output.destroy();

      await outputCompletion.catch(() => {});

      throw error;

    } finally {
      await fs.rm(combinedFile, { force: true });
      await fs.rm(sortedFile, { force: true });
    }
  }

  async mergeStaticWordlists(sourceFiles, outputFile) {
    if (!Array.isArray(sourceFiles) || sourceFiles.length === 0) {
      throw new Error('No Static wordlist sources were provided.');
    }
    const directory = path.dirname(outputFile);
    await fs.mkdir(directory, { recursive: true });
    const tempFile = `${outputFile}.${process.pid}.${Date.now()}.tmp`;
    await fs.rm(tempFile, { force: true });
    try {
      await new Promise((resolve, reject) => {
        const child = spawn('sort', [
          '-f', '-u', '-S', '512M', '-T', directory, '-o', tempFile, ...sourceFiles
        ], { env: { ...process.env, LC_ALL: 'C' }, stdio: ['ignore', 'ignore', 'pipe'] });
        let stderr = '';
        let settled = false;
        child.stderr.setEncoding('utf8');
        child.stderr.on('data', chunk => { stderr += chunk; });
        child.once('error', error => {
          if (settled) return;
          settled = true;
          reject(error);
        });
        child.once('close', code => {
          if (settled) return;
          settled = true;
          if (code !== 0) reject(new Error(`Static wordlist merge failed: ${stderr.trim() || `sort exited ${code}`}`));
          else resolve();
        });
      });
      const stats = await this.validateWordlist(tempFile);
      await fs.rename(tempFile, outputFile);
      return { ...stats, sourceCount: sourceFiles.length, outputFile };
    } catch (error) {
      await fs.rm(tempFile, { force: true }).catch(() => {});
      throw error;
    }
  }

  async downloadFile(url, destination) {
    if (!this.config) {
      throw new Error(
        'DNS Wordlist Manager is not initialized.'
      );
    }

    const parsedUrl = new URL(url);

    if (parsedUrl.protocol !== 'https:') {
      throw new Error('Only HTTPS downloads are allowed.');
    }

    await fs.mkdir(path.dirname(destination), {
      recursive: true
    });

    const tempFile = `${destination}.part-${process.pid}`;

    await fs.rm(tempFile, { force: true });

    try {
      await new Promise((resolve, reject) => {
        const args = [
          '-4',
          '-fLsS',
          '--tlsv1.2',
          '--http1.1',
          '--connect-timeout', '60',
          '--max-time', '900',
          '--retry', '3',
          '--retry-all-errors',
          '--retry-delay', '5',
          '-o', tempFile,
          '-w', '%{http_code}',
          url
        ];

        const child = spawn('curl', args, {
          stdio: ['ignore', 'pipe', 'pipe']
        });

        let status = '';
        let stderr = '';
        let settled = false;

        child.stdout.setEncoding('utf8');
        child.stderr.setEncoding('utf8');

        child.stdout.on('data', chunk => {
          status += chunk;
        });

        child.stderr.on('data', chunk => {
          stderr += chunk;
        });

        child.once('error', error => {
          if (settled) return;
          settled = true;
          reject(error);
        });

        child.once('close', code => {
          if (settled) return;
          settled = true;

          if (code !== 0) {
            reject(
              new Error(`Download failed: ${stderr.trim()}`)
            );
            return;
          }

          if (status.trim() !== '200') {
            reject(
              new Error(
                `Unexpected HTTP status: ${status.trim()}`
              )
            );
            return;
          }

          resolve();
        });
      });

      const stat = await fs.stat(tempFile);

      if (!stat.isFile() || stat.size === 0) {
        throw new Error(
          'Downloaded file is empty or invalid.'
        );
      }

      const sha256 = await this.hashFile(tempFile);

      return {
        tempFile,
        size: stat.size,
        sha256
      };

    } catch (error) {
      await fs.rm(tempFile, { force: true });
      throw error;
    }
  }

  async fetchManifest() {
    const assetnote = this.getAssetnoteConfig();

    const destination = path.join(
      os.tmpdir(),
      `hexsheild-assetnote-manifest-${process.pid}.json`
    );

    let download;

    try {
      download = await this.downloadFile(
        assetnote.sources.httpArchive.manifestUrl,
        destination
      );

      const content = await fs.readFile(
        download.tempFile,
        'utf8'
      );

      return JSON.parse(content);

    } finally {
      if (download?.tempFile) {
        await fs.rm(download.tempFile, {
          force: true
        });
      }
    }
  }

  selectLatestHttpArchive(manifest) {
    const assetnote = this.getAssetnoteConfig();

    const pattern = new RegExp(
      assetnote.sources.httpArchive.filePattern
    );

    if (!manifest || !Array.isArray(manifest.data)) {
      throw new Error(
        'Invalid Assetnote manifest: data array is missing.'
      );
    }

    const candidates = manifest.data
      .filter(entry =>
        entry &&
        typeof entry.Filename === 'string' &&
        pattern.test(entry.Filename)
      )
      .map(entry => {
        const match = entry.Filename.match(pattern);

        return {
          filename: entry.Filename,
          version: match[1],
          date: Number(entry.Date),
          lineCount: Number(entry['Line Count']),
          fileSize: entry['File Size']
        };
      })
      .filter(entry =>
        Number.isFinite(entry.date) &&
        Number.isInteger(entry.lineCount) &&
        entry.lineCount > 0
      );

    const uniqueCandidates = [
      ...new Map(
        candidates.map(entry => [
          entry.filename,
          entry
        ])
      ).values()
    ];

    uniqueCandidates.sort((a, b) => b.date - a.date);

    if (uniqueCandidates.length === 0) {
      throw new Error(
        'No valid HTTP Archive subdomain wordlist found.'
      );
    }

    return uniqueCandidates[0];
  }

  async updateAssetnoteWordlists() {
    const config = this.getAssetnoteConfig();

    if (!config.enabled) {
      throw new Error(
        'Assetnote wordlist updates are disabled.'
      );
    }

    const outputFile = path.resolve(
      PROJECT_ROOT,
      config.output
    );

    const sourcesDirectory = path.resolve(
      PROJECT_ROOT,
      config.sourcesDirectory
    );

    const metadataFile = path.resolve(
      PROJECT_ROOT,
      config.metadata
    );

    const baseDirectory = path.dirname(outputFile);
    const id = `${process.pid}-${Date.now()}`;

    const stageDirectory = path.join(
      baseDirectory,
      `.assetnote-stage-${id}`
    );

    const stagedSources = path.join(
      stageDirectory,
      'sources'
    );

    const stagedOutput = path.join(
      stageDirectory,
      'assetnote-dns-wordlist.txt'
    );

    const stagedMetadata = path.join(
      stageDirectory,
      'metadata.json'
    );

    const backupDirectory = path.join(
      baseDirectory,
      `.assetnote-backup-${id}`
    );

    const backups = [];
    const installed = [];

    let committed = false;

    try {
      await fs.mkdir(stagedSources, {
        recursive: true
      });

      const manifest = await this.fetchManifest();

      const archive = this.selectLatestHttpArchive(manifest);

      const sourceDefinitions = [
        {
          key: '2mSubdomains',
          filename: '2m-subdomains.txt'
        },
        {
          key: 'bestDnsWordlist',
          filename: 'best-dns-wordlist.txt'
        },
        {
          key: 'httpArchive',
          filename: archive.filename,
          url:
            'https://wordlists-cdn.assetnote.io/data/automated/' +
            archive.filename
        }
      ];

      const sourceFiles = [];
      const sourceMetadata = {};

      for (const definition of sourceDefinitions) {
        const sourceConfig = config.sources[definition.key];

        if (!sourceConfig?.enabled) {
          throw new Error(
            `Required Assetnote source is disabled: ${definition.key}`
          );
        }

        const url = definition.url || sourceConfig.url;

        const destination = path.join(
          stagedSources,
          definition.filename
        );

        const download = await this.downloadFile(
          url,
          destination
        );

        try {
          const validation = await this.validateWordlist(
            download.tempFile
          );

          if (
            definition.key === 'httpArchive' &&
            validation.lineCount !== archive.lineCount
          ) {
            throw new Error(
              'HTTP Archive line count mismatch: ' +
              `expected ${archive.lineCount}, ` +
              `got ${validation.lineCount}`
            );
          }

          await fs.rename(
            download.tempFile,
            destination
          );

          sourceFiles.push(destination);

          sourceMetadata[definition.key] = {
            filename: definition.filename,
            url,
            sizeBytes: download.size,
            sha256: download.sha256,
            ...validation
          };

        } catch (error) {
          await fs.rm(download.tempFile, {
            force: true
          });

          throw error;
        }
      }

      const mergeResult = await this.mergeAssetnoteWordlists(
        sourceFiles,
        stagedOutput
      );

      const outputStat = await fs.stat(stagedOutput);
      const outputHash = await this.hashFile(stagedOutput);

      const metadata = {
        schemaVersion: 1,
        provider: 'Assetnote',
        generatedAt: new Date().toISOString(),

        updatePolicy: config.updatePolicy,

        httpArchive: {
          filename: archive.filename,
          version: archive.version,
          publishedAt: new Date(
            archive.date * 1000
          ).toISOString(),
          manifestLineCount: archive.lineCount,
          manifestFileSize: archive.fileSize
        },

        sources: sourceMetadata,

        merged: {
          filename: path.basename(outputFile),
          sizeBytes: outputStat.size,
          sha256: outputHash,
          totalLines: mergeResult.totalLines,
          emptyLines: mergeResult.emptyLines,
          uniqueLines: mergeResult.uniqueLines,
          duplicates: mergeResult.duplicates
        }
      };

      await fs.writeFile(
        stagedMetadata,
        `${JSON.stringify(metadata, null, 2)}\n`,
        { flag: 'wx' }
      );

      const targets = [
        {
          staged: stagedSources,
          target: sourcesDirectory,
          name: 'sources'
        },
        {
          staged: stagedOutput,
          target: outputFile,
          name: 'output'
        },
        {
          staged: stagedMetadata,
          target: metadataFile,
          name: 'metadata'
        }
      ];

      await fs.mkdir(backupDirectory, {
        recursive: true
      });

      // Back up all existing targets before publication.
      for (const item of targets) {
        const backupPath = path.join(
          backupDirectory,
          item.name
        );

        try {
          await fs.rename(item.target, backupPath);

          backups.push({
            backup: backupPath,
            target: item.target
          });

        } catch (error) {
          if (error.code !== 'ENOENT') {
            throw error;
          }
        }
      }

      // Publish staged files.
      for (const item of targets) {
        await fs.mkdir(path.dirname(item.target), {
          recursive: true
        });

        await fs.rename(
          item.staged,
          item.target
        );

        installed.push(item.target);
      }

      // All targets are installed. Publication is committed.
      committed = true;

      // Backup cleanup must not trigger a rollback after commit.
      try {
        await fs.rm(backupDirectory, {
          recursive: true,
          force: true
        });
      } catch {
        // Preserve the successful update if backup cleanup fails.
      }

      return {
        success: true,
        archiveVersion: archive.version,
        sources: sourceFiles.length,

        merge: {
          ...mergeResult,
          outputFile
        },

        outputFile,
        metadataFile
      };

    } catch (error) {
      if (!committed) {
        const rollbackErrors = [];

        // Remove newly installed targets.
        for (const target of installed.reverse()) {
          try {
            await fs.rm(target, {
              recursive: true,
              force: true
            });
          } catch (rollbackError) {
            rollbackErrors.push(rollbackError);
          }
        }

        // Restore previous targets.
        for (const item of backups.reverse()) {
          try {
            await fs.mkdir(path.dirname(item.target), {
              recursive: true
            });

            await fs.rename(
              item.backup,
              item.target
            );
          } catch (rollbackError) {
            rollbackErrors.push(rollbackError);
          }
        }

        if (rollbackErrors.length > 0) {
          throw new AggregateError(
            [error, ...rollbackErrors],
            'Assetnote update failed and rollback was incomplete.'
          );
        }
      }

      throw error;

    } finally {
      await fs.rm(stageDirectory, {
        recursive: true,
        force: true
      });
    }
  }
}

module.exports = DnsWordlistManager;
