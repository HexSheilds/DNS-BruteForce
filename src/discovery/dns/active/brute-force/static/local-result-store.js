'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

const DEFAULT_PATH = path.resolve(__dirname, '../../../../../../data/dns-subdomains.json');
let writeQueue = Promise.resolve();

class LocalResultStore {
  constructor(filePath = DEFAULT_PATH) { this.filePath = filePath; }

  async read() {
    try {
      const value = JSON.parse(await fs.readFile(this.filePath, 'utf8'));
      return { schemaVersion: 1, entries: Array.isArray(value.entries) ? value.entries : [] };
    } catch (error) {
      if (error.code === 'ENOENT') return { schemaVersion: 1, entries: [] };
      throw new Error(`Could not read local DNS result index: ${error.message}`);
    }
  }

  async getKnownSubdomains(domain) {
    const data = await this.read();
    const normalizedDomain = String(domain).toLowerCase();
    return new Set(data.entries.filter(item => item.domain === normalizedDomain).map(item => item.hostname));
  }

  async saveRun({ domain, runId, candidates = [] }) {
    const operation = writeQueue.then(async () => {
      const data = await this.read();
      const map = new Map(data.entries.map(item => [`${item.domain}|${item.hostname}`, item]));
      const now = new Date().toISOString();
      for (const candidate of candidates) {
        const hostname = String(candidate.hostname || '').trim().toLowerCase().replace(/\.$/, '');
        if (!hostname) continue;
        const key = `${String(domain).toLowerCase()}|${hostname}`;
        const current = map.get(key);
        const sources = [...new Set([...(current?.sources || []), ...(candidate.sources || [])])].sort();
        const runs = [...new Set([...(current?.runs || []), runId])];
        map.set(key, {
          domain: String(domain).toLowerCase(),
          hostname,
          firstSeen: current?.firstSeen || now,
          lastSeen: now,
          dns: candidate.dns || current?.dns || { status: 'unknown' },
          sources,
          runs
        });
      }
      const next = { schemaVersion: 1, updatedAt: now, entries: [...map.values()].sort((a, b) => a.domain.localeCompare(b.domain) || a.hostname.localeCompare(b.hostname)) };
      await fs.mkdir(path.dirname(this.filePath), { recursive: true });
      const temp = `${this.filePath}.${process.pid}.tmp`;
      await fs.writeFile(temp, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
      await fs.rename(temp, this.filePath);
      return next.entries.length;
    });
    writeQueue = operation.catch(() => {});
    return operation;
  }
}

module.exports = LocalResultStore;
