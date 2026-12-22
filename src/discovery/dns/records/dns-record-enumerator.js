'use strict';

const {
  normalize: normalizeHostname,
  isValidHostname,
  isInDomain
} = require('../hostname-validator');

const dns = require('node:dns').promises;
const fs = require('node:fs/promises');
const path = require('node:path');

const RECORD_TYPES = [
  'A', 'AAAA', 'CNAME', 'NS', 'MX',
  'TXT', 'SOA', 'CAA', 'SRV', 'HTTPS', 'SVCB'
];

const METHODS = {
  A: 'resolve4',
  AAAA: 'resolve6',
  CNAME: 'resolveCname',
  NS: 'resolveNs',
  MX: 'resolveMx',
  TXT: 'resolveTxt',
  SOA: 'resolveSoa',
  CAA: 'resolveCaa',
  SRV: 'resolveSrv',
  PTR: 'resolvePtr'
};

const UNSUPPORTED_TYPES = new Set(['HTTPS', 'SVCB']);
const CORE_TYPES = RECORD_TYPES.filter(
  type => !UNSUPPORTED_TYPES.has(type)
);

function classifyError(error = {}) {
  const code = String(error.code || '').toUpperCase();

  if (code === 'ENODATA') return 'no_record';
  if (code === 'ENOTFOUND') return 'nxdomain';
  if (code === 'ETIMEOUT' || code === 'ETIMEDOUT') return 'timeout';
  if (code === 'ESERVFAIL') return 'servfail';
  if (code === 'ECONNREFUSED' || code === 'EREFUSED') return 'refused';
  if (code === 'EFORMERR') return 'format_error';
  if (code === 'ENOTIMP') return 'not_implemented';

  return 'resolution_error';
}

function normalizeTarget(value) {
  return String(value || '').trim().toLowerCase().replace(/\.+$/, '');
}

function summarizeAddressStatus(records) {
  const statuses = [records.A?.status, records.AAAA?.status];

  if (statuses.includes('success')) return 'resolved';
  if (statuses.includes('timeout')) return 'timeout';
  if (statuses.includes('servfail')) return 'servfail';
  if (statuses.includes('refused')) return 'refused';
  if (statuses.includes('resolution_error')) return 'resolution_error';
  if (statuses.includes('nxdomain')) return 'nxdomain';
  if (statuses.every(status => status === 'no_record')) return 'no_record';

  return 'inconclusive';
}

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;

  const workers = Array.from(
    { length: Math.min(Math.max(1, limit), items.length) },
    async () => {
      while (true) {
        const index = next++;
        if (index >= items.length) return;
        results[index] = await worker(items[index]);
      }
    }
  );

  await Promise.all(workers);
  return results;
}


function renderTextReport(report) {
  return (report.results || [])
    .filter(item => item.status === 'resolved')
    .map(item => item.hostname)
    .join('\n') + '\n';
}

class DnsRecordEnumerator {
  constructor(options = {}) {
    this.resolverFactory = options.resolverFactory || (() =>
      new dns.Resolver({
        timeout: options.timeoutMs ?? 2500,
        tries: options.tries ?? 1
      })
    );

    this.concurrency = options.concurrency ?? 10;
    this.maxCnameDepth = options.maxCnameDepth ?? 8;
  }

  async query(resolver, hostname, type) {
    if (UNSUPPORTED_TYPES.has(type)) {
      return {
        status: 'unsupported',
        value: [],
        reason: 'Unsupported by configured Node.js DNS Resolver API'
      };
    }

    try {
      const method = METHODS[type];
      let value;

      if (method && typeof resolver[method] === 'function') {
        value = await resolver[method](hostname);
      } else if (type === 'PTR' && typeof resolver.resolve === 'function') {
        value = await resolver.resolve(hostname, 'PTR');
      } else {
        return {
          status: 'unsupported',
          value: [],
          reason: `Resolver method unavailable: ${method || type}`
        };
      }

      return {
        status: 'success',
        value: Array.isArray(value) ? value : [value]
      };
    } catch (error) {
      return {
        status: classifyError(error),
        value: [],
        error: {
          code: error.code || null,
          message: error.message || String(error)
        }
      };
    }
  }

  async enumeratePtr(resolver, addresses) {
    const uniqueAddresses = [...new Set(addresses)];
    const results = await Promise.all(
      uniqueAddresses.map(async address => ({
        address,
        result: await this.query(resolver, address, 'PTR')
      }))
    );

    const values = [
      ...new Set(
        results.flatMap(item =>
          item.result.status === 'success' ? item.result.value : []
        )
      )
    ];

    const statuses = results.map(item => item.result.status);
    let status = 'no_record';

    if (values.length) status = 'success';
    else if (statuses.includes('timeout')) status = 'timeout';
    else if (statuses.includes('servfail')) status = 'servfail';
    else if (statuses.includes('refused')) status = 'refused';
    else if (statuses.includes('resolution_error')) status = 'resolution_error';
    else if (statuses.includes('nxdomain')) status = 'nxdomain';

    return {
      status,
      value: values,
      addresses: results
    };
  }

  async inspectCnameChain(resolver, hostname, initialResult) {
    const chain = [];
    const seen = new Set([normalizeTarget(hostname)]);
    let current = normalizeTarget(hostname);
    let currentCnameResult = initialResult;

    let termination = 'no_cname';
    let terminalTarget = null;
    let terminalStatus = null;
    let terminalCnameStatus = null;
    let terminationError = null;

    const finishFromCnameResult = (result, isInitial = false) => {
      terminalCnameStatus = result.status;

      if (result.status === 'no_record') {
        termination = 'no_cname';
      } else if (result.status === 'nxdomain') {
        termination = isInitial ? 'nxdomain' : 'target_nxdomain';
      } else if (result.status !== 'success') {
        termination = 'query_error';
        terminationError = result.error || {
          status: result.status
        };
      }
    };

    for (let depth = 0; depth < this.maxCnameDepth; depth++) {
      if (!currentCnameResult || currentCnameResult.status !== 'success') {
        finishFromCnameResult(currentCnameResult || {
          status: 'resolution_error'
        }, depth === 0);
        break;
      }

      const targets = (currentCnameResult.value || [])
        .map(value => String(value || '').trim())
        .filter(Boolean);

      if (targets.length === 0) {
        termination = 'no_cname';
        terminalCnameStatus = 'no_record';
        break;
      }

      if (targets.length !== 1) {
        termination = 'multiple_targets';
        terminalCnameStatus = 'success';

        chain.push({
          depth: depth + 1,
          source: current,
          targets: targets.map(normalizeTarget),
          target: null,
          targetStatus: 'ambiguous',
          targetRecords: null,
          targetCnameStatus: 'not_checked'
        });

        break;
      }

      const rawTarget = targets[0];
      const target = normalizeTarget(rawTarget);

      if (!target || !isValidHostname(target)) {
        termination = 'invalid_target';
        terminalCnameStatus = 'success';

        chain.push({
          depth: depth + 1,
          source: current,
          rawTarget,
          target,
          targetStatus: 'invalid',
          targetRecords: null,
          targetCnameStatus: 'not_checked'
        });

        break;
      }

      if (seen.has(target)) {
        termination = 'loop';
        terminalTarget = target;
        terminalCnameStatus = 'success';
        break;
      }

      seen.add(target);
      terminalTarget = target;

      const [a, aaaa, targetCnameResult] = await Promise.all([
        this.query(resolver, target, 'A'),
        this.query(resolver, target, 'AAAA'),
        this.query(resolver, target, 'CNAME')
      ]);

      const targetRecords = { A: a, AAAA: aaaa };
      const targetStatus = summarizeAddressStatus(targetRecords);

      chain.push({
        depth: depth + 1,
        source: current,
        target,
        targetRecords,
        targetStatus,
        targetCnameStatus: targetCnameResult.status,
        targetCnameError: targetCnameResult.error || null
      });

      terminalStatus = targetStatus;
      terminalCnameStatus = targetCnameResult.status;

      current = target;
      currentCnameResult = targetCnameResult;

      if (targetCnameResult.status === 'success') {
        const nextTargets = targetCnameResult.value || [];

        if (nextTargets.length > 0) {
          if (depth + 1 >= this.maxCnameDepth) {
            termination = 'max_depth';
            break;
          }

          continue;
        }

        termination = 'no_cname';
        break;
      }

      if (targetCnameResult.status === 'nxdomain') {
        termination = 'target_nxdomain';
        break;
      }

      if (targetCnameResult.status === 'no_record') {
        termination = targetStatus === 'nxdomain'
          ? 'target_nxdomain'
          : 'no_cname';
        break;
      }

      termination = 'query_error';
      terminationError = targetCnameResult.error || {
        status: targetCnameResult.status
      };
      break;
    }

    return {
      chain,
      analysis: {
        terminalTarget,
        depth: chain.length,
        termination,
        terminalStatus,
        terminalCnameStatus,
        terminationError,
        loopDetected: termination === 'loop',
        maxDepthReached: termination === 'max_depth',
        multipleTargets: termination === 'multiple_targets',
        targetMissing: termination === 'target_nxdomain',
        hasQueryError: termination === 'query_error'
      }
    };
  }

  async enumerateOne(hostname) {
    const resolver = this.resolverFactory();
    const records = {};

    const queries = await Promise.all(
      RECORD_TYPES.map(async type => [
        type,
        await this.query(resolver, hostname, type)
      ])
    );

    for (const [type, result] of queries) {
      records[type] = result;
    }

    const addresses = [
      ...(records.A.value || []),
      ...(records.AAAA.value || [])
    ].filter(value => typeof value === 'string');

    records.PTR = addresses.length
      ? await this.enumeratePtr(resolver, addresses)
      : {
          status: 'not_applicable',
          value: [],
          addresses: []
        };

    const cname = await this.inspectCnameChain(
      resolver,
      hostname,
      records.CNAME
    );

    const status = summarizeAddressStatus(records);

    return {
      hostname,
      status,
      records,
      cnameChain: cname.chain,
      cnameAnalysis: cname.analysis
    };
  }

  async enumerate(hostnames, outputPath, options = {}) {
    const input = Array.isArray(hostnames) ? hostnames : [];
    const domain = options.domain ? normalizeHostname(options.domain) : null;

    if (domain && !isValidHostname(domain)) {
      throw new Error(`Invalid DNS enumeration domain: ${options.domain}`);
    }

    const accepted = [];
    const rejected = [];
    const seen = new Set();

    for (const raw of input) {
      const hostname = normalizeHostname(raw);

      if (
        !isValidHostname(hostname) ||
        (domain && !isInDomain(hostname, domain))
      ) {
        rejected.push(String(raw ?? ''));
        continue;
      }

      if (!seen.has(hostname)) {
        seen.add(hostname);
        accepted.push(hostname);
      }
    }

    const report = await this.enumerateValidated(accepted, outputPath);

    report.inputCount = input.length;
    report.uniqueInputCount = accepted.length;
    report.rejectedCount = rejected.length;
    report.rejectedSamples = rejected.slice(0, 100);

    if (outputPath) {
      await fs.writeFile(
        outputPath,
        `${JSON.stringify(report, null, 2)}\n`,
        'utf8'
      );

      const textOutputPath = path.join(
        path.dirname(outputPath),
        'dns-records.txt'
      );

      await fs.writeFile(
        textOutputPath,
        renderTextReport(report),
        'utf8'
      );
    }

    return report;
  }

  async enumerateValidated(hostnames, outputPath) {
    const unique = [
      ...new Set(
        hostnames
          .map(value => normalizeTarget(value))
          .filter(Boolean)
      )
    ].sort();

    const startedAt = new Date().toISOString();

    const results = await mapLimit(
      unique,
      this.concurrency,
      hostname => this.enumerateOne(hostname)
    );

    const report = {
      schemaVersion: 2,
      generatedAt: new Date().toISOString(),
      startedAt,
      hostnameCount: results.length,
      recordTypes: [...RECORD_TYPES, 'PTR'],
      results
    };

    if (outputPath) {
      await fs.mkdir(path.dirname(outputPath), {
        recursive: true
      });

      await fs.writeFile(
        outputPath,
        `${JSON.stringify(report, null, 2)}\n`,
        'utf8'
      );
    }

    return report;
  }
}

module.exports = DnsRecordEnumerator;
