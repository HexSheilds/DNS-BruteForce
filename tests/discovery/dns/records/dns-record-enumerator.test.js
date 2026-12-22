'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const DnsRecordEnumerator = require('../../../../src/discovery/dns/records/dns-record-enumerator');

function makeResolver() {
  return {
    async resolve4(host) {
      if (host === 'missing.example.com') {
        const error = new Error('not found');
        error.code = 'ENOTFOUND';
        throw error;
      }
      return ['192.0.2.10'];
    },
    async resolve6() { const error = new Error('no data'); error.code = 'ENODATA'; throw error; },
    async resolveCname(host) { if (host === 'alias.example.com') return ['target.example.com']; const error = new Error('no data'); error.code = 'ENODATA'; throw error; },
    async resolveNs() { return ['ns1.example.com']; },
    async resolveMx() { return [{ exchange: 'mail.example.com', priority: 10 }]; },
    async resolveTxt() { return [['v=spf1 -all']]; },
    async resolveSoa() { return { nsname: 'ns1.example.com' }; },
    async resolveCaa() { const error = new Error('no data'); error.code = 'ENODATA'; throw error; },
    async resolveSrv() { const error = new Error('no data'); error.code = 'ENODATA'; throw error; },
    async resolve(host, type) {
      if (type === 'PTR') return ['ptr.example.com'];
      const error = new Error('no data'); error.code = 'ENODATA'; throw error;
    }
  };
}

test('enumerates supported DNS records, PTR, and CNAME chain with injected resolver', async () => {
  const enumerator = new DnsRecordEnumerator({ resolverFactory: makeResolver, concurrency: 2 });
  const result = await enumerator.enumerate(['alias.example.com', 'alias.example.com']);
  assert.equal(result.hostnameCount, 1);
  const host = result.results[0];
  assert.equal(host.status, 'resolved');
  assert.deepEqual(host.records.A.value, ['192.0.2.10']);
  assert.deepEqual(host.records.PTR.value, ['ptr.example.com']);
  assert.equal(host.cnameChain.length, 1);
  assert.equal(host.cnameChain[0].source, 'alias.example.com');
  assert.equal(host.cnameChain[0].target, 'target.example.com');
  assert.equal(host.cnameChain[0].targetStatus, 'resolved');
  assert.equal(host.cnameAnalysis.terminalTarget, 'target.example.com');
  assert.equal(host.cnameAnalysis.termination, 'no_cname');
  assert.equal(result.schemaVersion, 2);
});


test('writes only resolved hostnames to the DNS TXT file', async t => {
  const fs = require('node:fs/promises');
  const os = require('node:os');
  const path = require('node:path');

  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'dns-record-txt-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const jsonPath = path.join(root, 'dns-records.json');
  const enumerator = new DnsRecordEnumerator({ resolverFactory: makeResolver });

  const report = await enumerator.enumerate(
    ['alias.example.com', 'missing.example.com'],
    jsonPath
  );

  const txtPath = path.join(root, 'dns-records.txt');
  const text = await fs.readFile(txtPath, 'utf8');

  assert.equal(report.hostnameCount, 2);
  assert.equal(text.trim(), 'alias.example.com');
  assert.ok(!text.includes('missing.example.com'));

  const json = JSON.parse(await fs.readFile(jsonPath, 'utf8'));
  assert.equal(json.hostnameCount, 2);
  assert.equal(json.results[0].hostname, 'alias.example.com');
  assert.equal(json.results[0].status, 'resolved');
});

test('classifies a hostname with only negative DNS answers as NXDOMAIN', async () => {
  const resolverFactory = () => new Proxy({}, { get: () => async () => { const error = new Error('not found'); error.code = 'ENOTFOUND'; throw error; } });
  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const result = await enumerator.enumerate(['missing.example.com']);
  assert.equal(result.results[0].status, 'nxdomain');
});

test('rejects invalid, duplicate and out-of-scope hostnames', async () => {
  const enumerator = new DnsRecordEnumerator({
    resolverFactory: makeResolver,
    concurrency: 2
  });

  const result = await enumerator.enumerate(
    [
      'www.example.com',
      'WWW.EXAMPLE.COM',
      'bad name.example.com',
      'panel-#environment.example.com',
      'outside.other.com',
      '# comment'
    ],
    undefined,
    { domain: 'example.com' }
  );

  assert.equal(result.inputCount, 6);
  assert.equal(result.uniqueInputCount, 1);
  assert.equal(result.hostnameCount, 1);
  assert.equal(result.rejectedCount, 4);
  assert.equal(result.results[0].hostname, 'www.example.com');
});


// REGRESSION TESTS: CNAME AND PTR

function dnsError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function makeChainResolver(
  cnameMap = {},
  addressMap = {},
  ptrMap = {},
  cnameErrors = {},
  addressErrors = {}
) {
  return {
    async resolve4(host) {
      if (Object.prototype.hasOwnProperty.call(addressErrors, host)) {
        throw dnsError(addressErrors[host]);
      }
      if (Object.prototype.hasOwnProperty.call(addressMap, host)) {
        return addressMap[host];
      }
      throw dnsError('ENODATA');
    },
    async resolve6() {
      throw dnsError('ENODATA');
    },
    async resolveCname(host) {
      if (cnameErrors[host]) throw dnsError(cnameErrors[host]);
      if (Object.prototype.hasOwnProperty.call(cnameMap, host)) {
        return cnameMap[host];
      }
      throw dnsError('ENODATA');
    },
    async resolveNs() { throw dnsError('ENODATA'); },
    async resolveMx() { throw dnsError('ENODATA'); },
    async resolveTxt() { throw dnsError('ENODATA'); },
    async resolveSoa() { throw dnsError('ENODATA'); },
    async resolveCaa() { throw dnsError('ENODATA'); },
    async resolveSrv() { throw dnsError('ENODATA'); },
    async resolve(host, type) {
      if (type === 'PTR' && Object.prototype.hasOwnProperty.call(ptrMap, host)) {
        return ptrMap[host];
      }
      throw dnsError('ENODATA');
    }
  };
}

test('follows multi-hop CNAME chains including external targets and inspects terminal addresses', async () => {
  const resolverFactory = () => makeChainResolver(
    {
      'alias.example.com': ['edge.external.net'],
      'edge.external.net': ['final.external.net']
    },
    {
      'edge.external.net': ['192.0.2.20'],
      'final.external.net': ['192.0.2.30']
    }
  );

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(
    ['alias.example.com'],
    undefined,
    { domain: 'example.com' }
  );

  const host = report.results[0];
  assert.equal(host.cnameChain.length, 2);
  assert.equal(host.cnameChain[0].target, 'edge.external.net');
  assert.equal(host.cnameChain[0].targetRecords.A.value[0], '192.0.2.20');
  assert.equal(host.cnameChain[1].target, 'final.external.net');
  assert.equal(host.cnameChain[1].targetRecords.A.value[0], '192.0.2.30');
  assert.equal(host.cnameAnalysis.terminalTarget, 'final.external.net');
  assert.equal(host.cnameAnalysis.termination, 'no_cname');
});

test('detects CNAME loops without adding the repeated target as another link', async () => {
  const resolverFactory = () => makeChainResolver({
    'alias.example.com': ['edge.external.net'],
    'edge.external.net': ['alias.example.com']
  });

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const host = report.results[0];

  assert.equal(host.cnameChain.length, 1);
  assert.equal(host.cnameAnalysis.termination, 'loop');
  assert.equal(host.cnameAnalysis.loopDetected, true);
  assert.equal(host.cnameAnalysis.terminalTarget, 'alias.example.com');
});

test('reports max CNAME depth when another link remains beyond the configured limit', async () => {
  const resolverFactory = () => makeChainResolver({
    'a.example.com': ['b.external.net'],
    'b.external.net': ['c.external.net'],
    'c.external.net': ['d.external.net']
  });

  const enumerator = new DnsRecordEnumerator({
    resolverFactory,
    maxCnameDepth: 1
  });

  const report = await enumerator.enumerate(['a.example.com']);
  const host = report.results[0];

  assert.equal(host.cnameChain.length, 1);
  assert.equal(host.cnameAnalysis.termination, 'max_depth');
  assert.equal(host.cnameAnalysis.maxDepthReached, true);
  assert.equal(host.cnameAnalysis.terminalTarget, 'b.external.net');
});

test('detects a CNAME target that returns NXDOMAIN', async () => {
  const resolverFactory = () => makeChainResolver(
    { 'alias.example.com': ['deleted.external.net'] },
    {},
    {},
    { 'deleted.external.net': 'ENOTFOUND' }
  );

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const analysis = report.results[0].cnameAnalysis;

  assert.equal(analysis.termination, 'target_nxdomain');
  assert.equal(analysis.targetMissing, true);
  assert.equal(analysis.terminalTarget, 'deleted.external.net');
  assert.equal(report.results[0].cnameChain.length, 1);
});

test('does not confuse missing A and AAAA records with NXDOMAIN', async () => {
  const resolverFactory = () => makeChainResolver({
    'alias.example.com': ['service.external.net']
  });

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const host = report.results[0];

  assert.equal(host.cnameAnalysis.termination, 'no_cname');
  assert.equal(host.cnameAnalysis.terminalStatus, 'no_record');
  assert.equal(host.cnameAnalysis.targetMissing, false);
  assert.equal(host.cnameChain[0].targetStatus, 'no_record');
});

test('detects NXDOMAIN from terminal address lookup even when CNAME lookup returns no_record', async () => {
  const resolverFactory = () => makeChainResolver(
    { 'alias.example.com': ['deleted.external.net'] },
    {},
    {},
    {},
    { 'deleted.external.net': 'ENOTFOUND' }
  );

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const analysis = report.results[0].cnameAnalysis;

  assert.equal(analysis.termination, 'target_nxdomain');
  assert.equal(analysis.terminalStatus, 'nxdomain');
  assert.equal(analysis.targetMissing, true);
});

test('preserves terminal CNAME query error details', async () => {
  const resolverFactory = () => makeChainResolver(
    { 'alias.example.com': ['edge.external.net'] },
    {},
    {},
    { 'edge.external.net': 'ESERVFAIL' }
  );

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const host = report.results[0];

  assert.equal(host.cnameAnalysis.termination, 'query_error');
  assert.equal(host.cnameAnalysis.hasQueryError, true);
  assert.equal(host.cnameAnalysis.terminationError.code, 'ESERVFAIL');
  assert.equal(host.cnameChain.length, 1);
  assert.equal(host.cnameChain[0].targetCnameStatus, 'servfail');
  assert.equal(host.cnameChain[0].targetCnameError.code, 'ESERVFAIL');
});

test('flags multiple CNAME targets instead of silently choosing one', async () => {
  const resolverFactory = () => makeChainResolver({
    'alias.example.com': [
      'one.external.net',
      'two.external.net'
    ]
  });

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const host = report.results[0];

  assert.equal(host.cnameAnalysis.termination, 'multiple_targets');
  assert.equal(host.cnameAnalysis.multipleTargets, true);
  assert.deepEqual(host.cnameChain[0].targets, [
    'one.external.net',
    'two.external.net'
  ]);
  assert.equal(host.cnameChain[0].target, null);
});

test('preserves PTR results separately for each IPv4 address', async () => {
  const resolverFactory = () => makeChainResolver(
    {},
    { 'host.example.com': ['192.0.2.10', '192.0.2.11'] },
    {
      '192.0.2.10': ['one.example.net'],
      '192.0.2.11': ['two.example.net']
    }
  );

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['host.example.com']);
  const ptr = report.results[0].records.PTR;

  assert.equal(ptr.status, 'success');
  assert.deepEqual(ptr.addresses, [
    {
      address: '192.0.2.10',
      result: { status: 'success', value: ['one.example.net'] }
    },
    {
      address: '192.0.2.11',
      result: { status: 'success', value: ['two.example.net'] }
    }
  ]);
  assert.deepEqual(ptr.value, ['one.example.net', 'two.example.net']);
});

test('classifies DNS timeouts distinctly from NXDOMAIN', async () => {
  const resolverFactory = () => new Proxy({}, {
    get: () => async () => { throw dnsError('ETIMEDOUT'); }
  });

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['slow.example.com']);
  const host = report.results[0];

  assert.equal(host.status, 'timeout');
  assert.equal(host.records.A.status, 'timeout');
  assert.equal(host.records.CNAME.status, 'timeout');
  assert.equal(host.cnameAnalysis.termination, 'query_error');
});

test('records CNAME query errors as inconclusive chain termination', async () => {
  const resolverFactory = () => makeChainResolver(
    { 'alias.example.com': ['edge.external.net'] },
    {},
    {},
    { 'edge.external.net': 'ESERVFAIL' }
  );

  const enumerator = new DnsRecordEnumerator({ resolverFactory });
  const report = await enumerator.enumerate(['alias.example.com']);
  const host = report.results[0];

  assert.equal(host.cnameChain.length, 1);
  assert.equal(host.cnameAnalysis.termination, 'query_error');
  assert.equal(host.cnameChain[0].targetStatus, 'no_record');
});
