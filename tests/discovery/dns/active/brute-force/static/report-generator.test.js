
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const ReportGenerator = require(
  '../../../../../../src/discovery/dns/active/brute-force/static/report-generator'
);

test('ReportGenerator creates clean JSON and TXT reports', async t => {
  const root = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-report-test-')
  );

  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const reportJsonPath = path.join(root, 'report.json');
  const reportTextPath = path.join(root, 'report.txt');

  const generator = new ReportGenerator();

  const result = await generator.generate({
    domain: 'example.com',
    runId: 'test-run',
    startedAt: '2026-11-14T10:00:00.000Z',
    completedAt: '2026-11-14T10:01:00.000Z',
    overallStatus: 'success',

    stages: {
      crunch: {
        status: 'success',
        totalChunks: 2,
        completedChunks: 2,
        totalResolved: 3
      }
    },

    resultSummary: {
      totalUnique: 3,
      sourceStats: {
        crunch: {
          status: 'success',
          count: 3
        }
      }
    },

    warnings: [],
    errors: [],
    reportJsonPath,
    reportTextPath
  });

  assert.equal(result.status, 'success');

  const json = await fs.readFile(reportJsonPath, 'utf8');
  const text = await fs.readFile(reportTextPath, 'utf8');

  const report = JSON.parse(json);

  assert.equal(report.domain, 'example.com');
  assert.equal(report.resultSummary.totalUnique, 3);

  for (const content of [json, text]) {
    assert.doesNotMatch(content, /wildcardOutputPath/i);
    assert.doesNotMatch(content, /wildcard-ips\.txt/i);
  }
});

test('ReportGenerator includes separate Static and Dynamic result summaries', async t => {
  const root = await fs.mkdtemp(
    path.join(os.tmpdir(), 'hexsheild-dynamic-report-test-')
  );

  t.after(() => fs.rm(root, { recursive: true, force: true }));

  const reportJsonPath = path.join(root, 'report.json');
  const reportTextPath = path.join(root, 'report.txt');

  const generator = new ReportGenerator();

  await generator.generate({
    domain: 'example.com',
    runId: 'dynamic-test-run',
    overallStatus: 'success',

    stages: {
      dynamic: {
        status: 'success'
      }
    },

    resultSummary: {
      staticTotalUnique: 120,
      totalUnique: 145,
      dynamic: {
        dynamicCount: 40,
        newCount: 25,
        finalCount: 145
      },
      sourceStats: {}
    },

    warnings: [],
    errors: [],
    reportJsonPath,
    reportTextPath
  });

  const json = await fs.readFile(reportJsonPath, 'utf8');
  const text = await fs.readFile(reportTextPath, 'utf8');

  const report = JSON.parse(json);

  assert.equal(report.resultSummary.staticTotalUnique, 120);
  assert.equal(report.resultSummary.totalUnique, 145);
  assert.equal(report.resultSummary.dynamic.dynamicCount, 40);
  assert.equal(report.resultSummary.dynamic.newCount, 25);
  assert.equal(report.resultSummary.dynamic.finalCount, 145);

  assert.match(text, /Static Unique Results: 120/);
  assert.match(text, /Dynamic Resolved: 40/);
  assert.match(text, /New Subdomains: 25/);
  assert.match(text, /Final Unique Results: 145/);
});

test('ReportGenerator prints passive discovered and resolved counts independently', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'hexsheild-passive-report-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const reportJsonPath = path.join(root, 'report.json');
  const reportTextPath = path.join(root, 'report.txt');

  await new ReportGenerator().generate({
    domain: 'example.com',
    runId: 'passive-count-test',
    overallStatus: 'success',
    stages: {},
    resultSummary: {
      totalUnique: 71,
      sourceStats: {
        Subfinder: { status: 'success', executionStatus: 'success', discoveredCount: 181, resolvedCount: 71, unresolvedCount: 110, count: 71 },
        Findomain: { status: 'no_results', executionStatus: 'success', discoveredCount: 0, resolvedCount: 0, unresolvedCount: 0, count: 0 }
      }
    },
    reportJsonPath,
    reportTextPath
  });

  const text = await fs.readFile(reportTextPath, 'utf8');
  assert.match(text, /Subfinder: success \(discovered: 181, resolved: 71, unresolved: 110\) \[execution: success\]/);
  assert.match(text, /Findomain: no_results \(discovered: 0, resolved: 0, unresolved: 0\) \[execution: success\]/);
});
