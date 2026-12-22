'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

const { runProcess } = require('../../../../../utils/process-runner');

class PassiveDiscoveryManager {
  constructor(options = {}) {
    this.timeoutMs = options.timeoutMs || {};
  }

  async run({
    domain,
    config,
    outputPath,
    logsDir,
    sourceOutputPaths = {},
    signal,
    onToolEvent = () => {}
  }) {
    const tools = config.passiveDiscovery.tools;
    const definitions = [
      { name: 'subfinder', command: 'subfinder', args: ['-d', domain, '-silent'], outputFile: 'subfinder.txt' },
      { name: 'amass', command: 'amass', args: ['enum', '-passive', '-d', domain], outputFile: 'amass.txt' },
      { name: 'findomain', command: 'findomain', args: ['-t', domain, '-q'], outputFile: 'findomain.txt' }
    ];
    const enabled = definitions.filter(item => tools[item.name]?.enabled);

    await fs.mkdir(logsDir, { recursive: true });
    await fs.mkdir(path.dirname(outputPath), { recursive: true });

    if (enabled.length === 0) {
      await fs.writeFile(outputPath, '', 'utf8');
      return { status: 'no_results', discoveredCount: 0, successfulTools: [], failedTools: [], toolResults: {} };
    }

    const discovered = new Set();
    const successfulTools = [];
    const failedTools = [];
    const toolResults = {};

    // Providers intentionally run one at a time.
    for (const tool of enabled) {
      const timeoutMs = this.timeoutMs[tool.name] || tools[tool.name].timeoutMs || 180000;
      onToolEvent({ event: 'toolStarted', tool: tool.name, timeoutMs });

      const execution = await runProcess(tool.command, tool.args, {
        timeoutMs,
        killGraceMs: 1500,
        maxOutputBytes: 20 * 1024 * 1024,
        signal
      });

      const toolDiscovered = new Set();
      if (execution.status === 'success') {
        for (const line of (execution.stdout || '').split(/\r?\n/)) {
          const fqdn = line.trim().toLowerCase().replace(/\.$/, '');
          const labels = fqdn.split('.');
          const valid = labels.length >= 2 && labels.every(label =>
            label.length > 0 && label.length <= 63 &&
            /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
          );
          if (valid && fqdn.length <= 253) toolDiscovered.add(fqdn);
        }
      }

      for (const name of toolDiscovered) discovered.add(name);

      const status = execution.status === 'success'
        ? (toolDiscovered.size > 0 ? 'success' : 'no_results')
        : execution.status;
      const toolOutputPath = sourceOutputPaths[tool.name] || path.join(path.dirname(outputPath), tool.outputFile);
      await fs.mkdir(path.dirname(toolOutputPath), { recursive: true });
      const output = [...toolDiscovered].sort();
      await fs.writeFile(toolOutputPath, output.length ? `${output.join('\n')}\n` : '', 'utf8');

      await fs.writeFile(
        path.join(logsDir, `${tool.name}.log`),
        [
          `Tool: ${tool.name}`,
          `Status: ${status}`,
          `Execution Status: ${execution.status}`,
          `Discovered Count: ${toolDiscovered.size}`,
          `Exit Code: ${execution.exitCode}`,
          '', 'STDOUT:', execution.stdout || '', '', 'STDERR:', execution.stderr || ''
        ].join('\n'),
        'utf8'
      );

      const toolResult = {
        status,
        executionStatus: execution.status,
        discoveredCount: toolDiscovered.size,
        exitCode: execution.exitCode,
        durationMs: execution.durationMs,
        timeoutMs,
        error: execution.error || null,
        outputPath: toolOutputPath
      };
      toolResults[tool.name] = toolResult;

      if (execution.status === 'success') successfulTools.push(tool.name);
      else failedTools.push({ name: tool.name, status, executionStatus: execution.status, durationMs: execution.durationMs, error: execution.error || execution.stderr || null });

      onToolEvent({
        event: 'toolCompleted', tool: tool.name, status,
        executionStatus: execution.status,
        discoveredCount: toolDiscovered.size,
        durationMs: execution.durationMs, timeoutMs,
        exitCode: execution.exitCode, error: execution.error || null
      });
    }

    const output = [...discovered].sort();
    await fs.writeFile(outputPath, output.length ? `${output.join('\n')}\n` : '', 'utf8');

    let status;
    if (output.length === 0 && failedTools.length === 0) status = 'no_results';
    else if (output.length === 0 && successfulTools.length === 0) status = 'failed';
    else if (failedTools.length > 0) status = 'partial_success';
    else status = 'success';

    return { status, discoveredCount: output.length, successfulTools, failedTools, toolResults, outputPath, sourceOutputPaths };
  }
}

module.exports = PassiveDiscoveryManager;
