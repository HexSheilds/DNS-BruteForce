'use strict';

const { spawn } = require('node:child_process');

function validateOptions(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    return 'options must be an object';
  }

  const {
    timeoutMs = 60000,
    killGraceMs = 1000,
    maxOutputBytes = 10 * 1024 * 1024,
    cwd,
    env,
    detached = process.platform !== 'win32',
    signal
  } = options;

  if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
    return 'timeoutMs must be a non-negative number';
  }

  if (!Number.isFinite(killGraceMs) || killGraceMs < 0) {
    return 'killGraceMs must be a non-negative number';
  }

  if (!Number.isSafeInteger(maxOutputBytes) || maxOutputBytes < 0) {
    return 'maxOutputBytes must be a non-negative safe integer';
  }

  if (cwd !== undefined && typeof cwd !== 'string') {
    return 'cwd must be a string';
  }

  if (env !== undefined && (!env || typeof env !== 'object' || Array.isArray(env))) {
    return 'env must be an object';
  }

  if (typeof detached !== 'boolean') {
    return 'detached must be a boolean';
  }

  if (
    signal !== undefined &&
    signal !== null &&
    (
      typeof signal.aborted !== 'boolean' ||
      typeof signal.addEventListener !== 'function' ||
      typeof signal.removeEventListener !== 'function'
    )
  ) {
    return 'signal must be an AbortSignal';
  }

  return null;
}

function makeResult(
  command,
  args,
  startedAt,
  stdout,
  stderr,
  outputTruncated,
  result
) {
  return {
    command,
    args,
    stdout: Buffer.concat(stdout).toString('utf8'),
    stderr: Buffer.concat(stderr).toString('utf8'),
    outputTruncated,
    durationMs: Date.now() - startedAt,
    ...result
  };
}

function runProcess(command, args = [], options = {}) {
  const startedAt = Date.now();

  const immediateResult = (status, message = null) => ({
    command,
    args,
    stdout: '',
    stderr: '',
    outputTruncated: false,
    durationMs: Date.now() - startedAt,
    status,
    exitCode: null,
    signal: null,
    timedOut: false,
    error: message,
    killError: null
  });

  const invalidInput = (message) =>
    Promise.resolve(immediateResult('invalid_input', message));

  if (typeof command !== 'string' || command.trim() === '') {
    return invalidInput('command must be a non-empty string');
  }

  if (!Array.isArray(args) || args.some(arg => typeof arg !== 'string')) {
    return invalidInput('args must be an array of strings');
  }

  const optionsError = validateOptions(options);

  if (optionsError) {
    return invalidInput(optionsError);
  }

  const {
    timeoutMs = 60000,
    killGraceMs = 1000,
    maxOutputBytes = 10 * 1024 * 1024,
    cwd,
    env,
    detached = process.platform !== 'win32',
    signal: abortSignal
  } = options;

  if (abortSignal?.aborted) {
    return Promise.resolve(immediateResult('aborted'));
  }

  return new Promise(resolve => {
    let child;

    const stdout = [];
    const stderr = [];

    let totalOutputBytes = 0;
    let outputTruncated = false;
    let terminationReason = null;
    let settled = false;
    let closeResult = null;
    let timeoutTimer = null;
    let killTimer = null;
    let killError = null;

    function appendOutput(target, data) {
      const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
      const available = Math.max(0, maxOutputBytes - totalOutputBytes);
      const accepted = buffer.subarray(0, available);

      if (accepted.length > 0) {
        target.push(accepted);
        totalOutputBytes += accepted.length;
      }

      if (accepted.length < buffer.length) {
        outputTruncated = true;
      }
    }

    function stopProcess(signalName) {
      if (!child || !child.pid) return;

      try {
        if (detached && process.platform !== 'win32') {
          process.kill(-child.pid, signalName);
        } else {
          child.kill(signalName);
        }
      } catch (error) {
        if (error.code !== 'ESRCH') {
          killError = error.message;
        }
      }
    }

    function removeAbortListener() {
      if (abortSignal) {
        abortSignal.removeEventListener('abort', onAbort);
      }
    }

    function finish(result) {
      if (settled) return;

      settled = true;

      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (killTimer) clearTimeout(killTimer);

      removeAbortListener();

      resolve(makeResult(
        command,
        args,
        startedAt,
        stdout,
        stderr,
        outputTruncated,
        {
          ...result,
          killError
        }
      ));
    }

    function finishAfterClose() {
      if (!closeResult || settled) return;

      // Wait for the grace-period SIGKILL after timeout or cancellation.
      if (terminationReason && killTimer) return;

      const { code, signal: closeSignal } = closeResult;

      let status = 'failed';

      if (terminationReason === 'timeout') {
        status = 'timeout';
      } else if (terminationReason === 'aborted') {
        status = 'aborted';
      } else if (code === 0) {
        status = 'success';
      }

      finish({
        status,
        exitCode: code,
        signal: closeSignal,
        timedOut: terminationReason === 'timeout',
        error: null
      });
    }

    function startTermination(reason) {
      if (settled || terminationReason || closeResult) return;

      terminationReason = reason;

      if (timeoutTimer) {
        clearTimeout(timeoutTimer);
        timeoutTimer = null;
      }

      stopProcess('SIGTERM');

      killTimer = setTimeout(() => {
        stopProcess('SIGKILL');
        killTimer = null;
        finishAfterClose();
      }, killGraceMs);
    }

    function onAbort() {
      startTermination('aborted');
    }

    try {
      child = spawn(command, args, {
        cwd,
        env: env || process.env,
        shell: false,
        detached,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe']
      });
    } catch (error) {
      finish({
        status: 'spawn_error',
        exitCode: null,
        signal: null,
        timedOut: false,
        error: error.message
      });
      return;
    }

    child.stdout.on('data', data => appendOutput(stdout, data));
    child.stderr.on('data', data => appendOutput(stderr, data));

    child.on('error', error => {
      finish({
        status: 'spawn_error',
        exitCode: null,
        signal: null,
        timedOut: terminationReason === 'timeout',
        error: error.message
      });
    });

    child.on('close', (code, closeSignal) => {
      closeResult = {
        code,
        signal: closeSignal
      };

      if (timeoutTimer) {
        clearTimeout(timeoutTimer);
        timeoutTimer = null;
      }

      finishAfterClose();
    });

    if (abortSignal) {
      abortSignal.addEventListener('abort', onAbort, { once: true });

      // Cover an abort that happened immediately before listener registration.
      if (abortSignal.aborted) {
        onAbort();
      }
    }

    if (timeoutMs > 0 && !terminationReason) {
      timeoutTimer = setTimeout(() => {
        startTermination('timeout');
      }, timeoutMs);
    }
  });
}

async function runParallel(tasks) {
  if (!Array.isArray(tasks)) {
    throw new TypeError('tasks must be an array');
  }

  return Promise.all(tasks.map(task => {
    if (!task || typeof task !== 'object' || Array.isArray(task)) {
      return runProcess('', []);
    }

    return runProcess(
      task.command,
      task.args === undefined ? [] : task.args,
      task.options === undefined ? {} : task.options
    );
  }));
}

module.exports = {
  runProcess,
  runParallel
};
