import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

export const repository = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
export const binary = resolve(process.argv[2] ?? join(repository, 'target/debug/tobaru'));
const bindFailure = /(?:Listener \S+ failed:|ERROR tobaru\]) Address already in use/;

class StartupError extends Error {
  constructor(child) {
    super(`Proxy exited during startup\n${child.logs}`);
    this.child = child;
  }
}

export function canRetryStartup(children) {
  const processes = [...children];
  return processes.some(child => !child.ready && child.exitCode === 1 && bindFailure.test(child.logs))
    && processes.every(child => !child.logs.includes('panicked'));
}

export function startupRetry(error, firstAttempt) {
  if (!firstAttempt || !(error instanceof StartupError) || !canRetryStartup([error.child])) return false;
  console.warn('Listener address already in use, retrying once with fresh ports');
  return true;
}

export class Smoke {
  constructor(prefix, timeout = 30_000) {
    this.signal = AbortSignal.timeout(timeout);
    this.sockets = new Set();
    this.servers = new Set();
    this.children = new Set();
    this.reservations = new Set();
    this.nextClient = 2;
    const scratch = join(homedir(), 'tmp');
    mkdirSync(scratch, { recursive: true });
    this.directory = mkdtempSync(join(scratch, prefix));
    this.signal.addEventListener('abort', () => {
      for (const socket of this.sockets) socket.destroy(new Error('Smoke test deadline'));
    }, { once: true });
  }

  // Separates log entries when the kernel reuses a source port.
  logAddress() {
    return `127.0.0.${this.nextClient++}`;
  }

  track(socket) {
    this.sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => this.sockets.delete(socket));
    return socket;
  }

  async listen(server, address) {
    this.servers.add(server);
    server.on('connection', socket => this.track(socket));
    server.on('secureConnection', socket => this.track(socket));
    server.listen(address ?? { host: '0.0.0.0', port: 0 });
    await once(server, 'listening', { signal: this.signal });
    return typeof server.address() === 'string' ? server.address() : server.address().port;
  }

  async close(server) {
    this.servers.delete(server);
    this.reservations.delete(server);
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }

  async reservePort() {
    const server = net.createServer(socket => socket.destroy());
    this.reservations.add(server);
    return this.listen(server);
  }

  async releasePorts() {
    await Promise.all([...this.reservations].map(server => this.close(server)));
  }

  async closedPort(port) {
    const socket = this.track(net.connect({ host: '127.0.0.1', port }));
    await once(socket, 'connect', { signal: this.signal });
    return socket.localPort;
  }

  capture(child) {
    child.logs = '';
    child.output = '';
    child.errors = '';
    child.ready = false;
    child.launchError = null;
    child.closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
    child.on('error', error => { child.launchError = error; });
    child.stdout?.on('data', bytes => {
      child.output += bytes;
      child.logs += bytes;
    });
    child.stderr?.on('data', bytes => {
      child.errors += bytes;
      child.logs += bytes;
    });
    this.children.add(child);
    return child;
  }

  launch(args, options = {}) {
    const { command = binary, ...spawnOptions } = options;
    return this.capture(spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...spawnOptions }));
  }

  async wait(child, description, match, channel, startup = false) {
    try {
      for (;;) {
        const result = match(child[channel]);
        if (result) return result;
        if (child.launchError) throw child.launchError;
        if (child.exitCode !== null || child.signalCode !== null) {
          await child.closed;
          if (startup && !child.ready) throw new StartupError(child);
          throw new Error('Process exited');
        }
        await delay(20, undefined, { signal: this.signal });
      }
    } catch (error) {
      if (error instanceof StartupError) throw error;
      const waited = typeof description === 'function' ? description() : description;
      throw new Error(`Waiting for ${waited}\n${child.logs}`, { cause: error });
    }
  }

  async waitForLog(child, pattern, channel = 'logs') {
    return this.wait(child, `log output matching ${pattern}`, output => {
      if (typeof pattern === 'string') return output.includes(pattern) ? [pattern] : null;
      return output.match(pattern);
    }, channel);
  }

  async waitForListeners(child, count, transport = 'TCP') {
    const pattern = new RegExp(`Listening \\(${transport}\\):[^\\n]*`, 'g');
    let found = 0;
    return this.wait(child, () => `${found} of ${count} ${transport} listener announcements`, output => {
      const matches = output.match(pattern) ?? [];
      found = matches.length;
      return found >= count ? matches : null;
    }, 'output', true);
  }

  async start(configPath, listeners, options = {}) {
    const { transport = 'TCP', ...spawnOptions } = options;
    const child = this.launch(['-t', '1', configPath], spawnOptions);
    await this.waitForListeners(child, listeners, transport);
    child.ready = true;
    return child;
  }

  async cleanup() {
    for (const socket of this.sockets) socket.destroy();
    const timers = [];
    for (const child of this.children) {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGTERM');
        timers.push(setTimeout(() => child.kill('SIGKILL'), 1000));
      }
    }
    try {
      await Promise.all([...this.children].map(child => child.closed));
      await Promise.all([...this.servers].filter(server => server.listening).map(server =>
        new Promise(resolve => server.close(resolve))));
    } finally {
      for (const timer of timers) clearTimeout(timer);
      rmSync(this.directory, { recursive: true, force: true });
    }
  }
}
