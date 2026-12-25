import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import dgram from 'node:dgram';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { Smoke } from './smoke/lib.mjs';

const smoke = new Smoke('tobaru-udp-smoke-');
const { signal } = smoke;
const workDir = smoke.directory;
const env = { ...process.env, RUST_LOG: 'info' };
const sockets = new Set();
let child;

function udpSocket(port) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const bindError = error => { try { socket.close(); } catch {} reject(error); };
    socket.once('error', bindError);
    socket.bind(port, '127.0.0.1', () => {
      socket.off('error', bindError);
      socket.on('error', () => {}).on('close', () => sockets.delete(socket));
      sockets.add(socket); resolve(socket);
    });
  });
}

async function closedLowPort() {
  const start = randomInt(1024, 32768);
  for (let tries = 0; tries < 32768 - 1024; tries++) {
    const port = 1024 + ((start - 1024 + tries) % (32768 - 1024));
    try { (await udpSocket(port)).close(); return port; } catch (error) {
      if (error.code !== 'EADDRINUSE') throw error;
    }
  }
  throw new Error('No free UDP port below 32768');
}

function collect(socket) {
  const received = [];
  socket.on('message', bytes => received.push(bytes.toString()));
  return received;
}

async function waitFor(predicate) {
  for (;;) {
    signal.throwIfAborted();
    if (predicate()) return;
    await delay(10, undefined, { signal });
  }
}

async function listeningPort(address) {
  const pattern = new RegExp(`Listening \\(UDP\\): ${address.replaceAll('.', '\\.')}:(\\d+)\\r?\\n`);
  const match = await smoke.waitForLog(child, pattern, 'output');
  return Number(match[1]);
}

try {
  const targetPort = await closedLowPort();
  const configPath = join(workDir, 'config.json');
  const target = { allowlist: '127.0.0.1/32', location: `127.0.0.1:${targetPort}` };
  writeFileSync(configPath, JSON.stringify([
    { address: '127.0.0.1:0', transport: 'udp', iptables: false, targets: [target] },
    { address: '0.0.0.0:0', transport: 'udp', iptables: false, udp_max_associations: 1, targets: [target] },
  ]));
  child = await smoke.start(configPath, 2, { env, transport: 'UDP', timeout: 30_000, killSignal: 'SIGKILL' });

  const listenerPort = await listeningPort('127.0.0.1'), maxPort = await listeningPort('0.0.0.0');
  assert.ok(listenerPort !== 0 && maxPort !== 0, 'Listener announced the configured port 0');

  const client = await udpSocket(0), clientReplies = collect(client);
  for (let index = 0; index < 4; index++) {
    client.send(`down-${index}`, listenerPort, '127.0.0.1');
    await delay(20, undefined, { signal });
  }
  assert.deepEqual(clientReplies, []);
  const backend = await udpSocket(targetPort);
  const forwarded = [];
  backend.on('message', (bytes, remote) => {
    const payload = bytes.toString();
    if (payload.startsWith('down-')) return;
    forwarded.push(payload);
    backend.send(`backend:${payload}`, remote.port, remote.address);
  });

  async function exchange(socket, received, port, payload) {
    const replies = received.length;
    const packets = forwarded.length;
    socket.send(payload, port, '127.0.0.1');
    await waitFor(() => received.length > replies);
    assert.deepEqual(received.slice(replies), [`backend:${payload}`]);
    assert.deepEqual(forwarded.slice(packets), [payload]);
  }

  await exchange(client, clientReplies, listenerPort, 'recover');
  for (let index = 0; index < 5; index++) await exchange(client, clientReplies, listenerPort, `after-${index}`);

  const first = await udpSocket(0), second = await udpSocket(0);
  const firstReplies = collect(first), secondReplies = collect(second);
  await exchange(first, firstReplies, maxPort, 'first-0');
  second.send('second-0', maxPort, '127.0.0.1');
  await delay(200, undefined, { signal });
  await exchange(first, firstReplies, maxPort, 'first-1');
  assert.deepEqual(secondReplies, [], 'Second client received a reply');
  assert.ok(!forwarded.includes('second-0'), 'Second client packet reached the target');

  assert.equal(clientReplies.length, 6, 'Unexpected response to a packet sent during downtime');
  assert.ok(child.exitCode === null && child.signalCode === null, child.logs);
  assert.doesNotMatch(child.logs, /panicked/);
  assert.deepEqual(child.logs.split('\n').filter(line => line.includes(' ERROR ')), [], child.logs);
  console.log('UDP smoke passed: bound port announcement, refusal recovery, continued replies, clean logs, and association limit.');
} catch (error) {
  if (child) console.error(child.logs);
  throw error;
} finally {
  for (const socket of sockets) try { socket.close(); } catch {}
  await smoke.cleanup();
}
