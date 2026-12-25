import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import { once } from 'node:events';
import { spawn, spawnSync } from 'node:child_process';
import { writeFileSync, renameSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { binary, Smoke, startupRetry } from './smoke/lib.mjs';

const smoke = new Smoke('tobaru-http-smoke-');
const directory = smoke.directory;
const { signal } = smoke;
const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
let connections = 0;
let child;
let retry = false;

const backend = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', chunk => chunks.push(chunk));
  request.on('end', () => {
    const body = request.url === '/echo' ? Buffer.concat(chunks) : Buffer.from('working');
    response.writeHead(200, {
      'Content-Length': body.length,
      'Set-Cookie': ['a=1', 'a=2'],
    });
    response.end(body);
  });
});
backend.on('connection', () => { connections++; });

async function waitForLog(message) {
  return smoke.waitForLog(child, message);
}

async function assertAcceptRecovery(configPath, config) {
  writeFileSync(configPath, JSON.stringify([{ ...config, address: '0.0.0.0:0' }]));
  const limited = smoke.capture(spawn('/bin/sh', ['-c', 'ulimit -n 64; exec "$@"', 'listener-test', binary, '-t', '1', configPath]));
  const clients = [];
  try {
    const match = await smoke.waitForLog(limited, /Listening \(TCP\): 0\.0\.0\.0:(\d+)/, 'output');
    const port = Number(match[1]);
    // Incomplete request heads retain accepted sockets until the FD limit is hit.
    for (let i = 0; i < 96; i++) {
      const client = net.connect(port, '127.0.0.1');
      client.on('error', () => {});
      clients.push(client);
    }
    await smoke.waitForLog(limited, 'TCP accept failed');
    await delay(200, undefined, { signal });
    assert.equal(limited.exitCode, null, limited.logs);
    const disconnected = clients.map(client => once(client, 'close'));
    for (const client of clients) client.destroy();
    await Promise.all(disconnected);
    await smoke.waitForLog(limited, 'TCP accept recovered');
    const recovered = await request(port, 'GET', '/after-exhaustion');
    assert.equal(recovered.response.statusCode, 200);
    assert.equal(recovered.body.toString(), 'working');
    assert.doesNotMatch(limited.logs, /panicked/);
  } finally {
    for (const client of clients) client.destroy();
    if (limited.exitCode === null) limited.kill('SIGKILL');
    await limited.closed;
  }
}

function request(port, method, path, body) {
  return new Promise((resolve, reject) => {
    let continues = 0;
    const req = http.request({
      hostname: '127.0.0.1', port, method, path, agent, signal,
      headers: body ? { 'Content-Length': body.length, Expect: '100-continue' } : {},
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({ response, body: Buffer.concat(chunks), continues }));
      response.on('error', reject);
    });
    req.on('error', reject);
    if (body) {
      req.on('continue', () => {
        continues++;
        if (continues === 1) req.end(body);
      });
      req.flushHeaders();
    } else {
      req.end();
    }
  });
}

try {
  const fake = join(directory, 'fake-proxy');
  writeFileSync(fake, `#!/bin/sh
if [ "$3" = reload ]; then
  printf 'Listening (TCP): localhost\\n'
  read -r command
fi
printf 'Listener localhost failed: Address already in use\\n' >&2
exit 1
`, { mode: 0o700 });
  console.log('Checking the startup retry with a fake proxy:');
  await assert.rejects(smoke.start('startup', 1, { command: fake }), error =>
    startupRetry(error, true) && !startupRetry(error, false));

  const started = await smoke.start('reload', 1, { command: fake, stdio: 'pipe' });
  started.stdin.end('reload\n');
  await assert.rejects(smoke.waitForListeners(started, 2), error =>
    /^Waiting for/.test(error.message) && !/during startup/.test(error.message)
    && /Address already in use/.test(error.message) && !startupRetry(error, true));
  assert.equal(started.exitCode, 1);

  const backendPort = await smoke.listen(backend);
  const port = await smoke.reservePort();
  const config = [{ address: `0.0.0.0:${port}`, transport: 'tcp', target: {
    allowlist: '127.0.0.0/8',
    default_http_action: { type: 'forward', location: `127.0.0.1:${backendPort}` },
  } }];
  const configPath = join(directory, 'config.json');
  writeFileSync(configPath, JSON.stringify(config));
  await smoke.releasePorts();
  child = await smoke.start(configPath, 1);

  const ready = await request(port, 'GET', '/');
  assert.equal(ready.response.statusCode, 200);

  const ordinary = await request(port, 'GET', '/');
  assert.equal(ordinary.response.statusCode, 200);
  assert.equal(ordinary.body.toString(), 'working');
  assert.deepEqual(ordinary.response.headers['set-cookie'], ['a=1', 'a=2']);
  const head = await request(port, 'HEAD', '/');
  assert.equal(head.response.statusCode, 200);
  assert.equal(head.body.length, 0);
  assert.equal(head.response.headers['content-length'], '7');
  const payload = Buffer.alloc(128 * 1024, 'x');
  const echoed = await request(port, 'POST', '/echo', payload);
  assert.equal(echoed.response.statusCode, 200);
  assert.deepEqual(echoed.body, payload);
  assert.equal(echoed.continues, 1);
  assert.equal(connections, 1, 'Sequential requests must reuse their backend');

  const sensitive = await request(port, 'GET', '/logged-path?token=not-for-access-logs');
  assert.equal(sensitive.response.statusCode, 200);
  await waitForLog('GET /logged-path [forward]');
  assert(!child.logs.includes('not-for-access-logs'));

  const socket = smoke.track(new net.Socket({ signal }));
  socket.connect(port, '127.0.0.1');
  await once(socket, 'connect', { signal });
  let wire = '';
  socket.on('data', data => { wire += data; });
  socket.write('GET / HTTP/1.1\r\nHost: localhost\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');
  await once(socket, 'end', { signal });
  socket.destroy();
  assert.equal((wire.match(/HTTP\/1\.1 200/g) ?? []).length, 2);
  assert.equal((wire.match(/working/g) ?? []).length, 2);
  assert.equal(connections, 2, 'Each frontend connection owns its backend');

  const idle = net.connect({ localAddress: smoke.logAddress(), host: '127.0.0.1', port, signal });
  await once(idle, 'connect', { signal });
  const idleClient = `${idle.localAddress}:${idle.localPort}`;
  idle.end();
  await once(idle, 'close', { signal });
  const reset = net.connect({ localAddress: smoke.logAddress(), host: '127.0.0.1', port, signal });
  await once(reset, 'connect', { signal });
  const resetClient = `${reset.localAddress}:${reset.localPort}`;
  reset.resetAndDestroy();
  await once(reset, 'close', { signal });
  const interrupted = net.connect({ localAddress: smoke.logAddress(), host: '127.0.0.1', port, signal });
  await once(interrupted, 'connect', { signal });
  const interruptedClient = `${interrupted.localAddress}:${interrupted.localPort}`;
  interrupted.write('GET /interrupted HTTP/1.1\r\nHost: ex');
  interrupted.resetAndDestroy();
  await once(interrupted, 'close', { signal });
  const invalid = net.connect({ localAddress: smoke.logAddress(), host: '127.0.0.1', port, signal });
  await once(invalid, 'connect', { signal });
  const invalidClient = `${invalid.localAddress}:${invalid.localPort}`;
  invalid.end('bad-start?secret-query-value\r\nHost: secret-header-value\r\n\r\n');
  await once(invalid, 'close', { signal });
  const legacy = net.connect({ localAddress: smoke.logAddress(), host: '127.0.0.1', port, signal });
  await once(legacy, 'connect', { signal });
  const legacyClient = `${legacy.localAddress}:${legacy.localPort}`;
  legacy.end('GET /ten?secret-query-value HTTP/1.0\r\n\r\n');
  await once(legacy, 'close', { signal });
  const longPath = '/' + 'a'.repeat(255);
  await request(port, 'GET', longPath + 'hidden-tail?secret-query-value');
  await waitForLog(longPath);
  const entries = child.logs.split('\n').filter(line => / (INFO|WARN|ERROR) /.test(line));
  assert.equal(entries.filter(line => line.includes(idleClient)).length, 0);
  assert.equal(entries.filter(line => line.includes(resetClient)).length, 0);
  const interruptedLines = entries.filter(line => line.includes(interruptedClient));
  assert.equal(interruptedLines.length, 1);
  assert.match(interruptedLines[0], / INFO .* GET \/interrupted \[no answer: .*reset/i);
  const legacyLines = entries.filter(line => line.includes(legacyClient));
  assert.equal(legacyLines.length, 1);
  assert(legacyLines[0].includes(`[http] ${legacyClient} GET /ten [no answer: Not a http/1.1 request]`), legacyLines[0]);
  const malformed = entries.filter(line => line.includes(invalidClient));
  assert.equal(malformed.length, 1);
  assert(malformed[0].includes(`[http] ${invalidClient} - - [no answer: Not a http/1.1 request]`));
  assert.doesNotMatch(child.logs, / ERROR |hidden-tail|secret-query-value|secret-header-value/);

  const failurePath = join(directory, 'invalid.json');
  const assertFailure = args => {
    const failed = spawnSync(binary, ['-t', '1', ...args], { timeout: 5000, encoding: 'utf8' });
    assert.equal(failed.error, undefined);
    assert.equal(failed.status, 1, failed.stderr);
    assert.doesNotMatch(failed.stderr, /panicked/);
  };
  assertFailure([join(directory, 'missing.json')]);
  writeFileSync(failurePath, JSON.stringify([{ ...config[0], address: `0.0.0.0:${backendPort}` }]));
  assertFailure([failurePath]);
  writeFileSync(failurePath, JSON.stringify([{ ...config[0], target: { allowlist: '127.0.0.1/32', location: 'backend:abc' } }]));
  assertFailure(['--dry-run', failurePath]);
  await assertAcceptRecovery(failurePath, config[0]);

  writeFileSync(configPath, '{invalid');
  await waitForLog('Config reload rejected');
  agent.destroy();
  assert.equal((await request(port, 'GET', '/')).body.toString(), 'working');
  child.logs = '';
  writeFileSync(configPath, JSON.stringify([{ ...config[0], target: {
    allowlist: '127.0.0.1/32', location: `127.0.0.1:${backendPort}`,
    server_tls: { cert: join(directory, 'missing.pem'), key: join(directory, 'missing.key'), handshake_timeout_secs: null },
  } }]));
  await waitForLog('Config reload rejected');
  const tlsWarning = `TLS target on ${config[0].address} has no handshake_timeout_secs`;
  assert(child.logs.split('\n').some(line =>
    line.endsWith(` WARN tobaru::tcp] ${tlsWarning}`) || line.endsWith(` WARN tobaru::tcp::tls] ${tlsWarning}`)), child.logs);
  agent.destroy();
  assert.equal((await request(port, 'GET', '/')).body.toString(), 'working');
  let session;
  let sessionSocket;
  for (const content of ['atomic-one', 'atomic-two']) {
    child.logs = '';
    child.output = '';
    const replacement = [{ ...config[0], target: {
      allowlist: '127.0.0.1/32',
      http_protocols: ['http1', 'http2'],
      http_timeouts: { keepalive_idle_timeout_secs: null },
      default_http_action: { type: 'serve-message', status_code: 200, content },
    } }];
    const staged = join(directory, 'replacement.json');
    writeFileSync(staged, JSON.stringify(replacement));
    renameSync(staged, configPath);
    const oldSession = session;
    const oldSocket = sessionSocket;
    const [retired] = await Promise.all([
      oldSession && Promise.all([
        once(oldSession, 'goaway', { signal }),
        once(oldSocket, 'end', { signal }),
      ]),
      waitForLog('Config reload complete'),
      smoke.waitForListeners(child, 1),
    ]);
    const warning = `HTTP target on ${replacement[0].address} has disabled http_timeouts: keepalive_idle_timeout_secs`;
    assert(child.logs.split('\n').some(line =>
      line.endsWith(` WARN tobaru::tcp] ${warning}`) || line.endsWith(` WARN tobaru::http::target] ${warning}`)), child.logs);
    if (retired) assert.equal(retired[0][0], http2.constants.NGHTTP2_NO_ERROR);
    sessionSocket = smoke.track(net.connect(port, '127.0.0.1'));
    session = smoke.track(http2.connect(`http://127.0.0.1:${port}`, {
      createConnection: () => sessionSocket,
    }));
    const stream = session.request({ ':path': '/' });
    const [headers] = await once(stream, 'response', { signal });
    assert.equal(headers[':status'], 200);
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    assert.equal(Buffer.concat(chunks).toString(), content);
    assert(!session.closed && !session.destroyed);
    // Established HTTP/1 sessions intentionally keep their old configuration.
    agent.destroy();
    assert.equal((await request(port, 'GET', '/')).body.toString(), content);
  }
  session.close();
  console.log('HTTP CLI smoke passed: dispatch, reuse, HEAD, ordered cookies, Expect, echo, pipelining, bind failures, FD exhaustion recovery, last-good reload, repeated atomic saves.');
} catch (error) {
  retry = startupRetry(error, !new URL(import.meta.url).search);
  if (!retry) {
    if (child) console.error(child.logs);
    throw error;
  }
} finally {
  agent.destroy();
  await smoke.cleanup();
}

if (retry) await import(import.meta.url + '?retry');
