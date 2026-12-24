import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import net from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const binary = resolve(process.argv[2] ?? join(root, 'target/release/tobaru'));
mkdirSync(join(homedir(), 'tmp'), { recursive: true });
const directory = mkdtempSync(join(homedir(), 'tmp/tobaru-h2-smoke-'));
const signal = AbortSignal.timeout(30_000);
const sockets = new Set();
const sessions = new Set();
const servers = [];
let child;
let childClosed;
let logs = '';
let backendConnections = 0;
let uploads = 0;
let pushDisabled = false;
let peerFailure;
function guard(callback) {
  return (...args) => {
    try { callback(...args); }
    catch (error) {
      peerFailure ??= error;
      for (const session of sessions) session.destroy(error);
    }
  };
}
signal.addEventListener('abort', () => {
  for (const session of sessions) session.destroy(new Error('Smoke test deadline'));
}, { once: true });

// Separates log entries even when a reset lets the kernel reuse a source port.
let nextClient = 2;
const logAddress = () => `127.0.0.${nextClient++}`;

async function listen(server, path) {
  servers.push(server);
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  if (path) server.listen(path);
  else server.listen(0, '0.0.0.0');
  await once(server, 'listening', { signal });
  return server.address().port;
}

const reservations = [];
let retry = false;

async function reservePort() {
  const server = net.createServer(socket => socket.destroy());
  reservations.push(server);
  return listen(server);
}

function track(session) {
  sessions.add(session);
  session.on('error', () => {});
  session.on('close', () => sessions.delete(session));
  return session;
}

function get(session, path = '/', method = 'GET', extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const request = session.request({ ':path': path, ':method': method, ...extraHeaders });
    let headers;
    let trailers;
    const chunks = [];
    request.on('response', value => { headers = value; });
    request.on('trailers', value => { trailers = value; });
    request.on('data', value => chunks.push(value));
    request.on('error', reject);
    request.on('close', () => { if (!request.readableEnded) reject(new Error('Stream closed before response end')); });
    request.on('end', () => {
      if (!headers) reject(new Error('Stream ended without response headers'));
      else resolve({ headers, trailers, body: Buffer.concat(chunks).toString() });
    });
    request.end();
  });
}

function h1Get(port, options = {}) {
  return new Promise((resolve, reject) => {
    const request = https.get({
      hostname: '127.0.0.1', port, path: '/', servername: 'localhost',
      ALPNProtocols: ['http/1.1'], rejectUnauthorized: false, agent: false, signal, ...options,
    }, response => {
      const chunks = [];
      const alpn = response.socket.alpnProtocol;
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve({ response, alpn, body: Buffer.concat(chunks).toString() }));
      response.on('error', reject);
    });
    request.on('error', reject);
  });
}

function h1ToH2Upload(port, payload, chunked) {
  return new Promise((resolve, reject) => {
    const information = [];
    const request = https.request({
      hostname: '127.0.0.1', port, path: '/ingress-upload', method: 'POST',
      servername: 'localhost', ALPNProtocols: ['http/1.1'], rejectUnauthorized: false,
      agent: false, signal,
      headers: {
        expect: '100-continue', connection: 'close, x-private', 'x-private': 'hidden',
        ...(chunked ? { 'transfer-encoding': 'chunked', trailer: 'x-upload' } : { 'content-length': payload.length }),
      },
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('error', reject);
      response.on('end', () => {
        try {
          assert.equal(response.statusCode, 200);
          assert.deepEqual(information, [100, 103]);
          assert.deepEqual(Buffer.concat(chunks), payload);
          assert.equal(response.trailers['x-finished'], 'yes');
          resolve();
        } catch (error) { reject(error); }
      });
    });
    request.on('error', reject);
    request.on('information', response => information.push(response.statusCode));
    request.on('continue', () => {
      request.write(payload);
      if (chunked) request.addTrailers({ 'x-upload': 'complete' });
      request.end();
    });
    request.flushHeaders();
  });
}

function clearH1Get(port, method = 'GET') {
  return new Promise((resolve, reject) => {
    const request = http.request({ hostname: '127.0.0.1', port, method, path: '/', agent: false, signal }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolve(Buffer.concat(chunks).toString()));
      response.on('error', reject);
    });
    request.on('error', reject);
    request.end();
  });
}

async function duplex(session) {
  const request = session.request({ ':method': 'POST', ':path': '/duplex', expect: '100-continue' }, { waitForTrailers: true });
  const information = [];
  const chunks = [];
  let started = false;
  let ended = false;
  request.on('headers', headers => {
    information.push(headers[':status']);
    if (headers[':status'] === 100) { started = true; request.write('first'); }
  });
  request.on('data', guard(chunk => {
    chunks.push(chunk);
    if (!ended) {
      assert.equal(started, true);
      ended = true;
      request.end('last');
    }
  }));
  request.on('wantTrailers', () => request.sendTrailers({ 'x-upload': 'complete' }));
  let trailers;
  request.on('trailers', value => { trailers = value; });
  await once(request, 'end', { signal });
  assert.deepEqual(information, [100, 103]);
  assert.equal(Buffer.concat(chunks).toString(), 'firstlast');
  assert.equal(trailers['x-finished'], 'yes');
  assert.equal(uploads, 1);
}

async function h1Upload(session, payload) {
  const request = session.request({
    ':method': 'POST', ':path': '/h1/upload', 'content-length': String(payload.length),
    te: 'trailers', cookie: ['a=1', 'b=2'],
  }, { waitForTrailers: true });
  let status;
  request.on('response', headers => { status = headers[':status']; });
  request.on('wantTrailers', () => request.sendTrailers({ 'x-upload': 'complete' }));
  request.resume();
  request.end(payload);
  await once(request, 'end', { signal });
  assert.equal(status, 200);
}

async function exactLimitTrailers(session) {
  const value = 'x'.repeat(1024 - 'x-limit'.length - 32);
  const request = session.request({ ':method': 'POST', ':path': '/limit' }, { waitForTrailers: true });
  let received;
  request.on('wantTrailers', () => request.sendTrailers({ 'x-limit': value }));
  request.on('trailers', fields => { received = fields; });
  request.resume();
  request.end('body');
  await once(request, 'end', { signal });
  assert.equal(received['x-limit'], value);
}

try {
  const keyPath = join(directory, 'key.pem');
  const certPath = join(directory, 'cert.pem');
  const generated = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'basicConstraints=CA:FALSE', '-addext', 'subjectAltName=DNS:localhost'], { encoding: 'utf8' });
  assert.equal(generated.status, 0, generated.stderr);
  const cert = readFileSync(certPath);
  const key = readFileSync(keyPath);
  const fingerprint = new X509Certificate(cert).fingerprint256.replaceAll(':', '');
  // A classical-only backend must still negotiate mTLS with a hybrid-preferring client.
  const backend = http2.createSecureServer({
    key, cert, ca: cert, requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3', ecdhCurve: 'P-384',
  });
  backend.on('session', session => {
    backendConnections++;
    track(session);
    session.on('remoteSettings', settings => { pushDisabled = settings.enablePush === false; });
  });
  backend.on('stream', guard((stream, headers) => {
    stream.on('error', () => {});
    assert.equal(stream.session.socket.authorized, true);
    assert.equal(stream.session.socket.servername, 'localhost');
    if (headers[':method'] === 'OPTIONS') {
      stream.respond({ ':status': 200 });
      stream.end(`${headers[':scheme']} ${headers[':path']}`);
    } else if (headers[':path'] === '/ingress-upload') {
      assert.equal(headers.connection, undefined);
      assert.equal(headers['x-private'], undefined);
      assert.equal(headers['transfer-encoding'], undefined);
      stream.additionalHeaders({ ':status': 100 });
      stream.additionalHeaders({ ':status': 103, link: '</asset>' });
      const chunks = [];
      let trailers;
      stream.on('data', data => chunks.push(data));
      stream.on('trailers', fields => { trailers = fields; });
      stream.on('end', guard(() => {
        if (headers['content-length'] === undefined) assert.equal(trailers['x-upload'], 'complete');
        else assert.equal(Buffer.concat(chunks).length, Number(headers['content-length']));
        stream.respond({ ':status': 200 }, { waitForTrailers: true });
        stream.end(Buffer.concat(chunks));
      }));
      stream.on('wantTrailers', () => stream.sendTrailers({ 'x-finished': 'yes' }));
    } else if (headers[':path'] === '/limit') {
      let received;
      stream.on('trailers', fields => { received = fields; });
      stream.resume();
      stream.on('end', guard(() => {
        assert.equal(received['x-limit'], 'x'.repeat(1024 - 'x-limit'.length - 32));
        stream.respond({ ':status': 200 }, { waitForTrailers: true });
        stream.end();
      }));
      stream.on('wantTrailers', () => stream.sendTrailers({ 'x-limit': received['x-limit'] }));
    } else if (headers[':path'] === '/duplex') {
      stream.additionalHeaders({ ':status': 100 });
      stream.additionalHeaders({ ':status': 103, link: '</asset>' });
      stream.respond({ ':status': 200 }, { waitForTrailers: true });
      stream.on('data', data => stream.write(data));
      stream.on('trailers', guard(trailers => { assert.equal(trailers['x-upload'], 'complete'); uploads++; }));
      stream.on('end', () => stream.end());
      stream.on('wantTrailers', () => stream.sendTrailers({ 'x-finished': 'yes' }));
    } else {
      stream.respond({ ':status': 200, 'set-cookie': ['a=1', 'b=2'] });
      stream.end('h2 backend');
    }
  }));
  const backendPort = await listen(backend);
  const parsedH1 = [];
  const h1Backend = http.createServer(guard((request, response) => {
    const entry = { path: request.url, socket: request.socket };
    parsedH1.push(entry);
    if (request.url === '/h1/upload') {
      assert.equal(request.headers['content-length'], undefined);
      assert.equal(request.headers.te, undefined);
      assert.equal(request.headers['transfer-encoding'], 'chunked');
      assert.equal(request.headers.connection, 'close');
      assert.equal(request.headers.cookie, 'a=1; b=2');
      const names = request.rawHeaders.filter((_, index) => index % 2 === 0).map(name => name.toLowerCase());
      assert.equal(names.filter(name => name === 'host').length, 1);
      assert.equal(names.filter(name => name === 'transfer-encoding').length, 1);
      const data = [];
      request.on('data', bytes => data.push(bytes));
      request.on('end', guard(() => {
        assert.equal(request.complete, true);
        assert.equal(request.trailers['x-upload'], 'complete');
        entry.body = Buffer.concat(data);
        response.end('accepted');
      }));
      return;
    }
    response.writeEarlyHints({ link: '</asset>' });
    response.writeHead(200, { 'Set-Cookie': ['one=1', 'two=2'], Trailer: 'x-finished' });
    response.write('h1 backend');
    response.addTrailers({ 'x-finished': 'yes' });
    response.end();
  }));
  const h1Port = await listen(h1Backend);
  const wrongAlpn = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] });
  let wrongAlpnBytes = 0;
  wrongAlpn.on('secureConnection', socket => socket.on('data', data => { wrongAlpnBytes += data.length; }));
  const wrongPort = await listen(wrongAlpn);
  const unixPath = join(directory, 'backend.sock');
  const unixBackend = http2.createServer();
  unixBackend.on('session', track);
  unixBackend.on('stream', stream => { stream.respond({ ':status': 200 }); stream.end('unix h2'); });
  await listen(unixBackend, unixPath);
  const tlsPort = await reservePort();
  const clearPort = await reservePort();
  let markPending;
  const pending = new Promise(resolve => { markPending = resolve; });
  const stalledPort = await listen(net.createServer(socket => {
    socket.once('data', () => markPending());
  }));
  const closingPort = await listen(net.createServer(socket => {
    socket.on('error', () => {});
    socket.write(Buffer.from([0, 0, 0, 4, 0, 0, 0, 0, 0]));
    // Waits for HEADERS before rejecting the request with last stream ID zero.
    let wire = Buffer.alloc(0);
    let offset = 24;
    socket.on('data', function readFrames(bytes) {
      wire = Buffer.concat([wire, bytes]);
      while (offset + 9 <= wire.length) {
        if (wire[offset + 3] === 1) {
          socket.off('data', readFrames);
          const marker = Buffer.from('backend-marker');
          const goaway = Buffer.alloc(17);
          goaway[2] = 8 + marker.length;
          goaway[3] = 7;
          goaway.writeUInt32BE(http2.constants.NGHTTP2_ENHANCE_YOUR_CALM, 13);
          socket.end(Buffer.concat([goaway, marker]));
          return;
        }
        offset += 9 + wire.readUIntBE(offset, 3);
      }
    });
  }));
  const brokenPort = await listen(net.createServer(socket => {
    socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx'));
  }));
  // Keeps a source port occupied without a listener to accept backend connections.
  const held = net.connect({ host: '127.0.0.1', port: stalledPort });
  held.on('error', () => {});
  sockets.add(held);
  await once(held, 'connect', { signal });
  const deadAddress = `127.0.0.1:${held.localPort}`;
  const authPort = await reservePort();
  const defaultPort = await reservePort();
  const autoPort = await reservePort();
  const h1OnlyPort = await reservePort();
  const h2OnlyPort = await reservePort();
  const selectionPort = await reservePort();
  const publicRoot = join(directory, 'public');
  mkdirSync(join(publicRoot, 'escape'), { recursive: true });
  writeFileSync(join(publicRoot, 'index.html'), 'public');
  writeFileSync(join(directory, 'private.txt'), 'private');
  symlinkSync(join(directory, 'private.txt'), join(publicRoot, 'escape/index.html'));
  const tls = { verify: false, sni_hostname: 'localhost', server_fingerprint: fingerprint, cert: certPath, key: keyPath };
  const forward = { type: 'forward', upstream_protocol: 'http2', location: { address: `127.0.0.1:${backendPort}`, client_tls: tls } };
  const configPath = join(directory, 'config.json');
  const config = [
    { address: `0.0.0.0:${tlsPort}`, transport: 'tcp', target: {
      allowlist: '127.0.0.0/8',
      server_tls: { cert: certPath, key: keyPath, alpn_protocols: ['h2', 'http/1.1', 'legacy-http', 'none'] },
      http2: { max_header_list_size: 1024 },
      http_protocols: ['http1', 'http2'],
      default_http_action: forward,
      http_paths: {
        '/static/': { http_action: { type: 'serve-directory', path: publicRoot } },
        '/h1/': { http_action: { type: 'forward', location: `127.0.0.1:${h1Port}` } },
        '/unix/': { http_action: { type: 'forward', upstream_protocol: 'http2', location: unixPath } },
        '/bad-pin/': { http_action: { ...forward, location: { address: `127.0.0.1:${backendPort}`, client_tls: { ...tls, server_fingerprint: '00'.repeat(32) } } } },
        '/untrusted/': { http_action: { ...forward, location: { address: `127.0.0.1:${backendPort}`, client_tls: { ...tls, verify: true } } } },
        '/bad-alpn/': { http_action: { ...forward, location: { address: `127.0.0.1:${wrongPort}`, client_tls: { ...tls } } } },
      },
    } },
    { address: `0.0.0.0:${clearPort}`, transport: 'tcp', target: {
      allowlist: '127.0.0.0/8',
      http_protocols: ['http1', 'http2'],
      http2: { max_backend_connections: 1, header_timeout_secs: 1 },
      default_http_action: { type: 'serve-message', status_code: 200, content: 'clear h2' },
      http_paths: {
        '/log-goaway/': { http_action: { type: 'forward', upstream_protocol: 'http2', location: `127.0.0.1:${closingPort}` } },
        '/log-stalled/': { http_action: { type: 'forward', location: `127.0.0.1:${stalledPort}` } },
        '/log-repeat/': { required_request_headers: { 'x-key': 'secret' }, http_action: 'close' },
        '/log-close/': { http_action: 'close' },
        '/log-dead/': { http_action: { type: 'forward', location: deadAddress } },
        '/log-dead-h2/': { http_action: { type: 'forward', location: deadAddress, upstream_protocol: 'http2' } },
        '/log-patch/': { http_action: { type: 'forward', location: `127.0.0.1:${brokenPort}`, response_header_patch: { remove_headers: ['content-length'] } } },
        '/log-partial/': { http_action: { type: 'forward', location: `127.0.0.1:${brokenPort}` } },
      },
    } },
    { address: `0.0.0.0:${authPort}`, transport: 'tcp', target: {
      allowlist: '127.0.0.1/32',
      server_tls: { cert: certPath, key: keyPath, alpn_protocols: ['h2'], client_fingerprints: [fingerprint] },
      http_protocols: ['http1', 'http2'],
      default_http_action: { type: 'serve-message', status_code: 200, content: 'authenticated' },
    } },
    ...[
      [defaultPort, undefined, 'default'],
      [autoPort, ['http1', 'http2'], 'automatic'],
      [h1OnlyPort, ['http1'], 'h1 only'],
      [h2OnlyPort, ['http2'], 'h2 only'],
    ].map(([port, protocols, content]) => ({ address: `0.0.0.0:${port}`, transport: 'tcp', target: {
      allowlist: '127.0.0.1/32', http_protocols: protocols,
      server_tls: { cert: certPath, key: keyPath, optional: true },
      default_http_action: { type: 'serve-message', status_code: 200, content },
    } })),
    { address: `0.0.0.0:${selectionPort}`, transport: 'tcp', targets: [
      ['192.0.2.1/32', 'localhost', undefined, 'wrong source'],
      ['127.0.0.1/32', 'localhost', ['http/1.1', 'none'], 'selected h1'],
      ['127.0.0.1/32', 'localhost', undefined, 'selected h2'],
      ['127.0.0.1/32', 'empty.localhost', [], 'empty alpn'],
      ['127.0.0.1/32', 'null.localhost', null, 'null alpn'],
    ].map(([allowlist, name, alpn, content]) => ({
      allowlist,
      server_tls: { cert: certPath, key: keyPath, sni_hostnames: [name], alpn_protocols: alpn },
      http_protocols: ['http1', 'http2'],
      default_http_action: { type: 'serve-message', status_code: 200, content },
    })) },
  ];
  writeFileSync(configPath, JSON.stringify(config));
  await Promise.all(reservations.map(server => new Promise(resolve => server.close(resolve))));
  child = spawn(binary, ['-t', '1', configPath]);
  childClosed = new Promise(resolve => child.once('close', resolve));
  child.on('error', error => { throw error; });
  const capture = bytes => { logs = (logs + bytes).slice(-65536); };
  child.stdout.on('data', capture);
  child.stderr.on('data', capture);
  while ((logs.match(/Listening \(TCP\)/g) ?? []).length < config.length) {
    if (child.exitCode !== null) {
      await childClosed;
      retry = child.exitCode === 1 && !new URL(import.meta.url).search && !logs.includes('panicked')
        && /Listener 0\.0\.0\.0:\d+ failed: Address already in use/.test(logs);
      if (retry) console.warn('Listener address already in use, retrying once with fresh ports');
      assert.fail(logs);
    }
    await delay(25, undefined, { signal });
  }
  const client = track(http2.connect(`https://127.0.0.1:${tlsPort}`, {
    rejectUnauthorized: false, servername: 'localhost', minVersion: 'TLSv1.3', ecdhCurve: 'X25519:P-384',
  }));
  await once(client, 'connect', { signal });
  assert.equal(client.alpnProtocol, 'h2');
  assert.equal(client.socket.getEphemeralKeyInfo().size, 384);
  for (let i = 0; i < 2; i++) {
    const result = await get(client);
    assert.equal(result.body, 'h2 backend');
    assert.deepEqual(result.headers['set-cookie'], ['a=1', 'b=2']);
  }
  assert.equal(backendConnections, 1);
  assert.equal(pushDisabled, true);
  assert.equal((await get(client, '*', 'OPTIONS', { ':scheme': 'HtTpS' })).body, 'https *');
  await duplex(client);
  await exactLimitTrailers(client);
  const h1 = await get(client, '/h1/');
  assert.equal(h1.body, 'h1 backend');
  assert.equal(h1.trailers['x-finished'], 'yes');
  const beforeUploads = parsedH1.length;
  const injection = Buffer.from('0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: other.test\r\n\r\n\x00\xff', 'latin1');
  await h1Upload(client, injection);
  await h1Upload(client, Buffer.from('second'));
  const parsedUploads = parsedH1.slice(beforeUploads);
  assert.equal(parsedUploads.length, 2);
  assert.deepEqual(parsedUploads.map(request => request.path), ['/h1/upload', '/h1/upload']);
  assert.deepEqual(parsedUploads[0].body, injection);
  assert.deepEqual(parsedUploads[1].body, Buffer.from('second'));
  assert.notEqual(parsedUploads[0].socket, parsedUploads[1].socket);
  assert.equal((await get(client, '/unix/')).body, 'unix h2');
  assert.equal((await get(client, '/static/')).body, 'public');
  const fileHead = await get(client, '/static/', 'HEAD');
  assert.equal(fileHead.headers['content-length'], '6');
  assert.equal(fileHead.body, '');
  assert.equal((await get(client, '/static/missing')).headers[':status'], 404);
  for (const path of ['/static/escape/', '/bad-pin/', '/untrusted/', '/bad-alpn/']) {
    await assert.rejects(get(client, path), /NGHTTP2_INTERNAL_ERROR/, path);
  }
  assert.equal(wrongAlpnBytes, 0);
  const fallback = await h1Get(tlsPort);
  assert.equal(fallback.body, 'h2 backend');
  assert.equal(fallback.response.socket?.alpnProtocol ?? 'http/1.1', 'http/1.1');
  assert.equal((await h1Get(tlsPort, { ALPNProtocols: [] })).body, 'h2 backend');
  assert.equal((await h1Get(tlsPort, { ALPNProtocols: ['legacy-http'] })).body, 'h2 backend');
  for (const chunked of [false, true]) {
    await h1ToH2Upload(tlsPort, Buffer.concat([Buffer.alloc(131072, 'u'), injection]), chunked);
  }
  const clear = track(http2.connect(`http://127.0.0.1:${clearPort}`));
  assert.equal((await get(clear)).body, 'clear h2');
  for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'PRINT']) {
    assert.equal(await clearH1Get(clearPort, method), 'clear h2');
  }
  const idle = tlsConnect({ localAddress: logAddress(), host: '127.0.0.1', port: tlsPort, servername: 'localhost', ALPNProtocols: ['h2'], rejectUnauthorized: false, signal });
  await once(idle, 'secureConnect', { signal });
  const idleClient = `${idle.localAddress}:${idle.localPort}`;
  idle.resume();
  idle.end();
  await once(idle, 'close', { signal });
  const outcomes = [
    ['ok', 'INFO', 'serve message: 200'],
    ['close', 'INFO', 'close'],
    ['malformed', 'INFO', 'no answer:'],
    ['repeat', 'INFO', 'no answer: Multiple fields for required request header: x-key'],
    ['dead', 'WARN', `no answer: cannot reach ${deadAddress}:`],
    ['dead-h2', 'WARN', `no answer: cannot reach ${deadAddress}:`],
    ['partial', 'INFO', 'response failed after start:'],
  ];
  const patch = net.connect({ host: '127.0.0.1', port: clearPort, signal });
  patch.end('GET /log-patch/ HTTP/1.1\r\nHost: example.test\r\n\r\n');
  for await (const chunk of patch) assert.fail(chunk.toString());
  const expected = [{ path: '/log-patch/', level: 'INFO', outcome: 'no answer: Response header patch changes body framing]' }];
  for (const [name, level, outcome] of outcomes) {
    for (const protocol of ['h1', 'h2']) {
      const path = `/log-${name}/${protocol}`;
      const url = `${path}?q=secret-query-value`;
      const malformed = name === 'malformed';
      const repeat = name === 'repeat';
      if (protocol === 'h1') {
        const socket = net.connect({ host: '127.0.0.1', port: clearPort, signal });
        let extra = malformed ? 'Host: secret-header-value\r\n' : '';
        if (repeat) extra = 'X-Key: secret-header-value\r\nX-Key: secret-header-value\r\n';
        socket.write(`GET ${url} HTTP/1.1\r\nHost: example.test\r\n${extra}Connection: close\r\n\r\n`);
        const chunks = [];
        for await (const chunk of socket) chunks.push(chunk);
        if (name === 'ok' || name === 'partial') assert.match(Buffer.concat(chunks).toString(), /HTTP\/1.1 200/);
        else assert.equal(chunks.length, 0);
      } else {
        const headers = malformed ? { ':authority': 'example.test', host: 'secret-header-value' } : {};
        if (repeat) headers['x-key'] = ['secret-header-value', 'secret-header-value'];
        const result = get(clear, url, 'GET', headers);
        if (name === 'ok') assert.equal((await result).body, 'clear h2');
        else if (name === 'partial') await assert.rejects(result);
        else await assert.rejects(result, malformed ? /NGHTTP2_PROTOCOL_ERROR/ : /NGHTTP2_INTERNAL_ERROR/, path);
      }
      expected.push({ path, level, outcome });
    }
  }
  const preface = Buffer.concat([Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'), Buffer.from([0, 0, 0, 4, 0, 0, 0, 0, 0])]);
  async function rawH2(frame, timeout = false) {
    const socket = net.connect({ localAddress: logAddress(), host: '127.0.0.1', port: clearPort, signal });
    await once(socket, 'connect', { signal });
    const address = `${socket.localAddress}:${socket.localPort}`;
    socket.resume();
    socket.write(Buffer.concat([preface, frame]));
    if (!timeout) socket.end();
    await once(socket, 'close', { signal });
    return address;
  }
  // A PING round trip lets the server accept the POST before the truncated DATA frame.
  const post = net.connect({ localAddress: logAddress(), host: '127.0.0.1', port: clearPort, signal });
  await once(post, 'connect', { signal });
  const postClient = `${post.localAddress}:${post.localPort}`;
  const ping = Buffer.from([0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
  const ack = Buffer.from(ping);
  ack[4] = 1;
  post.write(Buffer.concat([preface, Buffer.from([0, 0, 6, 1, 4, 0, 0, 0, 1, 0x83, 0x86, 1, 1, 97, 0x84]), ping]));
  let reply = Buffer.alloc(0);
  while (!reply.includes(ack)) reply = Buffer.concat([reply, (await once(post, 'data', { signal }))[0]]);
  post.end(Buffer.from([0, 0, 2, 0, 1, 0, 0, 0, 1, 97]));
  await once(post, 'close', { signal });
  const incomplete = [
    postClient,
    await rawH2(ping.subarray(0, 10)),
    await rawH2(Buffer.from([0, 0, 1, 1])),
    await rawH2(Buffer.from([0, 0, 1, 1, 1, 0, 0, 0, 1, 0x82])),
    await rawH2(Buffer.from([0, 0, 1, 1]), true),
  ];
  // h2 may discard a decoded request on EOF before handing it to tobaru.
  const pathBytes = Buffer.from('/early-close');
  const block = Buffer.concat([Buffer.from([0x82, 0x86, 1, 1, 97, 4, pathBytes.length]), pathBytes]);
  await rawH2(Buffer.concat([Buffer.from([0, 0, block.length, 1, 5, 0, 0, 0, 1]), block]));
  const leaving = track(http2.connect(`http://127.0.0.1:${clearPort}`, { localAddress: logAddress() }));
  await once(leaving, 'remoteSettings', { signal });
  const leavingClient = `${leaving.socket.localAddress}:${leaving.socket.localPort}`;
  leaving.goaway(http2.constants.NGHTTP2_ENHANCE_YOUR_CALM, 0, Buffer.from('frontend-marker'));
  await assert.rejects(get(clear, '/log-goaway/'));
  const closedByPeer = 'HTTP/2 connection closed by peer: ENHANCE_YOUR_CALM';
  const leavingLine = `${leavingClient} connection ended: ${closedByPeer}`;
  expected.push({ path: '/log-goaway/', level: 'INFO', outcome: `no answer: ${closedByPeer}` });
  const abandoned = track(http2.connect(`http://127.0.0.1:${clearPort}`));
  const stream = abandoned.request({ ':path': '/log-stalled/' });
  stream.on('error', () => {});
  stream.end();
  await Promise.race([pending, once(signal, 'abort').then(() => signal.throwIfAborted())]);
  await assert.rejects(get(clear, '/log-dead/limited'));
  expected.push({ path: '/log-dead/limited', level: 'INFO', outcome: 'no answer: max_backend_connections reached' });
  abandoned.destroy();
  expected.push({ path: '/log-stalled/', level: 'INFO', outcome: 'no answer:' });
  await get(clear, '/log-end');
  for (let n = 0; n < 100 && (!logs.includes('GET /log-end ') || !logs.includes('GET /log-stalled/ ') || !logs.includes(leavingLine)); n++) await delay(10, undefined, { signal });
  for (const address of incomplete) {
    const lines = logs.split('\n').filter(line => / (INFO|WARN|ERROR) /.test(line) && line.includes(address));
    const requests = lines.filter(line => line.includes('[http]'));
    assert.equal(requests.length, address === postClient ? 1 : 0, lines.join('\n'));
    if (address === postClient) assert.match(requests[0], / INFO .* POST \/ \[/);
    const connections = lines.filter(line => line.includes(' connection ended: '));
    assert.equal(connections.length, 1, lines.join('\n'));
    assert.match(connections[0], / INFO .*(Incomplete HTTP\/2 frame or header block|bytes remaining on stream)/);
  }
  assert(logs.split('\n').filter(line => line.includes(' GET /early-close ')).length <= 1);
  assert.doesNotMatch(logs, /frontend-marker|backend-marker/);
  assert(logs.includes(leavingLine));
  for (const { path, level, outcome } of expected) {
    const lines = logs.split('\n').filter(line => line.includes(` GET ${path} `));
    assert.equal(lines.length, 1, path);
    assert.match(lines[0], /\[http\] 127\.0\.0\.1:\d+ GET /);
    assert(lines[0].includes(` ${level} `) && lines[0].includes(` [${outcome}`), lines[0]);
  }
  assert.match(logs, / WARN .* GET \/untrusted\/ \[no answer: cannot reach .*invalid peer certificate: UnknownIssuer/);
  assert.doesNotMatch(logs, /secret-query-value|secret-header-value| ERROR /);
  assert.equal(logs.split('\n').filter(line => / (INFO|WARN|ERROR) /.test(line) && line.includes(idleClient)).length, 0, idleClient);
  // The same listener accepts TLS and plaintext; ClientHello read-ahead must replay intact.
  for (const scheme of ['http', 'https']) {
    const automatic = track(http2.connect(`${scheme}://127.0.0.1:${autoPort}`, { rejectUnauthorized: false, servername: 'localhost' }));
    assert.equal((await get(automatic)).body, 'automatic');
    if (scheme === 'https') assert.equal(automatic.alpnProtocol, 'h2');
    const strict = track(http2.connect(`${scheme}://127.0.0.1:${h2OnlyPort}`, { rejectUnauthorized: false, servername: 'localhost' }));
    assert.equal((await get(strict)).body, 'h2 only');
    const denied = track(http2.connect(`${scheme}://127.0.0.1:${h1OnlyPort}`, { rejectUnauthorized: false, servername: 'localhost' }));
    await assert.rejects(get(denied));
  }
  assert.equal(await clearH1Get(defaultPort, 'PRI'), 'default');
  assert.equal((await h1Get(defaultPort, { ALPNProtocols: ['h2', 'http/1.1'] })).alpn, false);
  assert.equal((await h1Get(h1OnlyPort)).alpn, 'http/1.1');
  assert.equal(await clearH1Get(autoPort), 'automatic');
  assert.equal((await h1Get(autoPort)).body, 'automatic');
  assert.equal((await h1Get(autoPort, { ALPNProtocols: [] })).body, 'automatic');
  // Negotiated H1 and absent ALPN must not sniff, even for an H1 extension named PRI.
  assert.equal((await h1Get(autoPort, { method: 'PRI' })).body, 'automatic');
  assert.equal((await h1Get(autoPort, { method: 'PRI', ALPNProtocols: [] })).body, 'automatic');
  await assert.rejects(clearH1Get(autoPort, 'PRI'));
  assert.equal(await clearH1Get(h1OnlyPort), 'h1 only');
  assert.equal((await h1Get(h1OnlyPort)).body, 'h1 only');
  assert.equal((await h1Get(h1OnlyPort, { ALPNProtocols: [] })).body, 'h1 only');
  await assert.rejects(clearH1Get(h2OnlyPort));
  await assert.rejects(h1Get(h2OnlyPort));
  await assert.rejects(h1Get(h2OnlyPort, { ALPNProtocols: [] }));
  const selected = track(http2.connect(`https://127.0.0.1:${selectionPort}`, { rejectUnauthorized: false, servername: 'localhost' }));
  assert.equal((await get(selected)).body, 'selected h2');
  assert.equal((await h1Get(selectionPort)).body, 'selected h1');
  assert.equal((await h1Get(selectionPort, { ALPNProtocols: [] })).body, 'selected h1');
  await assert.rejects(h1Get(selectionPort, { servername: 'unknown.localhost' }));
  for (const name of ['empty', 'null']) {
    for (const offered of [[], ['h2', 'http/1.1']]) {
      const result = await h1Get(selectionPort, { servername: `${name}.localhost`, ALPNProtocols: offered });
      assert.equal(result.body, `${name} alpn`);
      assert.equal(result.alpn, false);
    }
  }
  const authenticated = track(http2.connect(`https://127.0.0.1:${authPort}`, { rejectUnauthorized: false, servername: 'localhost', cert, key }));
  assert.equal((await get(authenticated)).body, 'authenticated');
  const anonymous = track(http2.connect(`https://127.0.0.1:${authPort}`, { rejectUnauthorized: false, servername: 'localhost' }));
  await assert.rejects(get(anonymous));
  assert.doesNotMatch(logs, /panicked/);
  if (peerFailure) throw peerFailure;
  console.log('HTTP/2 smoke passed: plaintext detection, protocol allowlists, derived TLS ALPN, optional TLS replay, H1 fallback, H2/H1/H2 translation, independent bidirectional upload parsing, isolation, duplex, 1xx, trailers, reuse, Unix, pins, verification, mTLS.');
} catch (error) {
  if (!retry) {
    console.error(logs);
    throw error;
  }
} finally {
  for (const session of sessions) session.destroy();
  for (const socket of sockets) socket.destroy();
  if (child && child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
  if (childClosed) await childClosed;
  await Promise.all(servers.filter(server => server.listening).map(server => new Promise(resolve => server.close(resolve))));
  rmSync(directory, { recursive: true, force: true });
}

if (retry) await import(import.meta.url + '?retry');
