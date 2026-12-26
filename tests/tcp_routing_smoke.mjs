import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { readFile, writeFile } from 'node:fs/promises';
import http2 from 'node:http2';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { Smoke, startupRetry } from './smoke/lib.mjs';

const smoke = new Smoke('tobaru-tcp-routing-');
const { signal } = smoke;
const root = smoke.directory;
let child;
let retry = false;

async function response(socket) {
  const chunks = [];
  socket.on('data', chunk => chunks.push(chunk));
  await once(socket, 'end', { signal });
  socket.destroy();
  return Buffer.concat(chunks).toString();
}

function tlsResponse(port, servername, ALPNProtocols = []) {
  return response(smoke.track(tls.connect({ host: '127.0.0.1', port, servername, ALPNProtocols, rejectUnauthorized: false })));
}

async function tlsClient(port, options = {}) {
  const [socket, client] = await smoke.connect(port);
  const secure = tls.connect({ socket, servername: 'secure.example', rejectUnauthorized: false, ...options });
  return { client, result: response(smoke.track(secure)) };
}

try {
  // The other smoke tests use EC keys.
  const { certPath, keyPath, cert, key } = smoke.certificate('server', ['rsa:2048']);
  const clientCertificates = {};
  const clientExtensionsPath = path.join(root, 'client-extensions.cnf');
  await writeFile(clientExtensionsPath, 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n');
  for (const name of ['trusted', 'untrusted']) {
    const caPath = path.join(root, `${name}-ca.pem`);
    const caKeyPath = path.join(root, `${name}-ca-key.pem`);
    const clientCertPath = path.join(root, `${name}-client.pem`);
    const clientKeyPath = path.join(root, `${name}-client-key.pem`);
    const csrPath = path.join(root, `${name}-client.csr`);
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
      '-nodes', '-keyout', caKeyPath, '-out', caPath, '-days', '1', '-subj', `/CN=${name} CA`], { stdio: 'ignore' });
    execFileSync('openssl', ['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
      '-keyout', clientKeyPath, '-out', csrPath, '-subj', `/CN=${name} client`], { stdio: 'ignore' });
    execFileSync('openssl', ['x509', '-req', '-in', csrPath, '-CA', caPath, '-CAkey', caKeyPath,
      '-CAcreateserial', '-out', clientCertPath, '-days', '1', '-extfile', clientExtensionsPath], { stdio: 'ignore' });
    clientCertificates[name] = { cert: await readFile(clientCertPath), key: await readFile(clientKeyPath) };
  }
  const trustedCaPath = path.join(root, 'trusted-ca.pem');
  let rawConnections = 0;
  const rawServer = tls.createServer({ cert, key }, socket => socket.end('raw'));
  rawServer.on('connection', () => rawConnections++);
  const rawPort = await smoke.listen(rawServer);
  const passPort = await smoke.listen(tls.createServer({ cert, key, ALPNProtocols: ['h2', 'http/1.1'] }, socket => socket.end('passthrough')));
  const plainPort = await smoke.listen(net.createServer(socket => socket.end('plain')));
  const fallbackFirstBytes = [];
  const fallbackPort = await smoke.listen(net.createServer(socket => socket.once('data', bytes => {
    fallbackFirstBytes.push(bytes[0]);
    socket.end(bytes);
  })));
  const configs = [];
  async function listener(targets) {
    const port = await smoke.reservePort();
    configs.push({ address: `0.0.0.0:${port}`, transport: 'tcp', iptables: false, targets });
    return port;
  }
  const raw = (port = rawPort, allowlist = '127.0.0.0/8') => ({ allowlist, location: `127.0.0.1:${port}` });
  const pass = (name, protocols, allowlist = '127.0.0.1/32') => ({
    ...raw(passPort, allowlist),
    server_tls: { mode: 'passthrough', sni_hostnames: name, alpn_protocols: protocols },
  });
  const terminate = (name, extra = {}) => ({
    ...raw(plainPort, '127.0.0.1/32'),
    server_tls: { cert: certPath, key: keyPath, sni_hostnames: name, ...extra },
  });
  const http = {
    allowlist: '127.0.0.1/32',
    default_http_action: { type: 'serve-message', status_code: 200, content: 'http-shadow' },
  };

  // Keeps a source port occupied without a listener to accept backend connections.
  const deadPort = await smoke.closedPort(fallbackPort);
  const deadRaw = await listener([raw(deadPort)]);
  const deadAddress = `127.0.0.1:${deadPort}`;
  const deadHttp = await listener([{
    allowlist: '127.0.0.0/8', http_protocols: ['http1', 'http2'],
    default_http_action: { type: 'forward', location: deadAddress },
    http_paths: {
      '/http2/': { http_action: { type: 'forward', upstream_protocol: 'http2', location: deadAddress } },
    },
  }]);
  const deadPass = await listener([{ ...pass('dead.example', undefined, '127.0.0.0/8'), location: `127.0.0.1:${deadPort}` }]);
  const mainPort = await listener([
    raw(), pass('specific.example', ['h2']), terminate('secure.example'),
  ]);
  const catchAllPort = await listener([
    raw(), terminate(['any', 'none']), pass('specific.example', ['h2']),
  ]);
  const ancestorsPort = await listener([
    raw(), pass('any', ['h2']), pass('.example.com', ['http/1.1']),
    pass('api.example.com', undefined, '192.0.2.1/32'), pass('api.example.com', ['private']),
  ]);
  const rawOverridePort = await listener([
    pass(['any', 'none'], undefined, '127.0.0.0/8'), raw(plainPort, '127.0.0.1/32'),
  ]);
  const httpShadowPort = await listener([http, raw()]);
  const authPort = await listener([
    raw(), { ...terminate('secure.example', { client_fingerprints: ['00'.repeat(32)] }), allowlist: '127.0.0.0/8' },
  ]);
  const caAuthPort = await listener([{
    ...terminate('secure.example', { client_ca_certs: [trustedCaPath] }), allowlist: '127.0.0.0/8',
  }]);
  const modeTiePort = await listener([terminate('secure.example'), pass('secure.example')]);
  const rawTiePort = await listener([raw(plainPort, '127.0.0.1/32'), raw(rawPort, '127.0.0.1/32')]);
  const halfClosePort = await listener([raw(plainPort), pass('specific.example')]);
  const malformedPort = await listener([raw(fallbackPort), pass('specific.example')]);
  const optionalPort = await listener([{
    ...terminate('secure.example', { optional: true }), location: `127.0.0.1:${fallbackPort}`,
  }]);
  const mixedFamilyPorts = [];
  const mixedFamilyTiePorts = [];
  mixedFamilyTiePorts.push(await listener([raw(plainPort, 'all'), raw(rawPort, '::ffff:0:0/80')]));
  for (const broad of ['all', '::/0']) {
    for (const [rawMask, tlsMask] of [['0.0.0.0/0', broad], [broad, '0.0.0.0/0']]) {
      mixedFamilyPorts.push(await listener([
        raw(rawPort, rawMask), pass('specific.example', undefined, tlsMask),
      ]));
      mixedFamilyPorts.push(await listener([
        { ...pass('any', undefined, rawMask), location: `127.0.0.1:${rawPort}` },
        pass('specific.example', undefined, tlsMask),
      ]));
      mixedFamilyTiePorts.push(await listener([raw(plainPort, rawMask), raw(rawPort, tlsMask)]));
    }
  }
  const configPath = path.join(root, 'routes.json');
  await writeFile(configPath, JSON.stringify(configs));
  await smoke.releasePorts();
  child = await smoke.start(configPath, configs.length);

  assert.equal(await tlsResponse(mainPort, 'qa.snailcdn.com', ['http/1.1']), 'raw');
  assert.equal(await tlsResponse(mainPort, 'specific.example', ['h2']), 'passthrough');
  assert.equal(await tlsResponse(mainPort, 'specific.example', ['http/1.1']), 'raw');
  assert.equal(await tlsResponse(mainPort, 'secure.example'), 'plain');
  assert.equal(await tlsResponse(mainPort, undefined), 'raw');
  assert.equal(await tlsResponse(catchAllPort, 'other.example'), 'plain');
  const invalidSni = smoke.track(tls.connect({
    host: '127.0.0.1', port: catchAllPort, servername: 'app.0xff', rejectUnauthorized: false,
  }));
  await assert.rejects(once(invalidSni, 'secureConnect', { signal }),
    error => error.code === 'ECONNRESET' || /illegal parameter/i.test(error.message));
  assert.equal(await tlsResponse(ancestorsPort, 'app.0xff', ['h2']), 'passthrough');
  assert.equal(await tlsResponse(catchAllPort, undefined), 'plain');
  assert.equal(await tlsResponse(catchAllPort, 'specific.example', ['h2']), 'passthrough');
  assert.equal(await tlsResponse(ancestorsPort, 'api.example.com', ['h2']), 'passthrough');
  assert.equal(await tlsResponse(ancestorsPort, 'api.example.com', ['http/1.1']), 'passthrough');
  assert.equal(await tlsResponse(ancestorsPort, 'example.com', ['http/1.1']), 'passthrough');
  assert.equal(await tlsResponse(ancestorsPort, 'api.example.com'), 'raw');
  assert.equal(await tlsResponse(httpShadowPort, 'qa.snailcdn.com'), 'raw');
  assert.equal(await tlsResponse(modeTiePort, 'secure.example'), 'plain');
  for (const port of mixedFamilyPorts) {
    assert.equal(await tlsResponse(port, 'specific.example'), 'passthrough');
  }

  // A narrower raw route must not wait for ClientHello, even with a TLS catch-all.
  for (const port of [rawOverridePort, rawTiePort, ...mixedFamilyTiePorts]) {
    const socket = smoke.track(net.connect(port, '127.0.0.1'));
    socket.setTimeout(1000, () => socket.destroy(new Error('raw route waited for ClientHello')));
    assert.equal(await response(socket), 'plain');
  }
  const halfClosed = smoke.track(net.connect(halfClosePort, '127.0.0.1'));
  halfClosed.end();
  assert.equal(await response(halfClosed), 'plain', 'empty half-close must reach the raw fallback');
  const httpSocket = smoke.track(net.connect(httpShadowPort, '127.0.0.1'));
  httpSocket.write('GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');
  assert.match(await response(httpSocket), /http-shadow/);
  const malformed = Buffer.from([0x17, 3, 3, 0, 1, 0, 65, 66, 67]);
  for (const port of [malformedPort, optionalPort]) {
    const socket = smoke.track(net.connect(port, '127.0.0.1'));
    socket.write(malformed);
    assert.equal(await response(socket), malformed.toString());
  }
  const beforeOptional = fallbackFirstBytes.length;
  await assert.rejects(tlsResponse(optionalPort, 'other.example'));
  assert.equal(fallbackFirstBytes.length, beforeOptional + 1);
  assert.equal(fallbackFirstBytes.at(-1), 0x16, 'optional raw target did not receive the unmatched ClientHello');
  const before = rawConnections;
  const failedTls = await tlsClient(authPort);
  await assert.rejects(failedTls.result);
  await delay(50, undefined, { signal });
  assert.equal(rawConnections, before, 'failed client authentication reached raw fallback');

  const acceptedCa = await tlsClient(caAuthPort, clientCertificates.trusted);
  assert.equal(await acceptedCa.result, 'plain');
  const untrustedCa = await tlsClient(caAuthPort, clientCertificates.untrusted);
  await assert.rejects(untrustedCa.result);
  const anonymousCa = await tlsClient(caAuthPort);
  await assert.rejects(anonymousCa.result);

  const [direct, directClient] = await smoke.connect(deadRaw);
  assert.equal(await response(direct), '');
  const expected = [directClient];
  for (const upstream of ['http1', 'http2']) {
    const h1Path = `/${upstream}/dead-h1`;
    const h2Path = `/${upstream}/dead-h2`;
    const [h1, h1Client] = await smoke.connect(deadHttp);
    h1.write(`GET ${h1Path} HTTP/1.1\r\nHost: localhost\r\n\r\n`);
    assert.equal(await response(h1), '');
    const [socket, h2Client] = await smoke.connect(deadHttp);
    const h2 = smoke.track(http2.connect('http://localhost', { createConnection: () => socket }));
    expected.push(`[http] ${h1Client} GET ${h1Path} [no answer:`, `[http] ${h2Client} GET ${h2Path} [no answer:`);
    const request = h2.request({ ':path': h2Path });
    await once(request, 'close', { signal }).catch(error => assert.equal(error.code, 'ERR_HTTP2_STREAM_ERROR'));
    assert.equal(request.rstCode, http2.constants.NGHTTP2_INTERNAL_ERROR);
    h2.close();
  }
  const passed = await tlsClient(deadPass, { servername: 'dead.example' });
  expected.push(passed.client);
  await passed.result.then(body => assert.equal(body, ''), error => assert.equal(error.code, 'ECONNRESET'));
  const [reset, resetClient] = await smoke.connect(deadPass);
  reset.resetAndDestroy();
  await once(reset, 'close', { signal });
  await tlsResponse(deadPass, 'unmatched.example', ['h2', 'test-protocol\n' + 'a'.repeat(200)]).then(
    body => assert.equal(body, ''), error => assert.equal(error.code, 'ECONNRESET'));
  await tlsResponse(deadPass, 'no-alpn.example').then(
    body => assert.equal(body, ''), error => assert.equal(error.code, 'ECONNRESET'));
  const warning = `cannot reach ${deadAddress}:`;
  await smoke.wait(child, `six ${warning} warnings and SNI mismatch logs for unmatched.example and no-alpn.example`, logs =>
    logs.split(warning).length >= 7 && logs.includes('unmatched.example') && logs.includes('no-alpn.example'), 'logs');
  // A client can reuse the port of the dead backend, so its own address does not count.
  const failures = smoke.entries(child, deadAddress).filter(line =>
    line.replace(/^(\[[^\]]+\] (?:\[http\] )?)127\.0\.0\.1:\d+ /, '$1').includes(deadAddress));
  assert.equal(failures.length, 6);
  for (const start of expected) {
    const lines = failures.filter(line => line.includes(`] ${start} ${warning}`));
    assert.equal(lines.length, 1, `${start}\n${failures.join('\n')}`);
    assert.match(lines[0], / WARN /);
    assert.equal(lines[0].split(deadAddress).length, 2, lines[0]);
  }
  assert.deepEqual(smoke.entries(child, resetClient), []);
  assert.equal(child.logs.split('\n').filter(line => line.includes(acceptedCa.client) && line.includes('TLS handshake failed')).length, 0);
  for (const { client } of [failedTls, untrustedCa, anonymousCa]) {
    await smoke.waitForLog(child, `${client} TLS handshake failed:`);
    const lines = smoke.entries(child, client);
    assert.equal(lines.length, 1, client);
    assert.match(lines[0], / INFO .*TLS handshake failed:/);
  }
  assert.match(child.logs, / INFO .*no matching TLS target for SNI: no-alpn\.example, ALPN: -$/m);
  const unmatched = child.logs.split('\n').find(line => line.includes('unmatched.example'));
  assert.match(unmatched, / INFO .*no matching TLS target for SNI: unmatched\.example, ALPN: h2, test-protocol\\na+$/);
  assert.equal(unmatched.slice(unmatched.indexOf('SNI:')).length, 200);
  assert.doesNotMatch(child.logs, / ERROR /);
  console.log('TCP routing smoke passed: raw TLS fallback, specific routes, competing catch-alls, IP/SNI/ALPN precedence, mixed-family catch-alls, absent SNI/ALPN, wildcard fallback, HTTP isolation, server-first raw overrides, optional TLS migration, byte replay, and terminal fingerprint/CA authentication failures.');
} catch (error) {
  retry = startupRetry(error, !new URL(import.meta.url).search);
  if (!retry) {
    if (child) console.error(child.logs);
    throw error;
  }
} finally {
  await smoke.cleanup();
}

if (retry) await import(import.meta.url + '?retry');
