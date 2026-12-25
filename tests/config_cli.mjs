import { once } from 'node:events';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

const binary = resolve(process.argv[2] ?? 'target/debug/tobaru');
execFileSync(binary, ['-t', '1', '--dry-run', 'examples/first-config.yml'], { timeout: 5000 });
for (const scheme of ['tcp', 'udp']) {
  for (const [host, exposed] of [
    ['127.0.0.1', false], ['127.2.3.4', false], ['[::1]', false],
    ['[::ffff:127.0.0.1]', false], ['localhost', false],
    ['0.0.0.0', true], ['[::]', true], ['192.0.2.1', true],
    ['[2001:db8::1]', true], ['[::ffff:192.0.2.1]', true],
  ]) {
    const result = spawnSync(binary, ['--dry-run', `${scheme}://${host}:9000?target=192.0.2.123:8123`], {
      encoding: 'utf8', timeout: 5000, env: { ...process.env, RUST_LOG: 'warn' },
    });
    assert.equal(result.status, 0, `${scheme}://${host}: ${result.stderr}`);
    const warnings = result.stderr.split('\n').filter(line => line.includes('allows all source addresses'));
    assert.equal(warnings.length, exposed ? 1 : 0, `${scheme}://${host}: ${result.stderr}`);
    assert(!warnings.join('\n').includes('192.0.2.123'), 'warning leaked destination');
    if (exposed) assert(warnings[0].includes('built-in firewall rules disabled'));
  }
}

const tmp = join(homedir(), 'tmp');
mkdirSync(tmp, { recursive: true });
const root = mkdtempSync(join(tmp, 'tobaru-cidr-config-'));
try {
  const configPath = join(root, 'config.json');
  const cert = join(root, 'cert.pem');
  const key = join(root, 'key.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
    '-out', cert, '-days', '1', '-subj', '/CN=localhost'], { stdio: 'ignore', timeout: 10_000 });

  function checkStrictConfig() {
    const target = { allowlist: 'all', location: 'localhost:80' };
    const listener = { address: '127.0.0.1:8443', target };
    for (const http_protocols of [undefined, ['http1']]) {
      writeFileSync(configPath, JSON.stringify([{ ...listener, target: {
        allowlist: 'all', http_protocols, server_tls: { cert, key, alpn_protocols: ['h2'] },
        default_http_action: 'close',
      } }]));
      const result = spawnSync(binary, ['--dry-run', configPath], { encoding: 'utf8', timeout: 5000 });
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, /http_protocols/);
    }
    for (const [config, expected] of [
      [{ ...listener, target: { ...target, server_tls: { cert, key, client_fingerprnts: [] } } },
        /client_fingerprnts.*target.server_tls.*127\.0\.0\.1:8443.*expected one of.*client_fingerprints/],
      [{ ...listener, target: { ...target, location: 'bad host:80' } }, /Invalid net address/],
      [{ ...listener, target: { allowlist: 'all', default_http_action: {
        type: 'forward', location: 'localhost:80', replacement_path: '/a b',
      } } }, /replacement_path.*whitespace/],
      [{ ...listener, typo1: true, typo2: false }, /unknown key `typo1`.*; unknown key `typo2`/],
      [{ ...listener, targets: [target] }, /target.*repeats.*targets/],
      [{ ...listener, target: { ...target, http_paths: {} } }, /location.*expected one of.*default_http_action/],
    ]) {
      writeFileSync(configPath, JSON.stringify([config]));
      const result = spawnSync(binary, ['--dry-run', configPath], { encoding: 'utf8', timeout: 5000 });
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, expected);
    }
    writeFileSync(configPath, JSON.stringify([{ ...listener, transport: 'udp',
      target: { allowlist: 'all', addresses: ['127.0.0.1:53'] } }]));
    const result = spawnSync(binary, ['--dry-run', configPath], { encoding: 'utf8', timeout: 5000 });
    assert.equal(result.status, 0, result.stderr);
    assert.doesNotMatch(result.stderr, /addresses is deprecated/);
  }

  function checkDuplicateAndTunnelErrors() {
    const dryRun = input => {
      writeFileSync(configPath, input);
      const result = spawnSync(binary, ['-t', '1', '--dry-run', configPath], { encoding: 'utf8', timeout: 5000 });
      assert.equal(result.status, 1, result.stderr);
      return result.stderr;
    };
    const repeated = '[{"targets":[{"server_tls":{"cert":"a","cert":"b"}}],"address":"127.0.0.1:9443"}]';
    assert.match(dryRun(repeated), /duplicate key `cert` at line 1 column \d+/);
    const object = '{"address":"localhost:80",\n  "address":"localhost:81"}';
    assert.match(dryRun(object), /duplicate key `address` at line 2 column 11/);
    assert.match(dryRun(`// first\n[\n  // listener\n${object}\n]`), /duplicate key `address` at line 5 column 11/);
    const invalid = join(root, 'invalid.pem');
    for (const [field, contents] of [
      ['cert', 'invalid'], ['key', 'invalid'],
      ['cert', '-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n'],
      ['key', '-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n'],
    ]) {
      writeFileSync(invalid, contents);
      const tls = { cert, key, [field]: invalid };
      for (const [block, config] of [
        ['server_tls', { tunnel_server: 'edge', address: '127.0.0.1:7443', server_tls: tls,
          peers: { home: { client_fingerprints: ['ab'.repeat(32)], services: ['web'] } } }],
        ['client_tls', { tunnel_client: 'home', server: 'localhost:7443', client_tls: tls,
          services: { web: { location: 'localhost:80' } } }],
      ]) {
        const error = dryRun(JSON.stringify([config]));
        assert(error.includes(`${block}.${field} (${invalid})`), error);
        assert(!error.includes(field === 'key' ? cert : key), error);
      }
    }
  }

  function checkFingerprintErrors() {
    const target = { allowlist: 'all', location: 'localhost:80' };
    const tls = { cert, key };
    const listener = { address: '127.0.0.1:0' };
    const client_tls = { ...tls, server_fingerprints: ['invalid'] };
    for (const [field, config] of [
      ['client_fingerprints', { ...listener, target: { ...target, server_tls: { ...tls, client_fingerprints: ['invalid'] } } }],
      ['server_fingerprints', { ...listener, target: { ...target, location: { address: target.location, client_tls } } }],
      ['client_fingerprints', { ...listener, tunnel_server: 'edge', server_tls: tls,
        peers: { home: { client_fingerprints: ['invalid'], services: ['web'] } } }],
      ['server_fingerprints', { tunnel_client: 'home', server: 'localhost:7443', client_tls,
        services: { web: { location: 'localhost:80' } } }],
    ]) {
      writeFileSync(configPath, JSON.stringify([config]));
      const result = spawnSync(binary, ['-t', '1', '--dry-run', configPath], { encoding: 'utf8', timeout: 5000 });
      assert.equal(result.status, 1, result.stderr);
      assert(result.stderr.includes(field), result.stderr);
      assert(!result.stderr.includes(cert) && !result.stderr.includes(key), result.stderr);
    }
  }

  async function checkRejectedReload() {
    const save = (content, extra = {}) => writeFileSync(configPath, JSON.stringify([{ address: '127.0.0.1:0',
      target: { allowlist: 'all', ...extra, default_http_action: { type: 'serve-message', status_code: 200, content } },
    }]));
    save('original');
    const empty = join(root, 'empty.yml');
    const missing = spawnSync(binary, ['-t', '1', configPath, empty], { encoding: 'utf8', timeout: 5000 });
    assert.equal(missing.status, 1, missing.stderr);
    assert(missing.stderr.includes(empty), missing.stderr);
    const nullJson = join(root, 'null.json');
    writeFileSync(nullJson, 'null');
    const rejected = spawnSync(binary, ['-t', '1', '--dry-run', configPath, nullJson], { encoding: 'utf8', timeout: 5000 });
    assert.equal(rejected.status, 1, rejected.stderr);
    assert.match(rejected.stderr, /null\.json.*invalid type: null, expected a sequence/);
    for (const text of ['', 'null', '~', '# optional entries\n', '---\n# empty\n', '\uFEFF# empty\n', '---\n# empty\n...\n']) {
      writeFileSync(empty, text);
      const result = spawnSync(binary, ['-t', '1', '--dry-run', configPath, empty], { encoding: 'utf8', timeout: 5000 });
      assert.equal(result.status, 0, result.stderr);
    }
    const child = spawn(binary, ['-t', '1', configPath, empty], {
      timeout: 15000, killSignal: 'SIGKILL', env: { ...process.env, RUST_LOG: 'info' },
    });
    const closed = once(child, 'close');
    let logs = '';
    const waitFor = async pattern => {
      while (!pattern.test(logs)) {
        assert(child.exitCode === null && child.signalCode === null, logs);
        await new Promise(resolve => setTimeout(resolve, 25));
      }
    };
    child.stdout.on('data', data => { logs += data; });
    child.stderr.on('data', data => { logs += data; });
    try {
      const listening = /Listening \(TCP\): (127\.0\.0\.1:\d+)\r?\n/;
      await waitFor(listening);
      const [, address] = logs.match(listening);
      const read = async () => (await fetch(`http://${address}/`, {
        headers: { Connection: 'close' }, signal: AbortSignal.timeout(3000),
      })).text();
      assert.equal(await read(), 'original');
      save('replacement', { http_pathz: {} });
      await waitFor(/Config reload rejected/);
      assert.match(logs, /http_pathz/);
      logs = '';
      rmSync(empty);
      await waitFor(/Config reload rejected/);
      assert(logs.includes(empty), logs);
      assert.equal(await read(), 'original');
    } finally {
      child.kill('SIGKILL');
      await closed;
    }
  }

  checkFingerprintErrors();
  checkStrictConfig();
  checkDuplicateAndTunnelErrors();
  await checkRejectedReload();

  function check(config, duplicate = false) {
    writeFileSync(configPath, JSON.stringify(config));
    const result = spawnSync(binary, ['-t', '1', '--dry-run', configPath], {
      encoding: 'utf8', timeout: 5000, env: { ...process.env, RUST_LOG: 'warn' },
    });
    const context = `${JSON.stringify(config)}\n${result.stderr}`;
    assert.ifError(result.error);
    assert.doesNotMatch(result.stderr, /panicked/, context);
    assert.equal(result.status, duplicate ? 1 : 0, context);
    if (duplicate) assert.match(result.stderr, /duplicated/, context);
  }

  const firewallLog = join(root, 'firewall.log');
  const firewallBin = join(root, 'bin');
  mkdirSync(firewallBin);
  for (const command of ['iptables', 'ip6tables']) {
    writeFileSync(join(firewallBin, command), `#!/bin/sh
printf '%s' "\${0##*/}" >> "$FIREWALL_LOG"
printf ' %s' "$@" >> "$FIREWALL_LOG"
printf '\\n' >> "$FIREWALL_LOG"
`, { mode: 0o755 });
  }

  async function checkFirewall(config, expectedSource) {
    writeFileSync(configPath, JSON.stringify([config]));
    writeFileSync(firewallLog, '');
    const child = spawn(binary, ['-t', '1', configPath], {
      timeout: 5000, killSignal: 'SIGKILL',
      env: { ...process.env, PATH: firewallBin, FIREWALL_LOG: firewallLog, RUST_LOG: 'warn' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const closed = new Promise(resolve => child.once('close', resolve));
    let output = '';
    let errors = '';
    child.stderr.on('data', data => { errors += data; });
    try {
      await new Promise((resolve, reject) => {
        child.stdout.on('data', data => {
          output += data;
          if (output.includes(`Listening (${config.transport.toUpperCase()})`)) resolve();
        });
        child.once('error', reject);
        child.once('exit', (code, signal) => reject(new Error(`Startup failed: ${code}/${signal}\n${errors}`)));
      });
      const commands = readFileSync(firewallLog, 'utf8').trim().split('\n').map(line => line.split(' '));
      const context = `${JSON.stringify(config)}\n${JSON.stringify(commands)}`;
      const accepts = commands.filter(args => args[0] === 'iptables' && args.includes('ACCEPT'));
      assert.deepEqual(accepts.map(args => args[args.indexOf('-s') + 1]),
        expectedSource === null ? [] : [expectedSource], context);
      for (const command of ['iptables', 'ip6tables']) {
        assert.equal(commands.filter(args => args[0] === command && args.includes('DROP')).length, 1, context);
      }
      assert.equal(commands.filter(args => args[0] === 'ip6tables' && args.includes('ACCEPT')).length, 1, context);
      assert(commands.filter(args => args.includes('-A'))
        .every(args => args[args.indexOf('--protocol') + 1] === config.transport), context);
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      await closed;
    }
  }

  const accepted = [
    ['192.0.2.123/26'],
    ['2001:db8:1234:5678:ffff::1/65'],
    ['192.0.2.1/32', '192.0.2.200/24'],
    ['192.0.2.200/24', '192.0.2.1/32'],
    ['2001:db8::1/128', '2001:db8::ffff/64'],
    ['2001:db8::ffff/64', '2001:db8::1/128'],
    ['all', '0.0.0.0/0'],
  ];
  const duplicates = [
    ['192.0.2.123/26', '192.0.2.64/26'],
    ['192.0.2.123/26', '::ffff:192.0.2.64/122'],
    ['2001:db8:1234:5678:ffff::1/65', '2001:db8:1234:5678:8000::/65'],
  ];
  for (const [transport, serverTls] of [
    ['tcp', undefined],
    ['tcp', { mode: 'passthrough' }],
    ['tcp', { cert, key }],
    ['udp', undefined],
  ]) {
    const target = allowlist => ({ allowlist, location: '127.0.0.1:9', server_tls: serverTls });
    const server = targets => ({ address: '0.0.0.0:0', transport, iptables: false, targets });
    for (const grouped of [false, true]) {
      const config = allowlist => grouped
        ? [{ group: 'clients', ip_masks: allowlist }, server([target('clients')])]
        : [server([target(allowlist)])];
      for (const allowlist of accepted) check(config(allowlist));
      for (const pair of duplicates) {
        check(config(pair), true);
        check(config([...pair].reverse()), true);
      }
    }
    for (const pair of duplicates) {
      check([server(pair.map(target))], transport === 'udp');
    }
    for (const [allowlist, expectedSource] of [
      ['::ffff:192.0.2.123/81', '0.0.0.0/0'],
      ['::ffff:192.0.2.123/95', '0.0.0.0/0'],
      ['::ffff:192.0.2.123/80', '0.0.0.0/0'],
      ['::ffff:192.0.2.123/96', '0.0.0.0/0'],
      ['::ffff:192.0.2.123/97', '128.0.0.0/1'],
      ['::ffff:192.0.2.123/122', '192.0.2.64/26'],
      ['192.0.2.123/26', '192.0.2.64/26'],
      ['all', '0.0.0.0/0'],
      ['2001:db8::1234/64', null],
      ['0:0:0:0:0:ff:c000:27b/88', null],
      ['::192.0.2.123/122', null],
      ['::1/128', null],
    ]) {
      await checkFirewall({ ...server([target(allowlist)]), iptables: true }, expectedSource);
    }
  }
  await checkFirewallCleanup(binary, root);
} finally {
  rmSync(root, { recursive: true, force: true });
}
console.log('Configuration CLI checks passed');

// Checks the firewall cleanup options against stub iptables and ip6tables commands that keep
// the INPUT chain in a file per command. The stubs' directory is the binary's whole PATH.
async function checkFirewallCleanup(binary, root) {
  const bin = join(root, 'cleanup-bin');
  const state = join(root, 'cleanup-state');
  const log = join(root, 'cleanup.log');
  const config = join(root, 'cleanup.json');
  const all = '--clear-iptables-all';
  const matching = '--clear-iptables-matching';
  const inserted = ['-p', 'tcp', '-m', 'multiport', '--dports', '22', '-j', 'f2b-sshd'];
  const rawFor = middle => [
    '-A INPUT -j "blue',
    '-A INPUT -i "a -o "b -g "c',
    '-A INPUT -i eth"0 -j ACCEPT',
    '-A INPUT -j foreign-chain\\',
    '-A INPUT -m comment --comment "two-line',
    'comment" -j ACCEPT',
    '-A INPUT -m comment --comment "three-line',
    middle,
    'end" -j ACCEPT',
  ];
  const raw = {
    iptables: rawFor('-A INPUT -p tcp -m tcp --dport 8080 -j DROP -m comment --comment tobaru-rs'),
    ip6tables: rawFor('-A INPUT -p tcp -m tcp --dport 9000 -j DROP -m comment --comment tobaru-rs'),
  };
  // Hooks select calls by event and occurrence, such as list:1.
  const stub = String.raw`'use strict';
const { appendFileSync, readFileSync, writeFileSync } = require('node:fs');
const { basename, join } = require('node:path');
const name = basename(process.argv[1]);
const file = join(process.env.FIREWALL_STATE, name + '.json');
const state = JSON.parse(readFileSync(file, 'utf8'));
const args = process.argv.slice(2);
const command = args[0] === '--wait' ? args.slice(2) : args;
const [flag, chain, ...spec] = command;
const event = { '-A': 'append', '-D': 'delete', '-S': 'list' }[flag];
const fail = (message, status = 2) => { console.error(name + ': ' + message); process.exit(status); };
appendFileSync(process.env.FIREWALL_LOG, name + ' ' + args.join(' ') + '\n');
if (!event || chain !== 'INPUT' || /^\d+$/.test(spec[0])) fail('unsupported arguments ' + command.join(' '), 3);
state.calls ??= {};
const nth = state.calls[event] = (state.calls[event] ?? 0) + 1;
const hooked = kind => (process.env['FIREWALL_' + kind] ?? '').split(',').includes(event + ':' + nth);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const inserted = ${JSON.stringify(inserted)};
const raw = ${JSON.stringify(raw)};
const comment = rule => {
  for (let i = 0; i + 3 < rule.length; i++) {
    if (rule[i] === '-m' && rule[i + 1] === 'comment' && rule[i + 2] === '--comment') return rule[i + 3];
  }
};
const target = rule => rule[rule.indexOf('-j') + 1];
const owned = rule => state.owned.includes(comment(rule));
const accepts = () => state.rules.filter(rule => owned(rule) && target(rule) === 'ACCEPT').length;
state.initialAccepts ??= accepts();
const quote = value => /^[A-Za-z0-9_-]+$/.test(value) ? value : '"' + value.replace(/["\\']/g, '\\$&') + '"';
const remove = index => { if (index >= 0) state.rules.splice(index, 1); };
if (hooked('FAIL')) fail(event === 'list' ? 'Permission denied (you must be root)' : 'Lock wait timed out', 4);
if (event === 'append') {
  state.rules.push(spec);
} else if (event === 'list') {
  const listed = state.rules.map(rule => '-A INPUT ' + rule.map((v, i) => rule[i - 1] === '-j' ? v : quote(v)).join(' '));
  if (hooked('INSERT')) state.rules.unshift(inserted);
  if (hooked('REMOVE')) remove(state.rules.findIndex(rule => comment(rule) === process.env.FIREWALL_VICTIM));
  console.log(['-P INPUT ACCEPT', ...raw[name], ...listed].join('\n'));
  if (hooked('MALFORMED')) console.log('-A INPUT -m recent --name "x -j ACCEPT');
  if (process.env.FIREWALL_NOTICE) console.error(process.env.FIREWALL_NOTICE);
} else {
  if (hooked('INSERT')) state.rules.unshift(inserted);
  if (hooked('REMOVE')) remove(state.rules.findIndex(rule => same(rule, spec)));
  const index = state.rules.findIndex(rule => same(rule, spec));
  if (index < 0) {
    writeFileSync(file, JSON.stringify(state));
    fail('Bad rule');
  }
  state.rules.splice(index, 1);
  if (state.rules.some(rule => owned(rule) && target(rule) === 'DROP') && accepts() < state.initialAccepts) {
    fail('ACCEPT removed while DROP remains', 5);
  }
}
writeFileSync(file, JSON.stringify(state));
`;
  mkdirSync(bin);
  mkdirSync(state);
  for (const command of ['iptables', 'ip6tables']) {
    writeFileSync(join(bin, command), '#!' + process.execPath + '\n' + stub, { mode: 0o755 });
    writeFileSync(join(state, command + '.json'), JSON.stringify({ rules: [], owned: [] }));
    // Proves that PATH resolves the command to the stub before the binary is given the same PATH.
    assert.equal(execFileSync(command, ['-S', 'INPUT'], {
      encoding: 'utf8', env: { PATH: bin, FIREWALL_LOG: log, FIREWALL_STATE: state },
    }), ['-P INPUT ACCEPT', ...raw[command]].join('\n') + '\n');
  }
  writeFileSync(config, JSON.stringify(['127.0.0.1:8080', '127.0.0.2:8080', '[::]:9000'].map(address => ({
    address, transport: 'tcp', use_iptables: true, targets: [{ allowlist: 'all', location: '127.0.0.1:9' }],
  }))));

  const port = address => Number(address.slice(address.lastIndexOf(':') + 1));
  const tcp = address => ['-p', 'tcp', '-m', 'tcp', '--dport', String(port(address))];
  const own = (address, comment, ...rest) => [...tcp(address), ...rest, '-m', 'comment', '--comment', comment];
  // Each entry pairs a rule with the options that clear it: 0 none, 1 --clear-iptables-all, 2 both.
  const chain = (address, other, source, unconfigured) => [
    [0, ['-p', 'udp', '-m', 'udp', '--dport', '53', '-j', 'ACCEPT']],
    [0, own(address, 'ssh', '-j', 'ACCEPT')],
    [0, [...tcp(address), '-m', 'string', '--string', 'tobaru-rs@' + address, '-j', 'DROP']],
    [0, [...tcp(address), '-m', 'string', '--string', 'say "hi" \\ \'tobaru-rs@' + address, '-j', 'DROP']],
    [2, own(address, 'tobaru-rs@' + address, '-s', source, '-j', 'ACCEPT')],
    [2, own(address, 'tobaru-rs@' + address, '-m', 'string', '--string', '--comment', '-j', 'DROP')],
    [2, own(address, 'tobaru-rs@' + other, '-j', 'team"blue"')],
    [1, own(unconfigured, 'tobaru-rs@' + unconfigured, '-j', 'DROP')],
    [1, own(address, 'tobaru-rs', '-j', 'DROP')],
    [0, own(address, 'tobaru-rs@' + address + '-extra', '-j', 'DROP')],
    [0, own(address, 'tobaru-rsx@' + address, '-j', 'DROP')],
    [0, own(address, 'tobaru-rs@', '-j', 'DROP')],
    [0, own(address, 'tobaru-rs@localhost:8080', '-j', 'DROP')],
    [0, ['-j', 'REJECT']],
  ];
  const chains = {
    iptables: chain('127.0.0.1:8080', '[::]:9000', '192.0.2.0/24', '192.0.2.1:18080'),
    ip6tables: chain('[::]:9000', '127.0.0.1:8080', '2001:db8::/32', '[2001:db8::1]:19000'),
  };
  const second = '127.0.0.2:8080';
  const firstDrop = chains.iptables.findIndex(([owner, rule]) => owner === 2 && rule.includes('DROP'));
  chains.iptables.splice(firstDrop, 0, [2, own(second, 'tobaru-rs@' + second, '-s', '192.0.2.5', '-j', 'ACCEPT')]);
  chains.iptables.splice(firstDrop + 2, 0, [2, own(second, 'tobaru-rs@' + second, '-j', 'DROP')]);
  const duplicate = rules => {
    const accept = rules.find(([owner]) => owner === 2);
    const drop = rules.find(([owner, rule]) => owner === 2 && rule.includes('DROP'));
    return rules.concat([[2, ['-i', 'eth0', ...accept[1]]], drop, accept, drop]);
  };

  function clear(scenario) {
    const { option, level, env = {}, edit = value => value, listings = [1, 1], status = 0, errors = [] } = scenario;
    const before = edit(chains);
    const plain = Object.fromEntries(Object.entries(before).map(([command, rules]) => [command, rules.map(([, rule]) => rule)]));
    for (const [command, rules] of Object.entries(before)) {
      writeFileSync(join(state, command + '.json'), JSON.stringify({
        rules: plain[command],
        owned: rules.filter(([owner]) => owner >= level).map(([, rule]) => rule.at(-1)),
      }));
    }
    writeFileSync(log, '');
    const result = spawnSync(binary, ['-t', '1', option, ...(level === 2 ? [config] : [])], {
      encoding: 'utf8', timeout: 20_000,
      env: {
        ...process.env, PATH: bin, FIREWALL_LOG: log, FIREWALL_STATE: state, RUST_LOG: 'info', ...env,
      },
    });
    const after = { iptables: read('iptables'), ip6tables: read('ip6tables') };
    const commands = readFileSync(log, 'utf8').trim().split('\n').map(line => line.split(' '));
    const want = Object.fromEntries(Object.entries(before).map(([command, rules]) => [
      command,
      [...(env.FIREWALL_INSERT ? [inserted] : []), ...rules.filter(([owner]) => owner < level).map(([, rule]) => rule)],
    ]));
    const context = `${JSON.stringify(scenario)}\n${result.stderr}\n${JSON.stringify(commands)}\n` +
      `chains after cleanup: ${JSON.stringify(after)}\nexpected: ${JSON.stringify(want)}`;
    assert.ifError(result.error);
    assert.equal(result.status, status, context);
    assert.deepEqual(after, status ? plain : want, context);
    const listingsOf = command => commands.filter(args => args[0] === command && args.includes('-S')).length;
    assert.deepEqual(['iptables', 'ip6tables'].map(listingsOf), listings, context);
    const outputCount = listings.reduce((sum, count) => sum + count, 0);
    const warnings = result.stderr.split('\n').filter(line => line.includes(' WARN '));
    assert.equal(warnings.filter(line => line.includes('nft notice')).length,
      env.FIREWALL_NOTICE ? outputCount : 0, context);
    assert.equal(warnings.length, env.FIREWALL_NOTICE ? outputCount : 0, context);
    const logged = result.stderr.split('\n').filter(line => line.includes(' ERROR '));
    for (const message of errors) assert(logged.some(line => line.includes(message)), context);
    assert.deepEqual(logged.filter(line => !errors.some(message => line.includes(message))), [], context);

  }

  function read(command) {
    return JSON.parse(readFileSync(join(state, command + '.json'), 'utf8')).rules;
  }

  // Another tobaru cleanup removes one of the same rules, or the rule that is about to be deleted.
  const victim = { FIREWALL_REMOVE: 'list:1', FIREWALL_VICTIM: 'tobaru-rs' };
  const iptablesOnly = value => ({ ...value, iptables: duplicate(value.iptables) });
  const duplicated = value => ({ iptables: duplicate(value.iptables), ip6tables: duplicate(value.ip6tables) });
  for (const scenario of [
    { option: all, level: 1, env: { FIREWALL_MALFORMED: 'list:1' }, listings: [1, 0], status: 1,
      errors: [String.raw`iptables: invalid quoted iptables argument: \"x -j ACCEPT\n`] },
    { option: all, level: 1, env: { FIREWALL_NOTICE: 'nft notice' } },
    { option: matching, level: 2 },
    { option: all, level: 1, env: { FIREWALL_INSERT: 'list:1' } },
    { option: matching, level: 2, env: { FIREWALL_INSERT: 'delete:1' } },
    { option: all, level: 1, env: victim, listings: [2, 2] },
    { option: matching, level: 2, env: { FIREWALL_REMOVE: 'delete:1' }, edit: iptablesOnly, listings: [2, 2] },
    { option: all, level: 1, edit: duplicated },
    { option: matching, level: 2, edit: duplicated },
    { option: all, level: 1, env: { FIREWALL_FAIL: 'delete:1' }, listings: [2, 0], status: 1,
      errors: ['Lock wait timed out', 'iptables exited'] },
    { option: matching, level: 2, env: { FIREWALL_FAIL: 'delete:1,list:2' }, listings: [2, 0], status: 1,
      errors: ['Lock wait timed out', 'Permission denied', 'iptables exited'] },
  ]) clear(scenario);

  const a = '127.0.0.1:0';
  const b = '127.0.0.2:0';
  const families = ['iptables', 'ip6tables'];
  const other = own('127.0.0.3:0', 'tobaru-rs@127.0.0.3:0', '-j', 'DROP');
  const stale = own(b, 'tobaru-rs@' + b, '-j', 'DROP');
  for (const name of families) {
    writeFileSync(join(state, name + '.json'), JSON.stringify({ rules: [inserted, other, stale], owned: [] }));
  }
  const save = address => writeFileSync(config, JSON.stringify([{
    address, transport: 'tcp', use_iptables: true, target: { allowlist: '127.0.0.1', location: '127.0.0.1:9' },
  }]));
  save(a);
  const child = spawn(binary, ['-t', '1', config], {
    timeout: 20000, killSignal: 'SIGKILL',
    env: { ...process.env, PATH: bin, FIREWALL_LOG: log, FIREWALL_STATE: state, RUST_LOG: 'info' },
  });
  const closed = once(child, 'close');
  let logs = '';
  child.stdout.on('data', data => { logs += data; });
  child.stderr.on('data', data => { logs += data; });
  const waitFor = async message => {
    while (!logs.includes(message)) {
      assert(child.exitCode === null && child.signalCode === null, logs);
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    logs = '';
  };
  try {
    await waitFor('Listening (TCP): 127.0.0.1:');
    const deletions = [];
    for (const name of families) {
      const rules = read(name);
      assert.deepEqual(rules.slice(0, 3), [inserted, other, stale]);
      assert.deepEqual(rules.slice(3).map(rule => rule.at(-1)), Array(2).fill('tobaru-rs@' + a));
      for (const rule of rules.slice(2)) deletions.push(name + ' -D INPUT ' + rule.join(' '));
    }
    writeFileSync(log, '');
    save('invalid');
    await waitFor('Config reload rejected');
    assert.equal(readFileSync(log, 'utf8'), '');
    save(b);
    await waitFor('Listening (TCP): 127.0.0.2:');
    const calls = readFileSync(log, 'utf8').trim().split('\n').map(line => line.replace(/ --wait \d+ /, ' '));
    const beforeAdd = calls.slice(0, calls.findIndex(line => line.includes(' -A ')));
    assert.deepEqual(beforeAdd.filter(line => line.includes(' -D ')).sort(), deletions.sort());
    for (const name of families) {
      const [foreign, retained, ...rules] = read(name);
      assert.deepEqual(foreign, inserted);
      assert.deepEqual(retained, other);
      assert.deepEqual(rules.map(rule => rule.at(-1)), Array(2).fill('tobaru-rs@' + b));
      assert.deepEqual(rules.map(rule => rule[rule.indexOf('-j') + 1]), ['ACCEPT', 'DROP']);
    }
  } finally {
    child.kill('SIGTERM');
    await closed;
  }
}
