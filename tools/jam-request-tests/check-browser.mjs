import { execFile, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs, promisify } from 'node:util';


const args = parseArgs({ options: {
  bundle: { type: 'string' },
  'peer-python': { type: 'string', default: 'python' },
} }).values;
if (!args.bundle) throw new Error('Pass --bundle DIR containing the four built browser artifacts');

function chromiumPath() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  const search = (process.env.PATH ?? '').split(delimiter).flatMap(dir =>
    ['google-chrome', 'chromium', 'chromium-browser'].map(name => join(dir, name)));
  if (process.platform === 'win32') {
    for (const dir of [process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean)) {
      search.push(join(dir, 'Google/Chrome/Application/chrome.exe'), join(dir, 'Microsoft/Edge/Application/msedge.exe'));
    }
  }
  const binary = search.find(p => existsSync(p));
  if (!binary) throw new Error('Set CHROME_BIN to an installed Chromium, Chrome or Edge executable');
  return binary;
}

async function prepareAssets() {
  const files = new Map([
    ['/exercise.mjs', ['text/javascript', await readFile(join(import.meta.dirname, 'exercise.mjs'))]],
    ['/', ['text/html', '<!doctype html><meta charset="utf-8"><script type="module" src="/exercise.mjs"></script>']],
  ]);
  const hash = createHash('sha256');
  for (const [name, type] of [['client.mjs', 'text/javascript'], ['client.wasm', 'application/wasm'],
    ['client.version', 'text/plain'], ['LICENSE', 'text/plain']]) {
    const bytes = await readFile(join(args.bundle, name));
    if (!bytes.length) throw new Error('Empty browser artifact: ' + name);
    files.set('/smoldot/' + name, [type, bytes]);
    if (name === 'client.mjs' || name === 'client.wasm') hash.update(bytes);
  }
  const version = hash.digest('hex');
  if (files.get('/smoldot/client.version')[1].toString().trim() !== version) {
    throw new Error('client.version does not match the candidate JS and WASM');
  }
  return { files, version };
}

async function readReady(path, signal) {
  for (let attempt = 0; attempt < 300; ++attempt) {
    try { return JSON.parse(await readFile(path, 'utf8')); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    await sleep(100, null, { signal });
  }
  throw new Error('Timed out waiting for the local peer to publish its fixture');
}

async function stopChild(child, close) {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  function running() {
    if (child.exitCode !== null || child.signalCode !== null) return false;
    try { process.kill(child.pid, 0); return true; }
    catch (error) { if (error.code === 'ESRCH') return false; throw error; }
  }
  async function wait(milliseconds) {
    const deadline = Date.now() + milliseconds;
    while (running() && Date.now() < deadline) await sleep(100);
    return !running();
  }
  close();
  if (await wait(10_000)) return;
  if (process.platform === 'win32') {
    // Terminate the owned process tree, including Chromium renderer/GPU helpers.
    // Chromium can exit between the liveness check and taskkill.
    try { await promisify(execFile)('taskkill.exe', ['/pid', String(child.pid), '/t', '/f'],
      { windowsHide: true, timeout: 15_000 }); }
    catch (error) { if (running()) throw error; }
  } else {
    child.kill('SIGKILL');
  }
  if (!await wait(15_000)) {
    throw new Error('Failed to stop test process ' + child.pid);
  }
}

async function run(profile) {
  const chrome = chromiumPath();
  const { files, version } = await prepareAssets();
  const temp = await mkdtemp(join(tmpdir(), 'smoldot-browser-check-'));
  const token = '?run=' + randomUUID();
  const cleanups = [];
  const controller = new AbortController();
  const stopped = Promise.withResolvers();
  stopped.promise.catch(() => {}); // A child can exit while the peer manifest is still pending.
  function launch(command, argv, name, stdio, close) {
    const child = spawn(command, argv, { stdio, windowsHide: true });
    cleanups.push(() => stopChild(child, () => close(child)));
    child.once('error', error => stopped.reject(error));
    child.once('exit', (code, signal) => stopped.reject(new Error(name + ' exited: ' + (signal ?? code))));
    return child;
  }
  let server, timer, checkError;
  try {
    const ready = join(temp, 'peer.json');
    const journal = join(temp, 'observed.json');
    launch(args['peer-python'], ['-B', '-u', join(import.meta.dirname, 'peer.py'),
      '--profile', profile, '--ready', ready, '--journal', journal], 'JAM peer', ['pipe', 'inherit', 'inherit'],
      child => child.stdin.end());
    const fixture = await Promise.race([readReady(ready, controller.signal), stopped.promise]);
    if (!Number.isInteger(fixture.port) || fixture.port < 1 || fixture.port > 65535 ||
      fixture.chainSpec.bootnodes_p256.length !== 1 ||
      !fixture.chainSpec.bootnodes_p256[0].endsWith('@127.0.0.1:' + fixture.port)) {
      throw new Error('Expected a single loopback WebTransport peer');
    }
    const done = Promise.withResolvers();
    const policy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://127.0.0.1:" + fixture.port;
    let lastPath = '(no browser request)';
    server = createServer(async (req, res) => {
      const { pathname, search } = new URL(req.url, 'http://127.0.0.1');
      lastPath = pathname;
      try {
        if (pathname === '/result' && search === token && req.method === 'POST') {
          let body = '';
          for await (const chunk of req) {
            body += chunk;
            if (body.length > 32_768) throw new Error('Unexpected browser report size');
          }
          const parsed = JSON.parse(body);
          res.writeHead(204).end();
          if (parsed.error) done.reject(new Error([parsed.error, ...(parsed.logs ?? [])].join('\n')));
          else done.resolve(parsed.report);
          return;
        }
        let asset = files.get(pathname);
        if (pathname === '/fixture' && search === token) asset = ['application/json', JSON.stringify({ fixture, version })];
        if (pathname === '/journal' && search === token) asset = ['application/json', await readFile(journal)];
        if (!asset || req.method !== 'GET') { res.writeHead(404).end(); return; }
        res.writeHead(200, { 'Content-Type': asset[0], 'Content-Security-Policy': policy,
          'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }).end(asset[1]);
      } catch (error) {
        res.destroy();
        done.reject(error);
      }
    });
    await new Promise((ok, fail) => server.once('error', fail).listen(0, '127.0.0.1', ok));
    const url = 'http://127.0.0.1:' + server.address().port + '/' + token;
    const browser = launch(chrome, ['--headless=new', '--remote-debugging-pipe', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
      '--disable-background-networking', '--disable-component-update', '--no-proxy-server',
      '--user-data-dir=' + join(temp, 'profile'), url], 'Chromium', ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'],
      child => child.stdio[3].write('{"id":1,"method":"Browser.close"}\0'));
    // CDP uses two private pipes. Browser.close shuts down the entire browser process tree.
    // If Chromium has already closed its pipe, stopChild still waits for the actual process exit.
    browser.stdio[3].on('error', () => {});
    browser.stdio[4].resume();
    let browserLog = '';
    browser.stderr.on('data', chunk => { browserLog = (browserLog + chunk).slice(-2000); });
    const timeout = new Promise((_, fail) => {
      timer = setTimeout(() => fail(new Error('Browser timed out after ' + lastPath + '\n' + browserLog)), 125_000);
    });
    const report = await Promise.race([done.promise, stopped.promise, timeout]);
    const observation = JSON.parse(await readFile(journal, 'utf8'));
    const expected = fixture.cases.filter(c => c.wire !== null).map(c => c.wire);
    if (report?.version !== version || report.profile !== profile || report.cases !== fixture.cases.length ||
        observation.handshakes < 1 || observation.errors.length ||
        JSON.stringify(observation.records) !== JSON.stringify(expected)) {
      throw new Error('Public API or independently recorded peer transcript differs: ' + JSON.stringify(observation.errors));
    }
    console.log(JSON.stringify(report, null, 2));
  } catch (error) {
    checkError = error;
    throw error;
  } finally {
    clearTimeout(timer);
    controller.abort();
    if (server) { server.closeAllConnections(); server.close(); }
    const results = await Promise.allSettled(cleanups.map(close => close()));
    const errors = results.filter(result => result.status === 'rejected').map(result => result.reason);
    try { await rm(temp, { recursive: true, force: true, maxRetries: 4, retryDelay: 300 }); }
    catch (error) { errors.push(error); }
    if (errors.length) {
      if (checkError) errors.unshift(checkError);
      throw new AggregateError(errors, 'Browser gate teardown failed');
    }
  }
}

for (const profile of ['0.8.0', '0.8.1']) await run(profile);
