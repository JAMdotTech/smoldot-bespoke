// Runs inside Chromium. This file imports only the JS member served from the candidate bundle.
import { startOfflineWithBytecode, startWithBytecode } from '/smoldot/client.mjs';

const token = location.search;
const logs = [];
const fail = message => { throw new Error(message); };
const fetchJson = async path => {
  const res = await fetch(path + token);
  if (!res.ok) fail('HTTP ' + res.status + ' fetching ' + path);
  return res.json();
};

function assertEqual(actual, expected, description) {
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) fail(description + ': wrong length');
    expected.forEach((value, i) => assertEqual(actual[i], value, description + '[' + i + ']'));
  } else if (expected !== null && typeof expected === 'object') {
    if (!actual || typeof actual !== 'object') fail(description + ': missing result');
    for (const [key, value] of Object.entries(expected)) assertEqual(actual[key], value, description + '.' + key);
  } else if (actual !== expected) {
    fail(description + ': unexpected ' + String(actual).slice(0, 100));
  }
}

function rpcCaller(chain) {
  const responses = chain.jsonRpcResponses[Symbol.asyncIterator]();
  let nextId = 0;
  return async (method, params) => {
    const id = ++nextId;
    chain.sendJsonRpc(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
    const { done, value } = await responses.next();
    if (done) fail('RPC ended while waiting for ' + method);
    const reply = JSON.parse(value);
    assertEqual(reply.id, id, 'RPC id');
    return reply;
  };
}

async function exerciseCase(call, item) {
  const response = await call('jam_unstable_requestCe' + item.kind, item.args);
  if (item.expected === null) {
    if (!response.error || response.error.code === -32601) fail(item.name + ': missing expected RPC rejection');
    if (!item.wire && response.error.code !== -32602) fail(item.name + ': expected Invalid params');
    return;
  }
  if (response.error) fail(item.name + ': ' + JSON.stringify(response.error));
  if (item.expected.messageChecks) {
    const messageChecks = [];
    for (const hex of response.result.messages) {
      if (!/^0x[0-9a-f]*$/i.test(hex) || hex.length % 2 !== 0) fail(item.name + ': invalid message bytes');
      const bytes = new Uint8Array((hex.length - 2) / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(2 + 2 * i, 4 + 2 * i), 16);
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
      messageChecks.push([bytes.length, Array.from(digest, b => b.toString(16).padStart(2, '0')).join('')]);
    }
    assertEqual({ ...response.result, messageChecks }, item.expected, item.name);
  } else {
    assertEqual(response.result, item.expected, item.name);
  }
  if (item.expected.origin === 'placeholder' && response.result.peerId != null) {
    fail(item.name + ': fabricated peer identity');
  }
}

async function run(fixture, version) {
  const wasm = await WebAssembly.compileStreaming(fetch('/smoldot/client.wasm'));
  const handshake = Promise.withResolvers();
  const options = { bytecode: { wasm }, maxLogLevel: 5, logCallback(level, target, message) {
    if (message.includes('direction=receive, message=handshake')) handshake.resolve();
    if (target.includes('jam') || level <= 2) {
      logs.push(message.slice(0, 400));
      if (logs.length > 12) logs.shift();
    }
  } };
  const spec = fixture.chainSpec;
  const offline = startOfflineWithBytecode({ ...options });
  let offlineChain;
  try {
    offlineChain = await offline.addChain({ chainSpec: JSON.stringify({
      ...spec, bootnodes_p256: [], pin_bootnode: false,
    }) });
    const call = rpcCaller(offlineChain);
    const capabilities = await call('jam_unstable_capabilities', []);
    if (capabilities.error) fail('Capability discovery: ' + JSON.stringify(capabilities.error));
    for (let kind = 128; kind <= 154; kind++) {
      const expected = fixture.cases.find(c => c.kind === kind && c.expected !== null).expected;
      const method = 'jam_unstable_requestCe' + kind;
      const capability = capabilities.result.publicRequests.find(item => item.method === method);
      assertEqual(capability, { method, requestedKind: kind, origin: expected.origin, wireKind: expected.wireKind },
        'Capability ' + method);
    }
    for (const item of fixture.cases.filter(c => [130, 153].includes(c.kind) ||
      (c.kind >= 131 && c.kind <= 152 && c.wire === null))) await exerciseCase(call, item);
    const journal = await fetchJson('/journal');
    assertEqual(journal, { handshakes: 0, started: [], records: [], errors: [] }, 'offline wire transcript');
  } finally {
    try { offlineChain?.remove(); } finally { await offline.terminate(); }
  }
  const client = startWithBytecode({ ...options });
  let chain;
  try {
    chain = await client.addChain({ chainSpec: JSON.stringify({ ...spec, capture_up0: true }) });
    await handshake.promise;
    const call = rpcCaller(chain);
    const requests = [];
    for (const item of fixture.cases) {
      await exerciseCase(call, item);
      if (item.wire !== null) requests.push(item.wire);
      const observation = await fetchJson('/journal');
      assertEqual(observation.errors, [], item.name + ' peer errors');
      assertEqual(observation.started, requests.map(r => parseInt(r.slice(2, 4), 16)), item.name + ' stream kinds');
      assertEqual(observation.records, requests, item.name + ' wire transcript');
    }
    return { version, profile: spec.protocol_version, cases: fixture.cases.length, exactStreams: requests.length };
  } finally {
    try { chain?.remove(); } finally { await client.terminate(); }
  }
}

try {
  const { fixture, version } = await fetchJson('/fixture');
  const report = await run(fixture, version);
  await fetch('/result' + token, { method: 'POST', body: JSON.stringify({ report }) });
} catch (error) {
  await fetch('/result' + token, { method: 'POST', body: JSON.stringify({ error: String(error.stack ?? error), logs }) });
}
