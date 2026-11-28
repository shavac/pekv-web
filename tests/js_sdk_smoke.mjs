import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const PekvWeb = require('../assets/pekv-web.js');

assert.equal(PekvWeb.VERSION, '0.1.0');
assert.equal(typeof PekvWeb.PekvWebError, 'function');
assert.equal(PekvWeb.utils.isPlainObject({ a: 1 }), true);
assert.equal(PekvWeb.utils.isPlainObject([1, 2]), false);
assert.equal(PekvWeb.utils.buildQuery({ b: '2', a: 1, skip: null, empty: '' }), '?b=2&a=1');

const err = new PekvWeb.PekvWebError(403, 'ACL_DENIED', 'Forbidden', { target_domain: 'alice' });
assert.equal(err instanceof Error, true);
assert.equal(err.status, 403);
assert.equal(err.code, 'ACL_DENIED');
assert.deepEqual(err.details, { target_domain: 'alice' });

// Mock global fetch and EventSource for hermetic platform + raw client verification
const fetchLog = [];
let mockFetchImpl = null;
globalThis.fetch = async (url, init) => {
  fetchLog.push({ url, init });
  return mockFetchImpl(url, init);
};

const eventSourceInstances = [];
class MockEventSource {
  constructor(url, opts) {
    this.url = url;
    this.opts = opts;
    this.listeners = new Map();
    this.closed = false;
    eventSourceInstances.push(this);
  }
  addEventListener(name, cb) {
    if (!this.listeners.has(name)) this.listeners.set(name, []);
    this.listeners.get(name).push(cb);
  }
  emit(name, payload, lastEventId) {
    const list = this.listeners.get(name) || [];
    const ev = {
      data: typeof payload === 'string' ? payload : JSON.stringify(payload),
      lastEventId: lastEventId !== undefined ? String(lastEventId) : ''
    };
    for (const cb of list) cb(ev);
  }
  close() {
    this.closed = true;
  }
}
globalThis.EventSource = MockEventSource;

// ---------------------------------------------------------------------------
// 1. Platform Client tests
// ---------------------------------------------------------------------------
mockFetchImpl = async (url, init) => {
  if (url.endsWith('/data/persist/alice/ns/scores/keys/missing') && init.method === 'GET') {
    return {
      ok: false,
      status: 404,
      statusText: 'Not Found',
      text: async () => JSON.stringify({ error: { code: 'KEY_NOT_FOUND', message: 'missing' } })
    };
  }
  if (url.endsWith('/data/persist/%40self/ns/scores/keys/top') && init.method === 'PUT') {
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ type: 'number', value: 100 })
    };
  }
  if (url.includes('/events/c_1/subscriptions') && init.method === 'PUT') {
    return { ok: true, status: 200, text: async () => JSON.stringify({ accepted: {}, rejected: [] }) };
  }
  return {
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ deleted: true, entries: { k: { value: 7 } } })
  };
};

const client = PekvWeb.createPlatformClient({
  baseUrl: '/api/v1/',
  caller: 'bob'
});

await client.persist.set('scores', 'top', 100, { type: 'number' });
assert.equal(fetchLog.at(-1).url, '/api/v1/data/persist/%40self/ns/scores/keys/top');
assert.equal(fetchLog.at(-1).init.headers['X-Pekv-Caller'], 'bob');
assert.equal(await client.store('alice').persist.get('scores', 'missing'), null);

const listed = await client.store('alice').persist.list('scores');
assert.deepEqual(listed, { k: 7 });

await client.publishTopic('updates', { n: 1 }, { public: true });
assert.equal(fetchLog.at(-1).url, '/api/v1/topics/updates');
assert.deepEqual(JSON.parse(fetchLog.at(-1).init.body), { payload: { n: 1 }, public: true });

await client.requestAcl('alice', 'persist:scores', 'read', 'need score');
await client.grantAcl('carol', 'persist:scores', 'read', 'ok');
await client.revokeAcl('carol', 'persist:scores');

const watchEvents = [];
const topicEvents = [];
const aclEvents = [];
const stateTransitions = [];

const offConn = client.onConnectionChange((st) => stateTransitions.push(st));
const offWatch = client.store('alice').persist.watch('scores', (ev) => watchEvents.push(ev), { prefix: 'u:' });
const offTopic = client.store('alice').subscribeTopic('updates', (ev) => topicEvents.push(ev));
const offAcl = client.onAclChanged((ev) => aclEvents.push(ev));

assert.equal(eventSourceInstances.length, 1);
const es = eventSourceInstances[0];
assert.ok(es.url.startsWith('/api/v1/events?'));

es.emit('connected', { client_id: 'c_1', caller: 'bob', domain: 'bob', accepted: { watches: [], topics: [] } });
assert.equal(client.getClientId(), 'c_1');
assert.equal(client.getConnectionState(), 'connected');

// Prefix filter drops non-matching keys and slices matching keys/values
es.emit('data.changed', {
  store: 'persist',
  owner: 'alice',
  namespace: 'scores',
  op: 'mset',
  keys: ['u:1', 'other:2'],
  values: { 'u:1': 10, 'other:2': 99 },
  by: 'alice',
  ts: 123
});
assert.equal(watchEvents.length, 1);
assert.deepEqual(watchEvents[0].keys, ['u:1']);
assert.deepEqual(watchEvents[0].values, { 'u:1': 10 });

es.emit('topic.message', { owner: 'alice', topic: 'updates', payload: { ok: true }, ts: 456 });
assert.equal(topicEvents.length, 1);
assert.deepEqual(topicEvents[0].payload, { ok: true });

es.emit('acl.changed', { action: 'granted', owner: 'alice', requester: 'bob', resource: 'persist:scores', level: 'read', status: 'granted', ts: 789 });
assert.equal(aclEvents.length, 1);

offWatch();
offTopic();
offAcl();
offConn();
assert.equal(client.getConnectionState(), 'disconnected');
assert.equal(es.closed, true);
assert.ok(stateTransitions.includes('connected'));

// ---------------------------------------------------------------------------
// 2. Raw Client tests
// ---------------------------------------------------------------------------
mockFetchImpl = async (url, init) => {
  if (url.endsWith('/kv/ns%3Aalice%3Amissing') && init.method === 'GET') {
    return {
      ok: false,
      status: 404,
      statusText: 'Not Found',
      text: async () => JSON.stringify({ error: { code: 'KEY_NOT_FOUND', message: 'not found' } })
    };
  }
  return {
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ ok: true, scope: 'ns:alice:k', mod_revision: 5 })
  };
};

const raw = PekvWeb.createRawClient({ baseUrl: '/raw/v1', caller: 'alice' });
assert.equal(raw.version, '0.1.0');
assert.equal(await raw.get('ns:alice:missing'), null);
await raw.cas('ns:alice:k', 4, { count: 2 }, { persistence: 'persistent' });
assert.equal(fetchLog.at(-1).url, '/raw/v1/kv/ns%3Aalice%3Ak');
assert.deepEqual(JSON.parse(fetchLog.at(-1).init.body), {
  value: { count: 2 },
  expected_mod_revision: 4,
  persistence: 'persistent'
});
await raw.batch([{ scope: 'ns:alice:a', value: 1 }]);
await raw.scan('ns:alice:*', { limit: 10, keysOnly: true });
await raw.grantLease(5000);
await raw.upsertAclRule({ caller: 'bob', pattern: 'ns:alice:*', actions: ['read'] });
await raw.deleteAclRule('ns:alice:*', 'bob');

const rawEvents = [];
const rawErrors = [];
const unwatchRaw = raw.watch(
  'ns:alice:**',
  (ev) => rawEvents.push(ev),
  {
    startRevision: 2,
    onError: (e) => rawErrors.push(e)
  }
);
const rawEs = eventSourceInstances.at(-1);
assert.ok(rawEs.url.includes('/raw/v1/watch?'));
rawEs.emit('connected', { pattern: 'ns:alice:**', current_revision: 5 });
rawEs.emit('watch', { kind: 'put', scope: 'ns:alice:k', revision: 6, value: 42 }, '6');
assert.equal(rawEvents.length, 1);
assert.equal(rawEvents[0].revision, 6);
rawEs.emit('watch.error', { error: { code: 'REVISION_COMPACTED', message: 'compacted' } });
assert.equal(rawErrors.length, 1);
unwatchRaw();

console.log('pekv-web.js smoke tests passed');
