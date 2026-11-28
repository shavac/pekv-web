/**
 * pekv-web.js v0.1.0 — Zero-dependency universal HTTP + SSE SDK for pekv-web.
 *
 * Provides:
 *   - PekvWeb.PekvWebError
 *   - PekvWeb.createPlatformClient(options)
 *   - PekvWeb.createRawClient(options)
 *   - PekvWeb.utils
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && typeof module.exports === 'object') {
    module.exports = factory();
  } else {
    root.PekvWeb = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : typeof window !== 'undefined' ? window : this, function () {
  'use strict';

  var VERSION = '0.1.0';

  function isPlainObject(v) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
    var proto = Object.getPrototypeOf(v);
    return proto === Object.prototype || proto === null;
  }

  function buildQuery(params) {
    if (!params) return '';
    var parts = [];
    var keys = Object.keys(params);
    for (var i = 0; i < keys.length; i += 1) {
      var k = keys[i];
      var val = params[k];
      if (val === undefined || val === null || val === '') continue;
      parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(val)));
    }
    return parts.length ? '?' + parts.join('&') : '';
  }

  function makePekvWebErrorCtor() {
    class PekvWebError extends Error {
      constructor(status, code, message, details) {
        super(message || code || 'Request failed');
        this.name = 'PekvWebError';
        this.status = Number(status || 0);
        this.code = String(code || 'INTERNAL_ERROR');
        this.details = details !== undefined ? details : null;
      }
    }
    return PekvWebError;
  }

  var PekvWebError = makePekvWebErrorCtor();

  function defaultErrorFactory(status, code, message, details) {
    return new PekvWebError(status, code, message, details);
  }

  function safeParseJson(text) {
    if (!text) return null;
    try {
      return JSON.parse(text);
    } catch (_e) {
      return null;
    }
  }

  function normalizeBaseUrl(raw, fallback) {
    var base = raw === undefined || raw === null ? fallback : String(raw);
    return base.replace(/\/+$/, '');
  }

  async function doFetchJson(url, init, makeError) {
    if (typeof fetch !== 'function') {
      throw makeError(0, 'FETCH_UNAVAILABLE', 'Global fetch() is not available in this runtime', null);
    }
    var res = await fetch(url, init);
    if (res.status === 204) return null;
    var text = await res.text();
    var data = safeParseJson(text);
    if (!res.ok) {
      var errObj = data && data.error ? data.error : null;
      var code = errObj && errObj.code ? errObj.code : 'HTTP_' + res.status;
      var message =
        (errObj && errObj.message) ||
        (text && !data ? text.slice(0, 200) : '') ||
        res.statusText ||
        'HTTP error ' + res.status;
      var details = errObj && errObj.details !== undefined ? errObj.details : null;
      throw makeError(res.status, code, message, details);
    }
    return data;
  }

  /**
   * Create a multi-tenant platform HTTP + multiplexed SSE client talking to `platform_router`.
   */
  function createPlatformClient(options) {
    var opts = options || {};
    var baseUrl = normalizeBaseUrl(opts.baseUrl !== undefined ? opts.baseUrl : opts.apiBase, '/api/v1');
    var resolveCaller =
      typeof opts.caller === 'function'
        ? function () { return String(opts.caller() || '').trim(); }
        : function () { return opts.caller ? String(opts.caller).trim() : ''; };
    var resolveSseMode =
      typeof opts.sseMode === 'function'
        ? function () { return String(opts.sseMode() || 'view'); }
        : function () { return opts.sseMode ? String(opts.sseMode) : 'view'; };
    var callerHeader = opts.callerHeader ? String(opts.callerHeader).trim() : 'X-Pekv-Caller';
    var sseCallerParam = opts.sseCallerParam ? String(opts.sseCallerParam).trim() : 'caller';
    var baseReconnectMs = Number(opts.baseReconnectDelayMs) > 0 ? Number(opts.baseReconnectDelayMs) : 800;
    var maxReconnectMs = Number(opts.maxReconnectDelayMs) > 0 ? Number(opts.maxReconnectDelayMs) : 15000;
    var makeError = typeof opts.errorFactory === 'function' ? opts.errorFactory : defaultErrorFactory;
    var withCredentials = opts.withCredentials !== false;

    var aliasMap = new Map();
    var initialCaller = resolveCaller();
    if (initialCaller) {
      aliasMap.set('@self', initialCaller);
    }
    var selfDomain = initialCaller;

    function resolveOwnerDomain(owner) {
      var curCaller = resolveCaller();
      if (!owner || owner === '@self') return selfDomain || curCaller;
      if (aliasMap.has(owner)) return aliasMap.get(owner);
      return String(owner);
    }

    function registerAlias(alias, domain) {
      if (alias && domain) {
        aliasMap.set(String(alias), String(domain));
      }
    }

    function updateAliasMapFromAccepted(accepted) {
      if (!accepted || typeof accepted !== 'object') return;
      if (Array.isArray(accepted.watches)) {
        for (var i = 0; i < accepted.watches.length; i += 1) {
          var w = accepted.watches[i];
          if (w && w.requested_owner && w.owner) {
            registerAlias(w.requested_owner, w.owner);
          }
        }
      }
      if (Array.isArray(accepted.topics)) {
        for (var j = 0; j < accepted.topics.length; j += 1) {
          var t = accepted.topics[j];
          if (t && t.requested_owner && t.owner) {
            registerAlias(t.requested_owner, t.owner);
          }
        }
      }
    }

    function setCallerDomain(domain) {
      if (domain) {
        selfDomain = String(domain);
        var curCaller = resolveCaller();
        if (curCaller) aliasMap.set(curCaller, selfDomain);
        aliasMap.set('@self', selfDomain);
      }
    }

    async function request(method, path, body, extraHeaders) {
      var headers = Object.assign({ Accept: 'application/json' }, extraHeaders || {});
      var skipCaller = Boolean(extraHeaders && extraHeaders['__skipCaller']);
      if (skipCaller) delete headers['__skipCaller'];
      var curCaller = resolveCaller();
      if (!skipCaller && curCaller) {
        headers[callerHeader] = curCaller;
      }
      var init = {
        method: method,
        headers: headers,
        credentials: withCredentials ? 'include' : 'same-origin'
      };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      return doFetchJson(baseUrl + path, init, makeError);
    }

    // -------------------------------------------------------------------------
    // Multiplexed SSE connection + watch / topic / acl listeners
    // -------------------------------------------------------------------------
    var es = null;
    var clientId = null;
    var connState = 'disconnected';
    var manualClosed = false;
    var explicitConnect = false;
    var reconnectTimer = null;
    var reconnectAttempts = 0;
    var syncScheduled = false;
    var syncInFlight = false;
    var resyncAfterFlight = false;

    var nextWatchId = 1;
    var nextTopicId = 1;
    var nextAclId = 1;
    var watchRegs = new Map();
    var topicRegs = new Map();
    var aclListeners = new Map();
    var connListeners = new Set();
    var rejectedListeners = new Set();
    var customEventListeners = new Map();

    function setConnectionState(next) {
      if (connState === next) return;
      connState = next;
      connListeners.forEach(function (cb) {
        try {
          cb(connState);
        } catch (_e) {}
      });
    }

    function emitCustomEvent(eventName, payload) {
      var set = customEventListeners.get(eventName);
      if (!set) return;
      set.forEach(function (cb) {
        try {
          cb(payload);
        } catch (_e) {}
      });
    }

    function notifyRejected(list) {
      if (!Array.isArray(list) || !list.length) return;
      rejectedListeners.forEach(function (cb) {
        try {
          cb(list);
        } catch (_e) {}
      });
      emitCustomEvent('subscription.rejected', list);
    }

    function buildDesiredSubSpecs() {
      var watchDedupe = new Map();
      watchRegs.forEach(function (reg) {
        var key = reg.store + '\x00' + reg.owner + '\x00' + reg.ns + '\x00' + (reg.prefix || '');
        if (!watchDedupe.has(key)) {
          var spec = { store: reg.store, owner: reg.owner, namespace: reg.ns };
          if (reg.prefix) spec.prefix = reg.prefix;
          watchDedupe.set(key, spec);
        }
      });

      var topicDedupe = new Map();
      topicRegs.forEach(function (reg) {
        var key = reg.owner + '\x00' + reg.topic;
        if (!topicDedupe.has(key)) {
          topicDedupe.set(key, { owner: reg.owner, topic: reg.topic });
        }
      });

      return {
        watches: Array.from(watchDedupe.values()),
        topics: Array.from(topicDedupe.values())
      };
    }

    function handleDataChangedFrame(payload) {
      if (!payload) return;
      var evOwner = payload.owner;
      var rawKeys = Array.isArray(payload.keys) ? payload.keys : [];
      var values = payload.values || null;
      watchRegs.forEach(function (reg) {
        if (reg.store !== payload.store || reg.ns !== payload.namespace) return;
        var expectedOwner = resolveOwnerDomain(reg.owner);
        if (expectedOwner !== evOwner && reg.owner !== evOwner) return;
        var scoped = {
          store: payload.store,
          owner: payload.owner,
          namespace: payload.namespace,
          op: payload.op,
          keys: rawKeys,
          by: payload.by,
          ts: payload.ts
        };
        if (values !== null) scoped.values = values;

        if (reg.prefix && payload.op !== 'clear') {
          var matchedKeys = [];
          for (var i = 0; i < rawKeys.length; i += 1) {
            if (String(rawKeys[i]).indexOf(reg.prefix) === 0) {
              matchedKeys.push(rawKeys[i]);
            }
          }
          if (!matchedKeys.length) return;
          if (matchedKeys.length !== rawKeys.length) {
            scoped.keys = matchedKeys;
            if (values && typeof values === 'object') {
              var matchedValues = {};
              for (var j = 0; j < matchedKeys.length; j += 1) {
                var mk = matchedKeys[j];
                if (Object.prototype.hasOwnProperty.call(values, mk)) {
                  matchedValues[mk] = values[mk];
                }
              }
              scoped.values = matchedValues;
            }
          }
        }
        try {
          reg.handler(scoped);
        } catch (_e) {}
      });
      emitCustomEvent('data.changed', payload);
    }

    function handleTopicMessageFrame(payload) {
      if (!payload) return;
      var evOwner = payload.owner;
      topicRegs.forEach(function (reg) {
        if (reg.topic !== payload.topic) return;
        var expectedOwner = resolveOwnerDomain(reg.owner);
        if (expectedOwner !== evOwner && reg.owner !== evOwner) return;
        try {
          reg.handler({
            owner: payload.owner,
            topic: payload.topic,
            payload: payload.payload,
            ts: payload.ts
          });
        } catch (_e) {}
      });
      emitCustomEvent('topic.message', payload);
    }

    function handleAclChangedFrame(payload) {
      if (!payload) return;
      aclListeners.forEach(function (cb) {
        try {
          cb(payload);
        } catch (_e) {}
      });
      emitCustomEvent('acl.changed', payload);
    }

    function bindEventSource(src) {
      src.addEventListener('connected', function (ev) {
        var data = safeParseJson(ev.data) || {};
        clientId = data.client_id || null;
        if (data.domain) {
          setCallerDomain(data.domain);
        }
        if (data.caller && data.domain) {
          registerAlias(data.caller, data.domain);
        }
        updateAliasMapFromAccepted(data.accepted);
        reconnectAttempts = 0;
        setConnectionState('connected');
        if (data.rejected) notifyRejected(data.rejected);
        emitCustomEvent('connected', data);
        if (resyncAfterFlight) {
          resyncAfterFlight = false;
          scheduleSync();
        }
      });

      src.addEventListener('data.changed', function (ev) {
        handleDataChangedFrame(safeParseJson(ev.data));
      });

      src.addEventListener('topic.message', function (ev) {
        handleTopicMessageFrame(safeParseJson(ev.data));
      });

      src.addEventListener('acl.changed', function (ev) {
        handleAclChangedFrame(safeParseJson(ev.data));
      });

      src.onerror = function () {
        if (manualClosed) return;
        if (es === src) {
          try {
            src.close();
          } catch (_e) {}
          es = null;
          clientId = null;
        }
        setConnectionState('reconnecting');
        if (reconnectTimer) return;
        var exp = Math.min(maxReconnectMs, baseReconnectMs * Math.pow(2, reconnectAttempts));
        var jitter = Math.floor(Math.random() * 250);
        reconnectAttempts += 1;
        reconnectTimer = setTimeout(function () {
          reconnectTimer = null;
          if (!manualClosed) openEventSource();
        }, exp + jitter);
      };
    }

    function openEventSource() {
      if (typeof EventSource !== 'function') {
        throw makeError(0, 'EVENTSOURCE_UNAVAILABLE', 'EventSource is not available in this runtime', null);
      }
      if (manualClosed) return;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (es) {
        try {
          es.close();
        } catch (_e) {}
        es = null;
        clientId = null;
      }

      var curMode = resolveSseMode();
      var curCaller = resolveCaller();
      var specs = buildDesiredSubSpecs();
      var q = { mode: curMode };
      if (curMode !== 'admin' && curCaller) {
        q[sseCallerParam] = curCaller;
      }
      if (specs.watches.length) q.watches = JSON.stringify(specs.watches);
      if (specs.topics.length) q.topics = JSON.stringify(specs.topics);

      setConnectionState(reconnectAttempts > 0 ? 'reconnecting' : 'connecting');
      var src = new EventSource(baseUrl + '/events' + buildQuery(q), {
        withCredentials: withCredentials
      });
      es = src;
      bindEventSource(src);
    }

    async function pushSubscriptionUpdate() {
      if (!clientId) {
        if (!es && !manualClosed) {
          openEventSource();
        } else {
          resyncAfterFlight = true;
        }
        return;
      }
      if (syncInFlight) {
        resyncAfterFlight = true;
        return;
      }
      syncInFlight = true;
      try {
        var specs = buildDesiredSubSpecs();
        var data = await request('PUT', '/events/' + encodeURIComponent(clientId) + '/subscriptions', specs);
        if (data) {
          updateAliasMapFromAccepted(data.accepted);
          if (data.rejected) notifyRejected(data.rejected);
        }
      } catch (err) {
        if (err && err.code === 'CLIENT_NOT_FOUND') {
          clientId = null;
          if (!manualClosed) openEventSource();
        }
      } finally {
        syncInFlight = false;
        if (resyncAfterFlight) {
          resyncAfterFlight = false;
          scheduleSync();
        }
      }
    }

    function closeEventSourceInternal() {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (es) {
        try {
          es.close();
        } catch (_e) {}
        es = null;
      }
      clientId = null;
      setConnectionState('disconnected');
    }

    function scheduleSync() {
      if (manualClosed) return;
      if (!es && !reconnectTimer) {
        openEventSource();
        return;
      }
      if (!clientId) {
        resyncAfterFlight = true;
        return;
      }
      if (syncScheduled) return;
      syncScheduled = true;
      var micro = typeof queueMicrotask === 'function' ? queueMicrotask : function (fn) { Promise.resolve().then(fn); };
      micro(function () {
        syncScheduled = false;
        if (manualClosed) return;
        pushSubscriptionUpdate();
      });
    }

    function connectSse() {
      explicitConnect = true;
      manualClosed = false;
      openEventSource();
    }

    function disconnectSse() {
      explicitConnect = false;
      manualClosed = true;
      closeEventSourceInternal();
    }

    function totalActiveRegs() {
      return watchRegs.size + topicRegs.size + aclListeners.size;
    }

    function ensureConnectedIfSubscribed() {
      if (totalActiveRegs() > 0) {
        manualClosed = false;
        scheduleSync();
      }
    }

    function cleanupOrSyncAfterUnsubscribe(needsServerSync) {
      if (totalActiveRegs() === 0 && !explicitConnect) {
        closeEventSourceInternal();
      } else if (needsServerSync && (es || clientId)) {
        scheduleSync();
      }
    }

    // -------------------------------------------------------------------------
    // Store Proxy (typed KV on persist / memory for a target owner)
    // -------------------------------------------------------------------------
    function createStoreProxy(storeName, ownerSpec) {
      var owner = ownerSpec || '@self';

      function storePath(ns, suffix) {
        return (
          '/data/' +
          encodeURIComponent(storeName) +
          '/' +
          encodeURIComponent(owner) +
          '/ns/' +
          encodeURIComponent(ns) +
          (suffix || '')
        );
      }

      async function getEntry(ns, key) {
        try {
          return await request('GET', storePath(ns, '/keys/' + encodeURIComponent(key)));
        } catch (err) {
          if (err && (err.code === 'KEY_NOT_FOUND' || err.status === 404)) {
            return null;
          }
          throw err;
        }
      }

      async function get(ns, key) {
        var entry = await getEntry(ns, key);
        return entry ? entry.value : null;
      }

      async function set(ns, key, value, setOpts) {
        var o = setOpts || {};
        var payload = { value: value };
        if (o.type !== undefined && o.type !== null) payload.type = o.type;
        if (o.meta !== undefined && o.meta !== null) payload.meta = o.meta;
        return request('PUT', storePath(ns, '/keys/' + encodeURIComponent(key)), payload);
      }

      async function define(ns, key, schemaObj) {
        if (!isPlainObject(schemaObj) || !schemaObj.type) {
          throw makeError(400, 'INVALID_ARGUMENT', 'define() requires { type, value?, meta? }', null);
        }
        return request('PUT', storePath(ns, '/keys/' + encodeURIComponent(key)), schemaObj);
      }

      async function del(ns, key) {
        var res = await request('DELETE', storePath(ns, '/keys/' + encodeURIComponent(key)));
        return Boolean(res && res.deleted);
      }

      async function entries(ns, listOpts) {
        var o = listOpts || {};
        var keysParam = Array.isArray(o.keys) ? o.keys.join(',') : o.keys;
        var q = buildQuery({
          prefix: o.prefix,
          keys: keysParam,
          limit: o.limit
        });
        var res = await request('GET', storePath(ns, q));
        return (res && res.entries) || {};
      }

      async function list(ns, listOpts) {
        var o = listOpts || {};
        var raw = await entries(ns, o);
        if (o.withSchema) return raw;
        var out = {};
        var ks = Object.keys(raw);
        for (var i = 0; i < ks.length; i += 1) {
          var k = ks[i];
          out[k] = raw[k] && raw[k].value !== undefined ? raw[k].value : raw[k];
        }
        return out;
      }

      async function namespaces() {
        var res = await request(
          'GET',
          '/data/' + encodeURIComponent(storeName) + '/' + encodeURIComponent(owner) + '/namespaces'
        );
        return (res && res.namespaces) || [];
      }

      async function mset(ns, kvObj, msetOpts) {
        var rawEntries = kvObj || {};
        var outEntries = {};
        var typed = Boolean(msetOpts && msetOpts.typed);
        var ks = Object.keys(rawEntries);
        for (var i = 0; i < ks.length; i += 1) {
          var k = ks[i];
          var val = rawEntries[k];
          outEntries[k] = typed && isPlainObject(val) ? val : { value: val };
        }
        var res = await request('POST', storePath(ns, '/mset'), { entries: outEntries });
        return (res && res.entries) || {};
      }

      async function clear(ns) {
        var res = await request('DELETE', storePath(ns));
        return Number((res && res.deleted) || 0);
      }

      function watch(ns, handler, watchOpts) {
        if (typeof handler !== 'function') {
          throw makeError(400, 'INVALID_ARGUMENT', 'watch() requires a callback function', null);
        }
        var wo = watchOpts || {};
        var id = nextWatchId++;
        watchRegs.set(id, {
          store: storeName,
          owner: owner,
          ns: String(ns),
          prefix: wo.prefix ? String(wo.prefix) : null,
          handler: handler
        });
        ensureConnectedIfSubscribed();
        return function unsubscribe() {
          if (watchRegs.delete(id)) {
            cleanupOrSyncAfterUnsubscribe(true);
          }
        };
      }

      function useNamespace(ns) {
        return {
          get: function (key) { return get(ns, key); },
          getEntry: function (key) { return getEntry(ns, key); },
          set: function (key, value, o) { return set(ns, key, value, o); },
          define: function (key, schemaObj) { return define(ns, key, schemaObj); },
          delete: function (key) { return del(ns, key); },
          list: function (o) { return list(ns, o); },
          entries: function (o) { return entries(ns, o); },
          mset: function (map, o) { return mset(ns, map, o); },
          clear: function () { return clear(ns); },
          clearNamespace: function () { return clear(ns); },
          watch: function (handler, o) { return watch(ns, handler, o); }
        };
      }

      return {
        get: get,
        getEntry: getEntry,
        set: set,
        define: define,
        delete: del,
        list: list,
        entries: entries,
        namespaces: namespaces,
        mset: mset,
        clear: clear,
        clearNamespace: clear,
        watch: watch,
        useNamespace: useNamespace
      };
    }

    var selfPersist = createStoreProxy('persist', '@self');
    var selfMemory = createStoreProxy('memory', '@self');

    function targetStores(owner) {
      return {
        persist: createStoreProxy('persist', owner),
        memory: createStoreProxy('memory', owner),
        subscribeTopic: function (topicName, handler) {
          return subscribeTopic(owner, topicName, handler);
        }
      };
    }

    async function publishTopic(name, payload, opts) {
      var body = { payload: payload };
      if (isPlainObject(opts)) {
        if (opts.public !== undefined) body.public = Boolean(opts.public);
        if (opts.description !== undefined) body.description = opts.description;
      }
      return request('POST', '/topics/' + encodeURIComponent(name), body);
    }

    async function configureTopic(name, opts) {
      var o = opts || {};
      return request('PUT', '/topics/' + encodeURIComponent(name), {
        public: Boolean(o.public),
        description: o.description !== undefined ? o.description : null
      });
    }

    async function deleteTopic(name) {
      var res = await request('DELETE', '/topics/' + encodeURIComponent(name));
      return Boolean(res && res.deleted);
    }

    function subscribeTopic(owner, topic, handler) {
      if (typeof handler !== 'function') {
        throw makeError(400, 'INVALID_ARGUMENT', 'subscribeTopic() requires a callback function', null);
      }
      var id = nextTopicId++;
      topicRegs.set(id, {
        owner: String(owner || '@self'),
        topic: String(topic),
        handler: handler
      });
      ensureConnectedIfSubscribed();
      return function unsubscribe() {
        if (topicRegs.delete(id)) {
          cleanupOrSyncAfterUnsubscribe(true);
        }
      };
    }

    async function checkAcl(target, resource) {
      return request('GET', '/acl' + buildQuery({ target: target, resource: resource }));
    }

    async function listAcl() {
      return request('GET', '/acl');
    }

    async function requestAcl(target, resource, level, reason) {
      return request('POST', '/acl/requests', {
        target: target,
        resource: resource,
        level: level,
        reason: reason !== undefined ? reason : null
      });
    }

    async function grantAcl(requester, resource, level, note) {
      return request('PUT', '/acl/grants/' + encodeURIComponent(requester), {
        resource: resource,
        level: level,
        note: note !== undefined ? note : null
      });
    }

    async function revokeAcl(requester, resource) {
      var res = await request(
        'DELETE',
        '/acl/grants/' + encodeURIComponent(requester) + buildQuery({ resource: resource })
      );
      return Boolean(res && res.deleted);
    }

    function onAclChanged(handler) {
      if (typeof handler !== 'function') return function () {};
      var id = nextAclId++;
      aclListeners.set(id, handler);
      ensureConnectedIfSubscribed();
      return function unsubscribe() {
        if (aclListeners.delete(id)) {
          cleanupOrSyncAfterUnsubscribe(false);
        }
      };
    }

    function onConnectionChange(handler) {
      if (typeof handler !== 'function') return function () {};
      connListeners.add(handler);
      return function unsubscribe() {
        connListeners.delete(handler);
      };
    }

    function onSubscriptionRejected(handler) {
      if (typeof handler !== 'function') return function () {};
      rejectedListeners.add(handler);
      return function unsubscribe() {
        rejectedListeners.delete(handler);
      };
    }

    function onEvent(eventName, handler) {
      if (typeof handler !== 'function') return function () {};
      var set = customEventListeners.get(eventName);
      if (!set) {
        set = new Set();
        customEventListeners.set(eventName, set);
      }
      set.add(handler);
      return function unsubscribe() {
        set.delete(handler);
      };
    }

    return {
      version: VERSION,
      request: request,
      persist: selfPersist,
      memory: selfMemory,
      store: targetStores,
      publishTopic: publishTopic,
      configureTopic: configureTopic,
      deleteTopic: deleteTopic,
      subscribeTopic: subscribeTopic,
      checkAcl: checkAcl,
      listAcl: listAcl,
      requestAcl: requestAcl,
      grantAcl: grantAcl,
      revokeAcl: revokeAcl,
      onAclChanged: onAclChanged,
      connectSse: connectSse,
      disconnectSse: disconnectSse,
      getConnectionState: function () { return connState; },
      getClientId: function () { return clientId; },
      onConnectionChange: onConnectionChange,
      onSubscriptionRejected: onSubscriptionRejected,
      onEvent: onEvent,
      registerAlias: registerAlias,
      resolveOwnerDomain: resolveOwnerDomain,
      setCallerDomain: setCallerDomain
    };
  }

  /**
   * Create a raw pekv HTTP/SSE client talking directly to `raw_router`.
   */
  function createRawClient(options) {
    var opts = options || {};
    var baseUrl = normalizeBaseUrl(opts.baseUrl, '/raw/v1');
    var caller = opts.caller ? String(opts.caller).trim() : '';
    var callerHeader = opts.callerHeader ? String(opts.callerHeader).trim() : 'X-Pekv-Caller';
    var sseCallerParam = opts.sseCallerParam ? String(opts.sseCallerParam).trim() : 'caller';
    var makeError = typeof opts.errorFactory === 'function' ? opts.errorFactory : defaultErrorFactory;
    var withCredentials = opts.withCredentials !== false;

    async function request(method, path, body, extraHeaders) {
      var headers = Object.assign({ Accept: 'application/json' }, extraHeaders || {});
      if (caller) {
        headers[callerHeader] = caller;
      }
      var init = {
        method: method,
        headers: headers,
        credentials: withCredentials ? 'include' : 'same-origin'
      };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      return doFetchJson(baseUrl + path, init, makeError);
    }

    async function health() {
      return request('GET', '/health');
    }

    async function get(scope) {
      try {
        return await request('GET', '/kv/' + encodeURIComponent(scope));
      } catch (err) {
        if (err && (err.code === 'KEY_NOT_FOUND' || err.status === 404)) {
          return null;
        }
        throw err;
      }
    }

    async function put(scope, value, putOpts) {
      var o = putOpts || {};
      var body = { value: value };
      if (o.expected_mod_revision !== undefined && o.expected_mod_revision !== null) {
        body.expected_mod_revision = o.expected_mod_revision;
      } else if (o.expectedModRevision !== undefined && o.expectedModRevision !== null) {
        body.expected_mod_revision = o.expectedModRevision;
      }
      if (o.lease !== undefined && o.lease !== null) {
        body.lease = o.lease;
      }
      if (o.persistence !== undefined && o.persistence !== null) {
        body.persistence = o.persistence;
      }
      return request('PUT', '/kv/' + encodeURIComponent(scope), body);
    }

    async function cas(scope, expectedModRevision, value, putOpts) {
      return put(scope, value, Object.assign({}, putOpts || {}, { expected_mod_revision: expectedModRevision }));
    }

    async function del(scope) {
      return request('DELETE', '/kv/' + encodeURIComponent(scope));
    }

    async function scan(pattern, scanOpts) {
      var o = scanOpts || {};
      var q = buildQuery({
        pattern: pattern,
        after: o.after,
        limit: o.limit,
        keys_only: o.keys_only || o.keysOnly ? 'true' : undefined
      });
      return request('GET', '/scan' + q);
    }

    async function deleteMatching(pattern) {
      return request('DELETE', '/scan' + buildQuery({ pattern: pattern }));
    }

    async function batch(ops) {
      return request('POST', '/batch', { ops: Array.isArray(ops) ? ops : [] });
    }

    async function publish(scope, payload) {
      return request('POST', '/publish/' + encodeURIComponent(scope), { payload: payload });
    }

    async function grantLease(ttlMs) {
      return request('POST', '/leases', { ttl_ms: Number(ttlMs) });
    }

    async function keepAliveLease(leaseId) {
      return request('POST', '/leases/' + encodeURIComponent(leaseId) + '/keepalive', {});
    }

    async function revokeLease(leaseId) {
      return request('DELETE', '/leases/' + encodeURIComponent(leaseId));
    }

    async function listAclRules() {
      return request('GET', '/acl/rules');
    }

    async function upsertAclRule(rule) {
      return request('PUT', '/acl/rules', rule);
    }

    async function deleteAclRule(pattern, ruleCaller) {
      return request('DELETE', '/acl/rules' + buildQuery({ pattern: pattern, caller: ruleCaller }));
    }

    function watch(pattern, handler, watchOpts) {
      if (typeof EventSource !== 'function') {
        throw makeError(0, 'EVENTSOURCE_UNAVAILABLE', 'EventSource is not available in this runtime', null);
      }
      if (typeof handler !== 'function') {
        throw makeError(400, 'INVALID_ARGUMENT', 'watch() requires a callback function', null);
      }
      var o = watchOpts || {};
      var closed = false;
      var nextStartRev = o.startRevision !== undefined ? o.startRevision : o.start_revision;
      var src = null;
      var retryTimer = null;
      var retries = 0;

      function connectWatch() {
        if (closed) return;
        var q = {
          pattern: pattern,
          start_revision: nextStartRev
        };
        var effCaller = o.caller !== undefined ? o.caller : caller;
        if (effCaller) q[sseCallerParam] = effCaller;
        src = new EventSource(baseUrl + '/watch' + buildQuery(q), {
          withCredentials: withCredentials
        });
        src.addEventListener('connected', function (ev) {
          retries = 0;
          if (typeof o.onConnected === 'function') {
            o.onConnected(safeParseJson(ev.data) || {});
          }
        });
        src.addEventListener('watch', function (ev) {
          var data = safeParseJson(ev.data);
          if (data && typeof data.revision === 'number') {
            nextStartRev = data.revision + 1;
          } else if (ev.lastEventId) {
            var parsedRev = Number(ev.lastEventId);
            if (!Number.isNaN(parsedRev)) nextStartRev = parsedRev + 1;
          }
          handler(data);
        });
        src.addEventListener('watch.error', function (ev) {
          closed = true;
          try { src.close(); } catch (_e) {}
          if (typeof o.onError === 'function') {
            o.onError(safeParseJson(ev.data) || {});
          }
        });
        src.onerror = function () {
          if (closed) return;
          try { src.close(); } catch (_e) {}
          src = null;
          var delay = Math.min(15000, 600 * Math.pow(2, retries));
          retries += 1;
          retryTimer = setTimeout(connectWatch, delay);
        };
      }

      connectWatch();

      return function unsubscribe() {
        closed = true;
        if (retryTimer) {
          clearTimeout(retryTimer);
          retryTimer = null;
        }
        if (src) {
          try { src.close(); } catch (_e) {}
          src = null;
        }
      };
    }

    return {
      version: VERSION,
      request: request,
      health: health,
      get: get,
      put: put,
      cas: cas,
      delete: del,
      scan: scan,
      deleteMatching: deleteMatching,
      batch: batch,
      publish: publish,
      grantLease: grantLease,
      keepAliveLease: keepAliveLease,
      revokeLease: revokeLease,
      listAclRules: listAclRules,
      upsertAclRule: upsertAclRule,
      deleteAclRule: deleteAclRule,
      watch: watch
    };
  }

  return {
    VERSION: VERSION,
    PekvWebError: PekvWebError,
    createPlatformClient: createPlatformClient,
    createRawClient: createRawClient,
    utils: {
      isPlainObject: isPlainObject,
      buildQuery: buildQuery
    }
  };
});
