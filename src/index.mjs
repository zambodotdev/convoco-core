/**
 * Convoco core — Cloudflare Worker entry (ES module).
 *
 * This file MUST stay a native ES module with `export default`: the
 * module-worker runtime registers handlers only from the default
 * export, and wrangler's format heuristic assigns any entry without
 * ES-module exports to the service-worker format. The previous
 * CommonJS entry (`module.exports = { fetch }`) satisfied Node's
 * require() — which is why every local harness leg passed — but
 * registered nothing on Cloudflare, and the deploy failed with
 * "No event handlers were registered. This script does nothing.
 * [code: 10021]". The .mjs extension keeps Node's module detection
 * unambiguous in this CommonJS package; server.js stays CommonJS
 * and is consumed through the default-import interop below.
 *
 * Bridges the Fetch API to the same request handler the Node build
 * runs (worker/src/server.js is a mechanical transform of
 * src/server.js; see worker/README.md). State lives in the shared
 * Store: it hydrates from a KV snapshot on the isolate's first
 * request and writes through on every store.save(). Launch-scale
 * tradeoff, stated plainly: the snapshot is last-writer-wins across
 * isolates; the row-level D1 mapping in DEPLOYMENT.md is the scale
 * step, and store.js remains the only state touchpoint either way.
 */
import serverPkg from './server.js';

const { handleRequest, configure, store } = serverPkg;

let hydrated = null;
const pendingWrites = [];

async function hydrate(env) {
  configure(env);
  if (env && env.CONVOCO_KV) {
    store.onSave = () => {
      try {
        const p = env.CONVOCO_KV.put('state/v1', store.serialize());
        if (p && typeof p.catch === 'function') { pendingWrites.push(p); p.catch(() => {}); }
      } catch (_) { /* persistence must never break a request */ }
    };
    try {
      const raw = await env.CONVOCO_KV.get('state/v1');
      if (raw) store.loadSnapshot(JSON.parse(raw));
    } catch (_) { /* fresh state */ }
  }
}

/** Adapt a Fetch Request to the handler's req shape (method, url,
 *  lowercase header map, data/end event replay for readBody). */
function toReq(request, bodyText) {
  const u = new URL(request.url);
  const headers = {};
  request.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  return {
    method: request.method,
    url: u.pathname + u.search,
    headers,
    on(ev, fn) {
      if (ev === 'data' && bodyText) fn(bodyText);
      if (ev === 'end') fn();
    },
    destroy() {},
  };
}

function toRes() {
  return {
    statusCode: 200, headersOut: {}, bodyOut: '',
    writeHead(status, headers) { this.statusCode = status; this.headersOut = headers || {}; },
    end(data) { this.bodyOut = data == null ? '' : String(data); },
  };
}

export default {
  async fetch(request, env, ctx) {
    if (!hydrated) hydrated = hydrate(env || {});
    await hydrated;
    const bodyText = (request.method === 'GET' || request.method === 'HEAD') ? '' : await request.text();
    const res = toRes();
    await handleRequest(toReq(request, bodyText), res);
    if (pendingWrites.length) { const w = pendingWrites.splice(0); await Promise.allSettled(w); }
    return new Response(res.bodyOut, { status: res.statusCode, headers: res.headersOut });
  },
};
