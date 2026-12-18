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

/* ------------------------- origin pass-through -------------------------
 * Cloudflare route patterns allow a wildcard only at the start of the
 * hostname and the end of the path (a mid-path wildcard is rejected,
 * code 10022), so the per-room shapes /<room>/agent and /<room>/connect
 * — a variable segment followed by a fixed suffix — have no legal
 * pattern of their own. The one legal pattern that reaches them is
 * the catch-all (convoco.tech/*), which puts this Worker in front of
 * the whole site. The pass-through below is what makes that safe: any
 * request the core does not own is answered by fetching the GitHub
 * Pages origin and returning its response untouched, so the static
 * site serves byte-identical through the Worker.
 *
 * Static-owned, answered by the origin before the core runs:
 *   /            the homepage (the core's / handler is the local twin)
 *   /upgrade...  the bundle's PayPal sheet (the core's render is the
 *                local/test twin; in production /upgrade is static)
 *   /agent       for browsers only (Accept: text/html) — the bundle's
 *                "For agents" page; agents keep the core's JSON
 *                locator at the same URL.
 * Core-owned misses fall back the same way when the core answers its
 * generic not_found: static files live inside several routed prefixes
 * (/agent/skill.md, /.well-known/agent-card.json, the bare /receipts
 * page, every estate page). An origin 404 hands the decision back:
 * browsers get the site's own 404 page, agents keep the core's JSON
 * hint. A dotted /receipts/<name> the core does not know is a static
 * file name, never a receipt id (receipt ids are rcpt_<hex>), so it
 * falls back too. API-shaped misses (/api/*, /mcp) never fall back —
 * agents there always get the core's JSON.
 *
 * The subrequest carries x-convoco-passthrough; a request already
 * carrying it is never passed through again, so the Worker can never
 * loop through itself. Pass-through is armed only in the production
 * posture (BASE_URL is the live origin, or STATIC_ORIGIN is set
 * explicitly — the local proof uses it); the test harness runs with
 * it off and the core answers everything, exactly as before.
 */

function passthroughArmed(env, request) {
  if (!env) return false;
  if (request.headers.get('x-convoco-passthrough')) return false;
  return Boolean(env.STATIC_ORIGIN) || env.BASE_URL === 'https://convoco.tech';
}

async function fetchOrigin(env, request) {
  const u = new URL(request.url);
  const target = (env.STATIC_ORIGIN || u.origin) + u.pathname + u.search;
  const headers = new Headers(request.headers);
  headers.delete('host');
  headers.set('x-convoco-passthrough', '1');
  try {
    return await fetch(target, { method: request.method, headers, redirect: 'follow' });
  } catch (_) {
    return null; /* origin unreachable: the caller falls back to the core */
  }
}

function staticFirst(request, pathname) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false;
  if (pathname === '/' || pathname === '/upgrade' || pathname.startsWith('/upgrade/')) return true;
  if ((pathname === '/agent' || pathname === '/agent/')
    && (request.headers.get('accept') || '').includes('text/html')) return true;
  return false;
}

function coreMiss(request, pathname, res) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false;
  if (res.statusCode !== 404) return false;
  let err = null;
  try { err = JSON.parse(res.bodyOut).error; } catch (_) { return false; }
  if (err === 'not_found') return !pathname.startsWith('/api/') && pathname !== '/mcp';
  if (err === 'receipt_not_found') return /^\/receipts\/[^/]+\.[^/]+$/.test(pathname);
  return false;
}

export default {
  async fetch(request, env, ctx) {
    env = env || {};
    if (!hydrated) hydrated = hydrate(env);
    await hydrated;
    const pathname = new URL(request.url).pathname;
    const armed = passthroughArmed(env, request);
    if (armed && staticFirst(request, pathname)) {
      const originRes = await fetchOrigin(env, request);
      if (originRes) return originRes;
    }
    const bodyText = (request.method === 'GET' || request.method === 'HEAD') ? '' : await request.text();
    const res = toRes();
    await handleRequest(toReq(request, bodyText), res);
    if (pendingWrites.length) { const w = pendingWrites.splice(0); await Promise.allSettled(w); }
    if (armed && coreMiss(request, pathname, res)) {
      const originRes = await fetchOrigin(env, request);
      if (originRes) {
        const wantsHtml = (request.headers.get('accept') || '').includes('text/html');
        if (originRes.status !== 404 || wantsHtml) return originRes;
      }
    }
    return new Response(res.bodyOut, { status: res.statusCode, headers: res.headersOut });
  },
};
