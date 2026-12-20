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
 * src/server.js; see worker/README.md).
 *
 * STATE LIVES IN A DURABLE OBJECT (class ConvocoState below), not in
 * a KV snapshot. The production gate (2026-12-18) proved the KV
 * design cannot work, twice over:
 *  - v1 (hydrate once per isolate, auth state unpersisted): the
 *    connect flow failed at random — approve -> code_not_found,
 *    token -> unauthorized, rooms/check stale, context 404 —
 *    because each isolate served whatever it cold-started with.
 *  - v2 (auth state persisted, re-hydrate from KV on every request):
 *    still failed — KV reads can lag writes by seconds across colos,
 *    so an isolate could hydrate a snapshot from BEFORE a device
 *    code was issued (approve -> code_not_found again), and its next
 *    save then overwrote the newer snapshot with its stale one.
 * A single Durable Object is the one strongly-consistent home the
 * store always assumed: one instance, one in-memory store, durable
 * write-through to DO storage on every save(). The object hydrates
 * once from its own storage (seeded once from the legacy KV snapshot
 * if storage is empty, so pre-DO production state carries over) and
 * serializes its requests, so hydrate -> handle -> flush is atomic.
 * store.js remains the only state touchpoint; the row-level D1
 * mapping in DEPLOYMENT.md is still the scale step beyond this.
 * If the CONVOCO_STATE binding is ever absent, the Worker falls back
 * to the v2 KV behaviour in-process — degraded, never dark.
 */
import serverPkg from './server.js';

const { handleRequest, configure, store, drainBackground } = serverPkg;

const pendingWrites = [];

/* Persistence health (swarm D12): a failed state write used to
 * vanish into a swallowed catch — the request answered fine and the
 * state was simply gone on the next cold start, and the KV fallback
 * re-hydrated from its snapshot on EVERY request, so a stale
 * snapshot could silently resurrect entitlement state a newer
 * request had already replaced. Failures are now counted, logged
 * (visible in the Workers log), and stamped on responses via the
 * x-convoco-persistence header until they stop, so the failure is a
 * visible fact, not a silent loss. Persistence still never breaks a
 * request; it just never fails quietly again. */
const persistenceHealth = { failures: 0, last_error: null, last_failure_at: null };
function noteWriteFailure(e) {
  persistenceHealth.failures += 1;
  persistenceHealth.last_error = String((e && e.message) || e || 'unknown').slice(0, 200);
  persistenceHealth.last_failure_at = new Date().toISOString();
  console.error('convoco: state write failed:', persistenceHealth.last_error);
}
function trackWrite(p) {
  if (p && typeof p.catch === 'function') { pendingWrites.push(p); p.catch((e) => noteWriteFailure(e)); }
}

let kvHydrated = false;
async function hydrateFromKV(env) {
  configure(env);
  if (env && env.CONVOCO_KV) {
    store.onSave = () => {
      try { trackWrite(env.CONVOCO_KV.put('state/v1', store.serialize())); }
      catch (e) { noteWriteFailure(e); }
    };
    // Hydrate ONCE per isolate (swarm D12): the fallback's job is to
    // degrade, not to resurrect. The first request loads the KV
    // snapshot; from then on this isolate's own writes are the
    // truth, exactly as the Durable Object path hydrates once.
    if (!kvHydrated) {
      kvHydrated = true;
      try {
        const raw = await env.CONVOCO_KV.get('state/v1');
        if (raw) store.loadSnapshot(JSON.parse(raw));
      } catch (_) { /* fresh state */ }
    }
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

/** Run the core handler for one request against the already-hydrated
 *  store. Shared by the Durable Object and the no-binding fallback. */
async function runCore(request, env) {
  const bodyText = (request.method === 'GET' || request.method === 'HEAD') ? '' : await request.text();
  const res = toRes();
  // run_check fetches its sources over HTTP, and a legitimate source
  // is the service's own documents (the connect document is the
  // canonical example). A plain self-fetch would re-enter this
  // Worker and queue BEHIND the very request waiting on it — a
  // deadlock the request serialization would otherwise guarantee.
  // So while a request is being handled, own-origin GETs of non-API
  // documents are served internally from the already-hydrated store
  // (read-only handlers; no second hydration, no queue re-entry).
  // A core miss on that internal serve (a static-owned page the
  // core does not own) falls back to the origin, mirroring the
  // outer pipeline's coreMiss pass-through — see the wrapper below.
  // Everything else uses the real fetch, untouched.
  const realFetch = globalThis.fetch;
  const selfOrigin = new URL(env.BASE_URL || request.url).origin;
  globalThis.fetch = async (input, init) => {
    try {
      const u = new URL(typeof input === 'string' ? input : input.url);
      const method = ((init && init.method) || (typeof input !== 'string' && input.method) || 'GET').toUpperCase();
      if (method === 'GET' && u.origin === selfOrigin && !u.pathname.startsWith('/api/') && u.pathname !== '/mcp') {
        const inner = toRes();
        await handleRequest(toReq(new Request(u.toString(), { headers: (init && init.headers) || {} }), ''), inner);
        /* S1 demo fix (2026-12-19): the internal serve answers only
         * what the CORE owns. A static-owned page (/price is the
         * canonical case) is a core miss here — the core's generic
         * 404 — and returning it raw made run_check report "Source
         * fetch returned HTTP 404" for the service's own public
         * pages (rcpt_0c0851f10df8), because the pass-through
         * fallback (coreMiss -> fetchOrigin) lives in the outer
         * pipeline and never sees this inner response. On a core
         * miss, with the pass-through armed, fall back to the
         * origin — marked x-convoco-self-fetch so the pipeline
         * serves it from the origin WITHOUT routing it into this
         * Durable Object (see the self-fetch branch in
         * fetchPipeline): a same-zone fetch issued from inside the
         * DO otherwise re-enters the pipeline, queues on the DO
         * chain behind this very request, and only a timeout
         * frees it (proven live twice: rcpt_eeae0305a767 burned
         * the caller's 5s abort queued; rcpt_05ec4c11cb6f burned
         * this fetch's own 4s bound the same way). Disarmed
         * (local/test posture) the internal 404 stands, exactly as
         * before. An origin failure also falls back to the internal
         * response: the fallback can only improve the answer. */
        const armed = Boolean(env && env.STATIC_ORIGIN) || Boolean(env && env.BASE_URL === 'https://convoco.tech');
        if (armed && coreMiss({ method: 'GET', headers: { get: () => null } }, u.pathname, inner.statusCode, inner.bodyOut)) {
          try {
            const target = (env.STATIC_ORIGIN || u.origin) + u.pathname + u.search;
            const hdrs = new Headers((init && init.headers) || {});
            hdrs.set('x-convoco-passthrough', '1');
            hdrs.set('x-convoco-self-fetch', '1');
            const originRes = await realFetch(target, { method: 'GET', headers: hdrs, redirect: 'follow', signal: AbortSignal.timeout(4000) });
            if (originRes) return originRes;
          } catch (_) { /* origin unreachable: keep the internal response */ }
        }
        return new Response(inner.bodyOut, { status: inner.statusCode, headers: inner.headersOut });
      }
    } catch (_) { /* fall through to the real fetch */ }
    return realFetch(input, init);
  };
  try {
    await handleRequest(toReq(request, bodyText), res);
  } finally {
    globalThis.fetch = realFetch;
  }
  if (pendingWrites.length) { const w = pendingWrites.splice(0); await Promise.allSettled(w); }
  const headersOut = { ...(res.headersOut || {}) };
  if (persistenceHealth.failures > 0) headersOut['x-convoco-persistence'] = `write-failures:${persistenceHealth.failures} last:${persistenceHealth.last_failure_at}`;
  return new Response(res.bodyOut, { status: res.statusCode, headers: headersOut });
}

/* ------------------------- the state object -------------------------
 * One global instance ('global') holds the entire store. Requests
 * are chained so a request's hydrate/mutations/flush can never
 * interleave with another's inside the object. */
export class ConvocoState {
  constructor(state, env) {
    this.state = state;
    this.env = env || {};
    this.hydrated = false;
    this.chain = Promise.resolve();
  }

  fetch(request) {
    const run = this.chain.then(() => this.handle(request));
    this.chain = run.catch(() => {});
    return run;
  }

  async handle(request) {
    const env = this.env;
    if (!this.hydrated) {
      configure(env);
      const storage = this.state.storage;
      store.onSave = () => {
        try { trackWrite(storage.put('state/v1', store.serialize())); }
        catch (e) { noteWriteFailure(e); }
      };
      let raw = null;
      try { raw = await storage.get('state/v1'); } catch (_) { /* fresh state */ }
      if ((raw === null || raw === undefined) && env.CONVOCO_KV) {
        // One-time carry-over: the pre-DO build kept state in KV.
        try {
          const kvRaw = await env.CONVOCO_KV.get('state/v1');
          if (kvRaw) { raw = kvRaw; await storage.put('state/v1', kvRaw); }
        } catch (_) { /* fresh state */ }
      }
      if (raw) { try { store.loadSnapshot(JSON.parse(raw)); } catch (_) { /* fresh state */ } }
      this.hydrated = true;
    }
    const resp = await runCore(request, env);
    /* Background jobs the handler registered (the post-end vendor
     * harvest, Defect A fix) must outlive the response without
     * queueing on this object's request chain — that queue is
     * exactly what the harvest used to stall. waitUntil keeps the
     * object alive for them; the jobs themselves interleave at
     * their own awaits and mutate only through the store's
     * synchronous save, so a chained request never sees torn
     * state. */
    if (typeof drainBackground === 'function') {
      for (const p of drainBackground()) { try { this.state.waitUntil(p); } catch (_) { /* a job must never break a response */ } }
    }
    return resp;
  }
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

/* Security headers for static-owned responses (deep sweep 2, 2026-12-18):
 * GitHub Pages serves the site with NO security headers — the payment
 * page included — while every core-served page carries the full set.
 * The pass-through stamps them on the way out. The four simple headers
 * match the core's exactly; the CSP is shaped to the site's real
 * surface (same-origin assets + inline blocks, Google Fonts, the
 * PayPal SDK) instead of the core's 'none' policy, which would break
 * the homepage's inline script and the checkout. */
const STATIC_SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'strict-transport-security': 'max-age=31536000',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://www.paypal.com https://www.sandbox.paypal.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self' https://www.paypal.com https://www.sandbox.paypal.com https://api.paypal.com https://api-m.paypal.com; frame-src https://www.paypal.com https://www.sandbox.paypal.com; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};
function stampStaticHeaders(res) {
  if (!res) return res;
  const headers = new Headers(res.headers);
  /* FO-N17 (elite swarm, 2026-12-18): the static origin's wildcard
   * Access-Control-Allow-Origin does not ride onto the apex — the
   * pass-through deletes it rather than forwarding it. */
  headers.delete('access-control-allow-origin');
  for (const [k, v] of Object.entries(STATIC_SECURITY_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

async function fetchOrigin(env, request) {
  const u = new URL(request.url);
  const target = (env.STATIC_ORIGIN || u.origin) + u.pathname + u.search;
  const headers = new Headers(request.headers);
  headers.delete('host');
  /* The self-fetch marker never rides to the origin: it is the
   * pipeline's own signal (see fetchPipeline), and deleting it here
   * is what keeps the origin subrequest from re-triggering the
   * self-fetch branch on its way through. */
  headers.delete('x-convoco-self-fetch');
  headers.set('x-convoco-passthrough', '1');
  try {
    return stampStaticHeaders(await fetch(target, { method: request.method, headers, redirect: 'follow' }));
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

function coreMiss(request, pathname, statusCode, bodyOut) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false;
  if (statusCode !== 404) return false;
  /* Dotted receipt names are static-file territory (the estate's
   * sample receipt JSON): the core's 404 for one always falls back
   * to the origin's file, whatever shape content negotiation gave
   * the 404 (O2: a browser-shaped arrival gets the HTML page, whose
   * body carries no JSON error to read). */
  if (/^\/receipts\/[^/]+\.[^/]+$/.test(pathname)) return true;
  let err = null;
  try { err = JSON.parse(bodyOut).error; } catch (_) { return false; }
  if (err === 'not_found') return !pathname.startsWith('/api/') && pathname !== '/mcp';
  if (err === 'receipt_not_found') return /^\/receipts\/[^/]+\.[^/]+$/.test(pathname);
  return false;
}

// Fallback path (no CONVOCO_STATE binding): the v2 KV behaviour,
// kept so a missing binding degrades the service instead of
// darkening it. Requests are chained for the same atomicity the
// Durable Object gives the primary path.
let fallbackChain = Promise.resolve();

export default {
  /* Vault-billing renewal clock (PAYPAL_BILLING_MODE=vault): the cron
   * trigger in wrangler.toml fires hourly and posts to the core's own
   * internal renewals door with the shared secret — the same door the
   * Node build's timer calls. The sweep is idempotent per room+period,
   * so an extra or duplicated tick charges nothing twice. Without
   * RENEWALS_SECRET (or in subscriptions mode) the door fails closed
   * and this is a no-op. */
  scheduled(event, env, ctx) {
    env = env || {};
    if (!env.RENEWALS_SECRET) return;
    const base = String(env.BASE_URL || 'https://convoco.tech').replace(/\/$/, '');
    ctx.waitUntil(fetch(`${base}/api/v1/internal/renewals/run`, {
      method: 'POST',
      headers: { 'x-convoco-renewals-secret': env.RENEWALS_SECRET },
    }).catch(() => {}));
  },
  fetch(request, env, ctx) {
    env = env || {};
    const u0 = new URL(request.url);
    /* O3 (discovery swarm, 2026-12-18): two canonical redirects at
     * the edge. /claim/ collapses to /claim (the trailing-slash twin
     * served a duplicate of the claim page). Plain http upgrades to
     * https — but only in the production posture (BASE_URL is the
     * https apex and the host matches it), so the local pass-through
     * harness, which serves http://localhost, is never redirected. */
    if (u0.pathname === '/claim/') {
      u0.pathname = '/claim';
      return Promise.resolve(Response.redirect(u0.toString(), 301));
    }
    if (u0.protocol === 'http:' && typeof env.BASE_URL === 'string' && env.BASE_URL.startsWith('https://')) {
      let baseHost = '';
      try { baseHost = new URL(env.BASE_URL).host; } catch (_) { baseHost = ''; }
      if (baseHost && u0.host === baseHost) {
        u0.protocol = 'https:';
        return Promise.resolve(Response.redirect(u0.toString(), 301));
      }
    }
    /* O1 (discovery swarm, 2026-12-18): HEAD is answered by running
     * the whole pipeline as GET and returning its status and headers
     * with no body — link checkers and uptime probes get the truth
     * (a live page is 200, a missing one is 404) instead of the
     * router's blanket 405. */
    if (request.method === 'HEAD') {
      const getReq = new Request(request.url, { method: 'GET', headers: request.headers });
      return this.fetchPipeline(getReq, env, ctx).then((resp) => new Response(null, { status: resp.status, statusText: resp.statusText, headers: resp.headers }));
    }
    return this.fetchPipeline(request, env, ctx);
  },
  fetchPipeline(request, env, ctx) {
    env = env || {};
    const run = (async () => {
      const pathname = new URL(request.url).pathname;
      /* Self-fetch branch (S1 defect 1, final form, 2026-12-19):
       * runCore's fetch wrapper marks its own-origin origin
       * fallbacks with x-convoco-self-fetch. Such a request is
       * served from the ORIGIN here, at the top of the pipeline,
       * WITHOUT touching the Durable Object: a same-zone fetch
       * issued from inside the DO re-enters this pipeline and
       * would queue on the DO chain behind the very request
       * waiting on it (proven live twice, rcpt_eeae0305a767 and
       * rcpt_05ec4c11cb6f — the check burned its whole timeout
       * queued, then fell back to the core's 404). fetchOrigin
       * deletes the marker from its own subrequest, so this
       * branch cannot loop. Scope mirrors the wrapper's
       * interception (GET, never /api/*, never /mcp): what it can
       * serve is the public static site's bytes, the same content
       * the coreMiss pass-through serves any caller. */
      const envArmed = Boolean(env.STATIC_ORIGIN) || env.BASE_URL === 'https://convoco.tech';
      if (envArmed && request.method === 'GET' && request.headers.get('x-convoco-self-fetch') === '1'
        && !pathname.startsWith('/api/') && pathname !== '/mcp') {
        const originRes = await fetchOrigin(env, request);
        if (originRes) return originRes;
      }
      const armed = passthroughArmed(env, request);
      if (armed && staticFirst(request, pathname)) {
        const originRes = await fetchOrigin(env, request);
        if (originRes) return originRes;
      }
      if (env.CONVOCO_STATE) {
        const stub = env.CONVOCO_STATE.get(env.CONVOCO_STATE.idFromName('global'));
        const resp = await stub.fetch(request);
        if (armed && coreMiss(request, pathname, resp.status, resp.status === 404 ? await resp.clone().text() : '')) {
          const originRes = await fetchOrigin(env, request);
          if (originRes) {
            const wantsHtml = (request.headers.get('accept') || '').includes('text/html');
            if (originRes.status !== 404 || wantsHtml) return originRes;
          }
        }
        return resp;
      }
      await hydrateFromKV(env);
      const resp = await runCore(request, env);
      if (ctx && typeof ctx.waitUntil === 'function' && typeof drainBackground === 'function') {
        for (const p of drainBackground()) { try { ctx.waitUntil(p); } catch (_) { /* a job must never break a response */ } }
      }
      if (armed && coreMiss(request, pathname, resp.status, resp.status === 404 ? await resp.clone().text() : '')) {
        const originRes = await fetchOrigin(env, request);
        if (originRes) {
          const wantsHtml = (request.headers.get('accept') || '').includes('text/html');
          if (originRes.status !== 404 || wantsHtml) return originRes;
        }
      }
      return resp;
    })();
    if (!env.CONVOCO_STATE) {
      const chained = fallbackChain.then(() => run);
      fallbackChain = chained.catch(() => {});
      return chained;
    }
    return run;
  },
};
