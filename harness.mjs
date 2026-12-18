/**
 * Local harness: runs the Worker build (worker/src/index.mjs) under
 * Node's Fetch API with a Map-backed fake KV and a fake Durable
 * Object namespace (one in-process ConvocoState instance, Map-backed
 * storage), behind a plain HTTP listener, so the reference agent
 * client can run against the Worker code path unchanged. This is a
 * test rig, not a deployment.
 * Usage: node worker/harness.mjs [port]
 */
import http from 'node:http';

const workerMod = await import('./src/index.mjs');
const worker = workerMod.default;

/** Fake Durable Object namespace: idFromName/get in the shape the
 *  entry expects, one persistent ConvocoState instance per name,
 *  backed by Map storage with the DO storage get/put/delete surface. */
function makeFakeStateNamespace(StateClass, doEnv) {
  const instances = new Map();
  return {
    idFromName(name) { return String(name); },
    get(id) {
      const key = String(id);
      if (!instances.has(key)) {
        const data = new Map();
        const storage = {
          async get(k) { return data.has(k) ? data.get(k) : undefined; },
          async put(k, v) { data.set(k, v); },
          async delete(k) { return data.delete(k); },
        };
        instances.set(key, new StateClass({ storage }, doEnv));
      }
      const instance = instances.get(key);
      return { fetch: (request) => instance.fetch(request) };
    },
  };
}

const PORT = parseInt(process.argv[2] || '8793', 10);
const BASE = `http://localhost:${PORT}`;
const kvData = new Map();
const env = {
  BASE_URL: BASE,
  ALLOW_SIMULATE: '1',
  ALLOW_TEST_PAYMENTS: '1',
  CONVOCO_KV: {
    async get(k) { return kvData.has(k) ? kvData.get(k) : null; },
    async put(k, v) { kvData.set(k, String(v)); },
  },
};
// Vendor plumbing passthrough (vendor lane, 2026-12-18): forward the
// plumbing selection + vendor config when the operator sets them, so
// the Worker build's Recall adapter can be rehearsed under the harness
// exactly as production bindings would drive it.
for (const k of ['PLUMBING_ADAPTER', 'RECALL_API_KEY', 'RECALL_REGION', 'RECALL_API_BASE', 'PLUMBING_INGEST_SECRET', 'PLUMBING_TTS_PROVIDER', 'DEEPGRAM_API_KEY', 'RECALL_ZOOM_USER_EMAIL', 'RECALL_ZOOM_OBF_TOKEN_URL', 'RECALL_ZOOM_ZAK_URL', 'RECALL_JOIN_TIMEOUT_MS']) {
  if (process.env[k] !== undefined) env[k] = process.env[k];
}
env.CONVOCO_STATE = makeFakeStateNamespace(workerMod.ConvocoState, env);

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
    const request = new Request(BASE + req.url, {
      method: req.method,
      headers: req.headers,
      body: hasBody && body.length ? body : undefined,
    });
    const response = await worker.fetch(request, env, {});
    const buf = Buffer.from(await response.arrayBuffer());
    const headers = {};
    response.headers.forEach((v, k) => { headers[k] = v; });
    res.writeHead(response.status, headers);
    res.end(buf);
  } catch (e) {
    res.writeHead(500, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'harness', detail: e.message }));
  }
});
server.listen(PORT, () => console.log(`convoco worker harness on ${BASE} (fake KV + fake DO, test env)`));
