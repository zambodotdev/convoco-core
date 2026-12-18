/**
 * Origin pass-through proof (deploy route fix, 2026-12-18).
 *
 * The per-room shapes /<room>/agent and /<room>/connect cannot be
 * expressed as Cloudflare route patterns (wildcards are legal only at
 * the start of the hostname and the end of the path; code 10022), so
 * production routes the catch-all convoco.tech/* to this Worker and
 * the Worker passes every request the core does not own through to
 * the GitHub Pages origin. This proof stands the Worker up in front
 * of a fixture origin (STATIC_ORIGIN) and checks, byte for byte:
 *   - static-owned paths (/, /upgrade, the browser view of /agent,
 *     estate pages, static files inside routed prefixes) come back
 *     with the origin's exact bytes;
 *   - core-owned paths (the per-room manifest + room page, the JSON
 *     locator at /agent for agents, well-known, /mcp) are answered
 *     by the core, never the origin;
 *   - a miss splits by caller: browsers get the site's 404 page,
 *     agents keep the core's JSON hint.
 * Usage: node worker/test-passthrough.mjs
 */
import http from 'node:http';

const worker = (await import('./src/index.mjs')).default;

const ORIGIN_PORT = 8794;
const PUBLIC = 'http://localhost:8795';

const FIXTURES = new Map([
  ['/', 'FIXTURE-HOME-BYTES'],
  ['/upgrade', 'FIXTURE-UPGRADE-SHEET'],
  ['/agent', 'FIXTURE-AGENT-HTML-PAGE'],
  ['/agent/skill.md', 'FIXTURE-SKILL-MD'],
  ['/.well-known/agent-card.json', '{"fixture":"agent-card"}'],
  ['/.well-known/convoco.json', '{"fixture":"STATIC-TWIN-MUST-NOT-WIN"}'],
  ['/receipts/sample-receipt.json', '{"fixture":"sample"}'],
  ['/receipts', 'FIXTURE-RECEIPTS-PAGE'],
  ['/standups', 'FIXTURE-ESTATE-PAGE'],
]);
const origin = http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  if (FIXTURES.has(p)) { res.writeHead(200, { 'content-type': 'application/octet-stream' }); res.end(FIXTURES.get(p)); }
  else { res.writeHead(404, { 'content-type': 'text/html' }); res.end('FIXTURE-SITE-404'); }
});
await new Promise((r) => origin.listen(ORIGIN_PORT, r));

const kvData = new Map();
const env = {
  BASE_URL: PUBLIC,
  STATIC_ORIGIN: `http://localhost:${ORIGIN_PORT}`,
  ALLOW_SIMULATE: '1',
  ALLOW_TEST_PAYMENTS: '1',
  CONVOCO_KV: {
    async get(k) { return kvData.has(k) ? kvData.get(k) : null; },
    async put(k, v) { kvData.set(k, String(v)); },
  },
};

let failures = 0;
function check(name, ok, detail) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!ok) failures++;
}
async function call(path, opts = {}) {
  const res = await worker.fetch(new Request(PUBLIC + path, opts), env, {});
  return { status: res.status, body: await res.text() };
}
const HTML = { headers: { accept: 'text/html,application/xhtml+xml' } };
const JSON_ACCEPT = { headers: { accept: 'application/json' } };

let r = await call('/', HTML);
check('GET / serves the origin homepage byte-identical', r.status === 200 && r.body === 'FIXTURE-HOME-BYTES');

r = await call('/upgrade?room=whatever', HTML);
check('GET /upgrade serves the bundle PayPal sheet byte-identical', r.status === 200 && r.body === 'FIXTURE-UPGRADE-SHEET');

r = await call('/agent', HTML);
check('GET /agent with a browser Accept serves the static For-agents page', r.status === 200 && r.body === 'FIXTURE-AGENT-HTML-PAGE');

r = await call('/agent', JSON_ACCEPT);
check('GET /agent with an agent Accept serves the core JSON locator', r.status === 200 && r.body.includes('your_room_manifest') && !r.body.includes('FIXTURE'), r.body.slice(0, 80));

r = await call('/agent/skill.md');
check('GET /agent/skill.md falls back to the static file inside a routed prefix', r.status === 200 && r.body === 'FIXTURE-SKILL-MD');

r = await call('/.well-known/agent-card.json');
check('GET /.well-known/agent-card.json falls back to the static file', r.status === 200 && r.body === '{"fixture":"agent-card"}');

r = await call('/.well-known/convoco.json');
check('GET /.well-known/convoco.json is answered by the core, not the static twin', r.status === 200 && !r.body.includes('STATIC-TWIN'));

r = await call('/receipts/sample-receipt.json');
check('GET /receipts/sample-receipt.json (dotted name) falls back to the static file', r.status === 200 && r.body === '{"fixture":"sample"}');

r = await call('/receipts', HTML);
check('GET /receipts serves the static receipts page', r.status === 200 && r.body === 'FIXTURE-RECEIPTS-PAGE');

r = await call('/api/v1/rooms', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ slug: 'proof-room', host_email: 'host@example.com', host_display_name: 'Host' }) });
check('POST /api/v1/rooms creates a room through the Worker', r.status === 201, r.body.slice(0, 80));

r = await call('/proof-room/agent', JSON_ACCEPT);
check('GET /<room>/agent serves the core per-room manifest', r.status === 200 && r.body.includes('proof-room') && !r.body.includes('FIXTURE'), r.body.slice(0, 80));

r = await call('/proof-room/connect', HTML);
check('GET /<room>/connect serves the core host room page', r.status === 200 && r.body.includes('YOUR ROOM'));

r = await call('/standups', HTML);
check('GET /standups (estate page) serves origin bytes through the catch-all', r.status === 200 && r.body === 'FIXTURE-ESTATE-PAGE');

r = await call('/bogus-page', HTML);
check('browser miss gets the site 404 page', r.status === 404 && r.body === 'FIXTURE-SITE-404');

r = await call('/bogus-door', JSON_ACCEPT);
check('agent miss keeps the core JSON hint', r.status === 404 && r.body.includes('"not_found"') && r.body.includes('hint'), r.body.slice(0, 80));

r = await call('/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
check('POST /mcp initialize is answered by the core', r.status === 200 && r.body.includes('"convoco"'), r.body.slice(0, 80));

origin.close();
console.log(failures ? `\nPASSTHROUGH PROOF: ${failures} failure(s)` : '\nPASSTHROUGH PROOF: all checks pass');
process.exit(failures ? 1 : 0);
