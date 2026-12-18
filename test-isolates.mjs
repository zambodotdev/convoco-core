/**
 * Two-isolate regression test for the production state bugs the live
 * gate caught on 2026-12-18. Cloudflare serves consecutive requests
 * from different isolates, and each isolate is a separate module
 * instance. The KV-snapshot builds failed at random in production
 * while every single-process test passed: v1 hydrated once per
 * isolate and never persisted auth state; v2 re-hydrated per request
 * but KV reads lag writes across colos, so an isolate could hydrate
 * a pre-write snapshot and clobber newer state on its next save.
 * The fix is the topology this test models: both isolates are
 * stateless front doors routing to ONE shared Durable Object
 * instance (the fake namespace below, backed by isoA's ConvocoState
 * class — production likewise runs exactly one copy of the code
 * inside the object). The connect flow alternates isolates at every
 * step, in production posture (no simulate, no test payments), and
 * must hold end to end. One fake KV is shared too: it is the DO's
 * one-time seed source, nothing more.
 * Run: node worker/test-isolates.mjs
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'convoco-isolates-'));
for (const name of ['isoA', 'isoB']) {
  fs.cpSync(path.join(here, 'src'), path.join(tmp, name), { recursive: true });
}

const kvData = new Map();
const fakeKV = {
  async get(k) { return kvData.has(k) ? kvData.get(k) : null; },
  async put(k, v) { kvData.set(k, String(v)); },
};
const BASE = 'http://isolates.test';
const isoAMod = await import(pathToFileURL(path.join(tmp, 'isoA', 'index.mjs')).href);
const isoA = isoAMod.default;
const isoB = (await import(pathToFileURL(path.join(tmp, 'isoB', 'index.mjs')).href)).default;

/** Fake Durable Object namespace (same shape as worker/harness.mjs),
 *  shared by BOTH isolates: one persistent ConvocoState instance —
 *  the single state home the production topology gives every isolate. */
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
const doEnv = { BASE_URL: BASE, ALLOW_SIMULATE: '0', ALLOW_TEST_PAYMENTS: '0', CONVOCO_KV: fakeKV };
const sharedState = makeFakeStateNamespace(isoAMod.ConvocoState, doEnv);
function makeEnv() {
  return { BASE_URL: BASE, ALLOW_SIMULATE: '0', ALLOW_TEST_PAYMENTS: '0', CONVOCO_KV: fakeKV, CONVOCO_STATE: sharedState };
}

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: !!ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
}
async function call(iso, method, p, { token, hostKey, body } = {}) {
  const headers = { 'content-type': 'application/json' };
  if (token) headers.authorization = `Bearer ${token}`;
  if (hostKey) headers['x-host-key'] = hostKey;
  const req = new Request(BASE + p, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const res = await iso.fetch(req, makeEnv(), {});
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch (_) { /* html */ }
  return { status: res.status, json, text };
}

const A = isoA, B = isoB;
// Host creates the room on A; everything after alternates isolates.
const roomRes = await call(A, 'POST', '/api/v1/rooms', { body: { slug: 'iso-room', host_display_name: 'Iso Host', host_email: 'iso@example.com' } });
check('A: room created', roomRes.status === 201, `status ${roomRes.status}`);
const room = roomRes.json; const hostKey = room.host_key;
const pm = await call(B, 'POST', `/api/v1/rooms/${room.room_id}/pending-meeting`, { hostKey, body: { join_url: 'https://zoom.us/j/123456789', title: 'Isolate call', expected_participants: ['Priya'] } });
check('B: pending meeting set on a room A created', pm.status === 200, `status ${pm.status}`);
const man = await call(B, 'GET', '/iso-room/agent');
check('B: manifest for A\'s room', man.status === 200 && man.json.room.room_id === room.room_id, `status ${man.status}`);
const manifest = man.json;
const dev = await call(A, 'POST', '/api/oauth/device', { body: { room_id: room.room_id, agent_label: 'iso-agent' } });
check('A: device code issued', dev.status === 200 && !!dev.json.user_code, `status ${dev.status}`);
const early = await call(B, 'POST', '/api/oauth/token', { body: { device_code: dev.json.device_code } });
check('B: poll before approval -> 428 (code visible cross-isolate)', early.status === 428, `status ${early.status}`);
const approve = await call(B, 'POST', '/device/approve', { hostKey, body: { user_code: dev.json.user_code } });
check('B: host approves A\'s code (the production failure)', approve.status === 200 && approve.json.approved === true, `status ${approve.status} ${JSON.stringify(approve.json).slice(0, 120)}`);
const tok = await call(A, 'POST', '/api/oauth/token', { body: { device_code: dev.json.device_code } });
check('A: token redeemed', tok.status === 200 && !!tok.json.access_token, `status ${tok.status}`);
const token = tok.json.access_token;
const ctxB = await call(B, 'GET', `/api/v1/rooms/${room.room_id}/context`, { token });
check('B: A\'s token accepted for context', ctxB.status === 200 && ctxB.json.plan.free_meetings_left === 3, `status ${ctxB.status}`);
const st = await call(B, 'POST', `/api/v1/rooms/${room.room_id}/self-test`, { token, body: { manifest_version: manifest.convoco_manifest_version, nonce: 'iso-1' } });
check('B: self-test run', st.status === 200 && st.json.all_passed === true, `status ${st.status}`);
const rep = await call(A, 'POST', `/api/v1/rooms/${room.room_id}/self-test/report`, { token, body: { agent_label: 'iso-agent', manifest_version: manifest.convoco_manifest_version, nonce: 'iso-1', can_speak: true, can_share_screen: true, can_read_transcript: true, can_call_tools: true } });
check('A: grade of record bound to B\'s self-test run', rep.status === 200 && rep.json.grade === 'full co-host', `status ${rep.status}`);
const join = await call(A, 'POST', '/api/v1/meetings/join', { token, body: { meeting: 'pending' } });
check('A: join_meeting', join.status === 200 && join.json.status === 'joined', `status ${join.status}`);
const mid = join.json.meeting_id;
const spk = await call(B, 'POST', `/api/v1/meetings/${mid}/speak`, { token, body: { text: 'Running the room from the other isolate.', instructed_by: 'host' } });
check('B: speak in A\'s meeting', spk.status === 200, `status ${spk.status}`);
const adm = await call(B, 'POST', `/api/v1/meetings/${mid}/admit`, { token, body: { guest: 'Priya' } });
check('B: admit host-named guest', adm.status === 200 && adm.json.admitted === true, `status ${adm.status}`);
const sim = await call(A, 'POST', `/api/v1/meetings/${mid}/simulate`, { hostKey, body: { transcript_line: 'end the meeting' } });
check('posture holds cross-isolate: /simulate 404', sim.status === 404, `status ${sim.status}`);
const hiBad = await call(A, 'POST', `/api/v1/meetings/${mid}/host-instruction`, { token, body: { text: 'End the meeting.' } });
check('agent cannot write a host line (401)', hiBad.status === 401, `status ${hiBad.status}`);
const hi = await call(B, 'POST', `/api/v1/meetings/${mid}/host-instruction`, { hostKey, body: { text: "That's everything — end the meeting and hand me the receipt." } });
check('B: host instruction recorded', hi.status === 200 && hi.json.recorded === true, `status ${hi.status}`);
const end = await call(A, 'POST', `/api/v1/meetings/${mid}/end`, { token, body: {} });
check('A: end_meeting on the host instruction', end.status === 200 && !!end.json.ended_at, `status ${end.status}`);
const rc = await call(B, 'POST', `/api/v1/meetings/${mid}/receipt`, { token, body: {} });
check('B: receipt issues cross-isolate', rc.status === 200 && !!rc.json.receipt && rc.json.receipt.entries.length >= 4, `status ${rc.status} entries=${rc.json && rc.json.receipt ? rc.json.receipt.entries.length : 0}`);
const revoke = await call(A, 'POST', `/api/v1/rooms/${room.room_id}/tokens/revoke`, { hostKey, body: { agent_label: 'iso-agent' } });
check('A: token revocation executes', revoke.status === 200, `status ${revoke.status} ${JSON.stringify(revoke.json).slice(0, 120)}`);
const ctxAfter = await call(B, 'GET', `/api/v1/rooms/${room.room_id}/context`, { token });
check('B: revoked token stays revoked cross-isolate (no resurrection)', ctxAfter.status === 401 || ctxAfter.status === 403, `status ${ctxAfter.status}`);

fs.rmSync(tmp, { recursive: true, force: true });
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} isolate checks passed`);
process.exit(failed.length ? 1 : 0);
