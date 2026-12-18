'use strict';
/**
 * Worker-port proof, three legs:
 *  1. The pure-JS sha256 matches node:crypto (FIPS vectors + randoms).
 *  2. The Worker receipt module produces byte-identical AER-1 artifacts
 *     (canonical_bytes + output_hash) to the Node module for the same
 *     log entries (cross-implementation check; AER-1 receipt ids are
 *     random UUIDs by design and are the one field allowed to differ).
 *  3. The reference agent client (test/agent-client.js, unmodified)
 *     passes end to end against the Worker build under the fetch harness.
 * Leg 3 runs in a throwaway copy so the Node gate evidence in
 * test/output/ is never overwritten.
 * Usage: node worker/test-port.js
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { sha256Hex } = require('./src/sha256');
const workerReceipt = require('./src/receipt');

let failures = 0;
function check(name, ok, detail) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!ok) failures++;
}

/* leg 1: sha256 parity */
const vectors = ['', 'abc', 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', 'a'.repeat(1000000), 'Convoco — ünïcodé ✓ receipt'];
let allMatch = true;
for (const v of vectors) {
  const expected = crypto.createHash('sha256').update(v, 'utf8').digest('hex');
  if (sha256Hex(v) !== expected) allMatch = false;
}
for (let i = 0; i < 50; i++) {
  const v = crypto.randomBytes(200).toString('base64');
  if (sha256Hex(v) !== crypto.createHash('sha256').update(v, 'utf8').digest('hex')) allMatch = false;
}
check('pure-JS sha256 == node:crypto (FIPS vectors, 1MB input, unicode, 50 randoms)', allMatch);

/* leg 2: cross-implementation AER-1 parity */
const nodeReceipt = require('../src/receipt');
const gateReceipt = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'test', 'output', 'receipt.json'), 'utf8'));
const fromNode = gateReceipt.entries.map((e) => nodeReceipt.mintEntryReceipt(e, '1.0'));
const fromWorker = gateReceipt.entries.map((e) => workerReceipt.mintEntryReceipt(e, '1.0'));
const parity = fromNode.length === fromWorker.length
  && fromNode.every((r, i) => r.canonical_bytes === fromWorker[i].canonical_bytes && r.output_hash === fromWorker[i].output_hash);
check('worker receipt module produces byte-identical AER-1 artifacts for the gate entries (canonical_bytes + output_hash)', parity, fromWorker[0] && fromWorker[0].output_hash);

/* leg 3: full agent-client run against the Worker build, in a copy */
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'convoco-port-check-'));
execFileSync('cp', ['-r', path.join(__dirname, '..'), tmp + '/core']);
const coreDir = path.join(tmp, 'core');
const harness = spawn('node', ['worker/harness.mjs', '8793'], { cwd: coreDir, stdio: ['ignore', 'pipe', 'pipe'] });
let harnessLog = '';
harness.stdout.on('data', (d) => { harnessLog += d; });
harness.stderr.on('data', (d) => { harnessLog += d; });

(async () => {
  let up = false;
  for (let i = 0; i < 60 && !up; i++) {
    try { const r = await fetch('http://localhost:8793/agent'); up = r.ok; } catch (_) { await new Promise((s) => setTimeout(s, 250)); }
  }
  if (!up) { check('worker harness boots', false, harnessLog.slice(-400)); harness.kill(); process.exit(1); }
  check('worker harness boots (Worker build serving under the Fetch API)', true);
  let clientOut = '';
  try {
    clientOut = execFileSync('node', ['test/agent-client.js'], {
      cwd: coreDir,
      env: { ...process.env, BASE_URL: 'http://localhost:8793' },
      timeout: 120000,
    }).toString();
  } catch (e) {
    clientOut = (e.stdout || '').toString();
    check('agent client passes against the Worker build', false, clientOut.split('\n').slice(-4).join(' | '));
    harness.kill();
    process.exit(1);
  }
  const summary = clientOut.trim().split('\n').pop();
  check('agent client passes against the Worker build (same 61-check suite)', /61\/61 checks passed/.test(clientOut), summary);
  let verifyOut = '';
  try {
    verifyOut = execFileSync('node', ['test/verify-receipt.js', 'test/output/receipt.json'], { cwd: coreDir }).toString();
  } catch (e) { verifyOut = (e.stdout || '').toString(); }
  check('worker-issued receipt verifies independently', /VERDICT: MATCH/.test(verifyOut));
  harness.kill();
  console.log(failures ? `\nPORT PROOF: ${failures} failure(s)` : '\nPORT PROOF: all legs pass');
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error(e); harness.kill(); process.exit(2); });
