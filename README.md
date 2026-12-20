# Convoco core — Cloudflare Worker port

The production-shaped build of the Convoco dynamic service, per
DEPLOYMENT.md step 1. `worker/src/server.js` is a **mechanical transform**
of `src/server.js` — same routes, same handlers, same copy — with only
the runtime seams swapped:

| Seam | Node build | Worker build |
|---|---|---|
| HTTP | `node:http` createServer | Fetch entry (`src/index.mjs`, native ES module — the module-worker format contract) adapting Request/Response to the handler's req/res shape |
| Randomness | `node:crypto` randomBytes | WebCrypto `getRandomValues` (synchronous, like the original) |
| SHA-256 | `node:crypto` createHash | Pure-JS FIPS 180-4 (`src/sha256.js`) — WebCrypto digest is async-only and the receipt hash is computed synchronously |
| Base64 | `Buffer.from` | `atob` + TextDecoder |
| Config | `process.env` | `configure(env)` from Worker bindings; production posture differs on purpose: `ALLOW_SIMULATE` defaults OFF and test payments require explicit `ALLOW_TEST_PAYMENTS=1` |
| State | `src/store.js` (Maps + JSON file) | `worker/src/store.js` — identical Maps and interface; hydrates from a KV snapshot (`state/v1`), writes through on every `save()` |

## Proof (run it: `node worker/test-port.js`)

1. Pure-JS sha256 == node:crypto on FIPS vectors, a 1 MB input, unicode,
   and 50 random inputs.
2. The Worker receipt module reproduces the Node build's gate-run
   receipt hash from the artifact alone.
3. The **unmodified** reference client (`test/agent-client.js`) passes
   **57/57** against the Worker build under a Fetch harness
   (`worker/harness.mjs`, Map-backed fake KV), and the Worker-issued
   receipt verifies independently. Run in a throwaway copy so the Node
   gate evidence is never overwritten.

## Deploy blockers (exact, as of the capstone run)

> **Historical record — resolved (S-3, deep swarm argue 1220).** This
> section is a dated snapshot of the December 2026 capstone run, kept
> for the audit trail. Every blocker below has since cleared: the
> Worker in this repo serves convoco.tech in production on
> Cloudflare, and the meeting-plumbing vendor account exists and runs
> real calls. No sentence in this section is a statement about the
> live product.

1. **No Cloudflare credential existed in the estate at that point.** No
   `CLOUDFLARE_API_TOKEN` / `CF_*` env, no wrangler config or OAuth
   session, no Cloudflare connector. zambo.dev's Cloudflare presence is
   Brennan's account with no stored API credential reachable from here.
   Unblock: Brennan (or the parent, in his signed-in session) creates a
   Cloudflare API token with Workers/KV/DNS edit scope for the
   convoco.tech zone, or runs `wrangler login` once in a signed-in
   browser session.
2. **convoco.tech was not on Cloudflare at that point.** Its nameservers were Porkbun's;
   Worker routes need the zone on Cloudflare. Unblock: add convoco.tech
   to the same Cloudflare account and change the nameservers at Porkbun
   (account step, Brennan's registrar session). Coordinate with the
   final-sweep lane: GitHub Pages HTTPS provisioning is in flight on the
   current DNS, so the NS move should land after the cert is issued, and
   the Pages A/CNAME records must be recreated in Cloudflare DNS
   (proxied = off for the Pages records; the Worker routes above are
   the only proxied paths).
3. **KV namespace did not exist** — created by blocker 1's credential:
   `wrangler kv namespace create CONVOCO_KV`, paste the id into
   `wrangler.toml`.
4. **Secrets/vars were unset** (names only): `X402_PAY_TO`,
   `X402_FACILITATOR_URL`, `PAYPAL_WEBHOOK_ID`, `PAYPAL_CLIENT_ID`,
   `PAYPAL_SECRET`. The PayPal trio waits on the payment lane's §6 step
   (Brennan creates the PayPal app + plan); `X402_PAY_TO` needs the
   service's Base wallet address.
5. **Vendor account (meeting plumbing)** — unchanged from the Node
   build at that point: with no AgentCall/Recall-class account,
   production ran with
   `ALLOW_SIMULATE=0` and the plumbing probe failed honestly; the §10
   live gate (real test call on the vendor sandbox + receipt re-verify)
   could not run until the vendor existed.

## After the blockers clear (historical — the sequence that shipped)

```
cd worker
wrangler kv namespace create CONVOCO_KV   # paste id into wrangler.toml
wrangler secret put X402_PAY_TO           # and the other four secrets
wrangler deploy
BASE_URL=https://convoco.tech node ../test/agent-client.js   # live gate re-run
node ../test/verify-receipt.js <first production receipt>
```

Plus the §8 fallback: place per-room `agent-fallback.json` files in the
static bundle from `fallback-manifest.template.json` and add the
Cloudflare fallback rule (bundle owner's lane — briefed in the capstone
report).

## State tradeoff, stated plainly

The KV snapshot is last-writer-wins across Worker isolates. At launch
scale (one host's rooms, low write rate) that is safe in practice; the
row-level mapping (rooms/tokens/grades → KV keys, meetings/receipts →
D1) is the scale step and touches only `worker/src/store.js`, exactly
as DEPLOYMENT.md promised.
