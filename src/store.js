'use strict';
/**
 * Convoco core store.
 * Local build: in-memory Maps with write-through JSON snapshot.
 * Production mapping (see DEPLOYMENT.md): rooms/tokens/grades -> KV,
 * meetings/receipts/tool-log -> D1. The service only touches state
 * through this module, so the swap is contained.
 */
class Store {
  constructor() {
    // Worker build: no filesystem. State hydrates from a KV snapshot
    // (loadSnapshot) and persists through the onSave hook (serialize).
    this.onSave = null;
    this.rooms = new Map();        // room_id -> room
    this.roomsBySlug = new Map();  // slug -> room_id
    this.deviceCodes = new Map();  // device_code -> record
    this.userCodes = new Map();    // user_code -> device_code
    this.tokens = new Map();       // access_token -> token record
    this.refreshTokens = new Map();// refresh_token -> token record (access token key)
    this.meetings = new Map();     // meeting_id -> meeting
    this.grades = new Map();      // `${room_id}::${agent_label}` -> grade of record
    this.receipts = new Map();     // receipt_id -> receipt
    this.payments = new Map();     // payment_id -> payment record (upgrade route)
    this.hosts = new Map();        // normalized host email -> { email, free_meetings_left, created_at } — the free allowance lives HERE, per host, so room-spinning cannot multiply it
    this.webhookEvents = new Map();// PayPal event id -> { at, event_type, room_id } — processed-event ledger; replays are inert
    this.usedPaymentNonces = new Map(); // x402 authorization nonce -> { room_id, at, tx } — settled proofs are single-use
    this.selfTests = new Map();    // `${room_id}::${agent_label}` -> { nonce, checks, at } (ephemeral; binds the grade of record to a real run)
    this.recorders = new Map();    // bot_id -> passive recorder record (operator route: handle + pointers; persisted so a stop survives an isolate restart)
    this.manifestFetches = [];     // {room_id, agent_label, at}
  }

  loadSnapshot(d) {
    // Replace, never merge: the snapshot is the freshest durable state,
    // and an entry absent from it (a revoked token, a consumed device
    // code) must stop existing here too. Merging would resurrect
    // revocations on any isolate that had hydrated the entry earlier.
    for (const m of [this.rooms, this.roomsBySlug, this.meetings, this.receipts, this.grades, this.payments, this.hosts, this.webhookEvents, this.usedPaymentNonces, this.deviceCodes, this.userCodes, this.tokens, this.refreshTokens, this.selfTests, this.recorders]) m.clear();
    try {
      for (const [k, v] of Object.entries(d.rooms || {})) { this.rooms.set(k, v); this.roomsBySlug.set(v.slug, k); }
      for (const [k, v] of Object.entries(d.meetings || {})) this.meetings.set(k, v);
      for (const [k, v] of Object.entries(d.receipts || {})) this.receipts.set(k, v);
      for (const [k, v] of Object.entries(d.grades || {})) this.grades.set(k, v);
      for (const [k, v] of Object.entries(d.payments || {})) this.payments.set(k, v);
      for (const [k, v] of Object.entries(d.hosts || {})) this.hosts.set(k, v);
      for (const [k, v] of Object.entries(d.webhookEvents || {})) this.webhookEvents.set(k, v);
      for (const [k, v] of Object.entries(d.usedPaymentNonces || {})) this.usedPaymentNonces.set(k, v);
      // Auth state (device codes, tokens, self-test runs) IS persisted:
      // in the Worker build every isolate cold start is a restart, and a
      // code or token that exists on only one isolate makes the connect
      // flow fail at random (production gate, 2026-12-18: approve ->
      // code_not_found, token -> unauthorized, minutes after issuance).
      // Expiry and revocation are enforced at read time, so persisting
      // them changes no security property.
      for (const [k, v] of Object.entries(d.deviceCodes || {})) this.deviceCodes.set(k, v);
      for (const [k, v] of Object.entries(d.userCodes || {})) this.userCodes.set(k, v);
      for (const [k, v] of Object.entries(d.tokens || {})) this.tokens.set(k, v);
      for (const [k, v] of Object.entries(d.refreshTokens || {})) this.refreshTokens.set(k, v);
      for (const [k, v] of Object.entries(d.selfTests || {})) this.selfTests.set(k, v);
      for (const [k, v] of Object.entries(d.recorders || {})) this.recorders.set(k, v);
    } catch (_) { /* fresh store */ }
  }

  serialize() {
    return JSON.stringify({
      rooms: Object.fromEntries(this.rooms),
      meetings: Object.fromEntries(this.meetings),
      receipts: Object.fromEntries(this.receipts),
      grades: Object.fromEntries(this.grades),
      payments: Object.fromEntries(this.payments),
      hosts: Object.fromEntries(this.hosts),
      webhookEvents: Object.fromEntries(this.webhookEvents),
      usedPaymentNonces: Object.fromEntries(this.usedPaymentNonces),
      deviceCodes: Object.fromEntries(this.deviceCodes),
      userCodes: Object.fromEntries(this.userCodes),
      tokens: Object.fromEntries(this.tokens),
      refreshTokens: Object.fromEntries(this.refreshTokens),
      selfTests: Object.fromEntries(this.selfTests),
      recorders: Object.fromEntries(this.recorders),
    });
  }

  save() {
    if (this.onSave) this.onSave();
  }
}

module.exports = { Store };
