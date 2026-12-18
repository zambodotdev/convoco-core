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
    this.manifestFetches = [];     // {room_id, agent_label, at}
  }

  loadSnapshot(d) {
    try {
      for (const [k, v] of Object.entries(d.rooms || {})) { this.rooms.set(k, v); this.roomsBySlug.set(v.slug, k); }
      for (const [k, v] of Object.entries(d.meetings || {})) this.meetings.set(k, v);
      for (const [k, v] of Object.entries(d.receipts || {})) this.receipts.set(k, v);
      for (const [k, v] of Object.entries(d.grades || {})) this.grades.set(k, v);
      for (const [k, v] of Object.entries(d.payments || {})) this.payments.set(k, v);
      for (const [k, v] of Object.entries(d.hosts || {})) this.hosts.set(k, v);
      for (const [k, v] of Object.entries(d.webhookEvents || {})) this.webhookEvents.set(k, v);
      for (const [k, v] of Object.entries(d.usedPaymentNonces || {})) this.usedPaymentNonces.set(k, v);
      // Tokens and device codes are intentionally NOT persisted across restarts
      // in the local build (24h tokens; a restart is a clean re-connect).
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
    });
  }

  save() {
    if (this.onSave) this.onSave();
  }
}

module.exports = { Store };
