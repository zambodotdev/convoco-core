'use strict';
/**
 * Receipt generation — launch pack §2.4 "The receipt, specified", in the
 * AER-1 format (IETF Internet-Draft draft-zambo-aer1, revision -26).
 *
 * Convoco generates the receipt from its OWN server-side tool-call log.
 * The agent never authors entries; close_and_issue_receipt only triggers
 * issuance.
 *
 * AER-1, for real: every logged tool call is committed by its OWN AER-1
 * receipt carrying the eight required members — id (lowercase UUIDv4),
 * receipt_schema_version, created_at (RFC 3339), tool {name, version,
 * scope}, provenance_class, canonical_bytes (base64 of the canonical
 * {tool, inputs, output} payload), output_hash ("sha256:" + sha256 of
 * the decoded canonical bytes), verification_status. Canonicalization is
 * AER-1's own (canonicalJson ported byte-for-byte from the reference
 * kit: Unicode code-point key sort, \uXXXX escaping at/above U+0080,
 * no whitespace). The AER-1 reference verifier (verifyReceipt in the
 * kit, ~/workspace/aer1) returns an empty failure list for every receipt
 * this module mints — proven in test/verify-receipt.js, which judges
 * the artifact with the kit itself, not with this module.
 *
 * Provenance: "EXECUTED BY CONVOCO". The draft's provenance grammar
 * names the party that executed the recorded tool call. Convoco's
 * service is that party: the agent instructs, but every logged call is
 * performed by the service itself through its meeting plumbing
 * (joining, speaking, sharing, fetching check sources, ending) and is
 * written to the service's own log at execution time. It is never
 * "LOGGED BY AGENT" (the agent logs nothing and authors nothing), and
 * it is not "OBSERVED VIA GATEWAY" (Convoco is not a passive observer
 * of someone else's tools — the tools are its own surface and it
 * executes them).
 *
 * The meeting artifact is a CONTAINER (format convoco-receipt/2.0): it
 * embeds the per-entry AER-1 receipts in log order and carries the
 * meeting metadata (title, times, host, the human-readable entries
 * projection) as Convoco envelope fields — clearly outside the AER-1
 * artifacts, which commit only to {tool, inputs, output} per call.
 */
const { sha256Hex } = require('./sha256'); // Worker build: WebCrypto is async-only; see sha256.js

/* ---- platform seam (the Node build swaps these two definitions) ---- */
function sha256HexBytes(bytes) {
  return sha256Hex(bytes); // pure-JS FIPS 180-4 over the raw bytes
}
function newReceiptId() {
  return globalThis.crypto.randomUUID(); // lowercase UUIDv4
}

/* ================= AER-1 canonical JSON =================
 * Byte-identical port of the reference kit's canonicalJson
 * (~/workspace/aer1/src/canonical.ts), which mirrors Python's
 * json.dumps(value, sort_keys=True, separators=(",", ":"),
 * ensure_ascii=True) for JSON-safe values. */

function hex4(n) {
  return n.toString(16).padStart(4, '0');
}

function escapeString(s) {
  let out = '"';
  let i = 0;
  while (i < s.length) {
    const cp = s.codePointAt(i);
    const units = cp > 0xffff ? 2 : 1;
    if (cp === 0x22) out += '\\"';
    else if (cp === 0x5c) out += '\\\\';
    else if (cp === 0x08) out += '\\b';
    else if (cp === 0x0c) out += '\\f';
    else if (cp === 0x0a) out += '\\n';
    else if (cp === 0x0d) out += '\\r';
    else if (cp === 0x09) out += '\\t';
    else if (cp < 0x20) out += '\\u' + hex4(cp);
    else if (cp === 0x7f) out += '\\u007f';
    else if (cp < 0x80) out += s[i];
    else if (cp <= 0xffff) out += '\\u' + hex4(cp);
    else {
      const hi = 0xd800 + ((cp - 0x10000) >> 10);
      const lo = 0xdc00 + ((cp - 0x10000) & 0x3ff);
      out += '\\u' + hex4(hi) + '\\u' + hex4(lo);
    }
    i += units;
  }
  return out + '"';
}

function codePoints(s) {
  const out = [];
  for (let i = 0; i < s.length;) {
    const cp = s.codePointAt(i);
    out.push(cp);
    i += cp > 0xffff ? 2 : 1;
  }
  return out;
}

function compareKeys(a, b) {
  const pa = codePoints(a);
  const pb = codePoints(b);
  const n = Math.min(pa.length, pb.length);
  for (let k = 0; k < n; k++) {
    if (pa[k] !== pb[k]) return pa[k] - pb[k];
  }
  return pa.length - pb.length;
}

function canonicalJson(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'string') return escapeString(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite numbers are not canonical JSON');
    return String(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort(compareKeys);
    const parts = [];
    for (const k of keys) parts.push(escapeString(k) + ':' + canonicalJson(value[k]));
    return '{' + parts.join(',') + '}';
  }
  throw new Error('value is not JSON-serializable: ' + typeof value);
}

/** Mirror of the kit's jsonSafe: JSON-safe values pass through,
 *  anything else falls back to String(). */
function jsonSafe(value) {
  if (typeof value === 'bigint') return value.toString();
  try {
    canonicalJson(value);
    return value;
  } catch (_) {
    return String(value);
  }
}

/** The canonical payload bytes an AER-1 receipt commits to. */
function canonicalPayloadBytes(toolName, args, output) {
  const payload = {
    tool: String(toolName),
    inputs: jsonSafe(args),
    output: String(output),
  };
  return new TextEncoder().encode(canonicalJson(payload));
}

/* ================= base64 (standard alphabet, padded) ================= */

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = (() => {
  const m = new Map();
  for (let i = 0; i < B64_ALPHABET.length; i++) m.set(B64_ALPHABET[i], i);
  return m;
})();

function base64Encode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? B64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] : '=';
    out += i + 2 < bytes.length ? B64_ALPHABET[b2 & 0x3f] : '=';
  }
  return out;
}

const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/** Strict decode, mirroring the kit: shape, round-trip, UTF-8 fatal. */
function base64DecodeStrict(s) {
  if (typeof s !== 'string' || !B64_RE.test(s)) return null;
  const clean = s.replace(/=+$/, '');
  if (clean.length % 4 === 1) return null;
  const bytes = [];
  let acc = 0;
  let bits = 0;
  for (const ch of clean) {
    const v = B64_LOOKUP.get(ch);
    if (v === undefined) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
  }
  const out = new Uint8Array(bytes);
  // Round-trip check: strict base64 (rejects bad padding/whitespace).
  const norm = (x) => x.replace(/=+$/, '');
  if (norm(base64Encode(out)) !== norm(s)) return null;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(out);
  } catch (_) {
    return null;
  }
  return out;
}

/* ================= AER-1 minting ================= */

const AER1_SCHEMA_VERSION = '0.3'; // the kit's SCHEMA_VERSION (draft-zambo-aer1)
const PROVENANCE_CLASS = 'EXECUTED BY CONVOCO'; // basis: see header comment
const TOOL_SCOPE = 'public';
const DEFAULT_TOOL_VERSION = '1.0'; // the agent-surface version; server passes its MANIFEST_VERSION

/** Log action -> the Convoco tool that performed it. Presence actions
 * (team_joined, team_left, cohost_promoted, cohost_demoted) are not tool
 * calls: they map to their own service event names, because Convoco
 * itself executed the roster change and logged it — the AER-1 receipt
 * for one commits to the event, with the same EXECUTED BY CONVOCO
 * provenance, and never attributes a tool call to an agent that did not
 * make one. The host voice-control events (agent_muted, agent_unmuted)
 * are the same class: the host instructed them, Convoco's service
 * enforced them (it cut the audio and holds the muted gate), and their
 * entries commit to the host's line exactly like the other
 * host-evidenced entries. */
const ACTION_TO_TOOL = {
  joined: 'join_meeting',
  spoke: 'speak',
  shared: 'share_screen',
  pulled_up: 'pull_up',
  posted_chat: 'post_chat',
  ran_check: 'run_check',
  admitted_guest: 'admit_guest',
  ended: 'end_meeting',
  team_joined: 'team_joined',
  team_left: 'team_left',
  cohost_promoted: 'cohost_promoted',
  cohost_demoted: 'cohost_demoted',
  wrap_submitted: 'submit_wrap',
  wrap_revised: 'submit_wrap',
  action_item_closed: 'close_action_item',
  agent_muted: 'agent_muted',
  agent_unmuted: 'agent_unmuted',
  host_question: 'host_question',
};

const RECEIPT_ACTIONS = new Set(Object.keys(ACTION_TO_TOOL));
const ENTRY_KEY_ORDER = ['ts', 'action', 'detail', 'instructed_by', 'instruction_source', 'instruction_channel', 'instruction_line', 'grade', 'target_url', 'result', 'item_id', 'outcome', 'unplayed_seconds', 'heard_seconds', 'resume_gap_seconds', 'question_gap_seconds'];

/** Build one canonical log entry: fixed key order, undefined fields omitted. */
function canonicalEntry(e) {
  const out = {};
  for (const k of ENTRY_KEY_ORDER) {
    if (e[k] !== undefined && e[k] !== null) out[k] = e[k];
  }
  return out;
}

/** The wrap binding hash: sha256 over the canonical JSON of exactly
 * the agent-authored content {summary, decisions, action_items}. The
 * submit_wrap log entry carries this hash in its detail, so the
 * entry's own AER-1 receipt commits to it; the container's wrap
 * section carries the words themselves, and verifyReceipt recomputes
 * the hash from those words — words edited after sealing recompute
 * to a different hash and fail verification, exactly like an edited
 * entry. The wrap's CONTENT is never an entry and is never minted
 * as one: the entry commits to the submission event and its hash,
 * with the same EXECUTED BY CONVOCO provenance as every entry —
 * Convoco executed the binding; the agent authored the words. */
function wrapHashOf(content) {
  const bytes = new TextEncoder().encode(canonicalJson(jsonSafe(content)));
  return 'sha256:' + sha256HexBytes(bytes);
}

/**
 * Mint the AER-1 receipt for ONE logged tool call.
 * inputs = the entry's instruction fields (detail, instructed_by, and
 * target_url when the call carried one); output = the entry's result.
 * created_at = the moment the service logged the call (the entry's ts).
 */
function mintEntryReceipt(entry, toolVersion) {
  const toolName = ACTION_TO_TOOL[entry.action];
  const inputs = { detail: entry.detail, instructed_by: entry.instructed_by };
  if (entry.target_url !== undefined && entry.target_url !== null) inputs.target_url = entry.target_url;
  // Gate-basis stamps (publicly conceded gaps, 2026-12-18): a host-only
  // action's entry commits to the instruction channel and the host's
  // actual line that passed the gate; a cohost_promoted entry commits
  // to the incoming agent's grade of record. Committed in the AER-1
  // inputs, so the stamps are hash-bound like every other field.
  if (entry.instruction_source !== undefined && entry.instruction_source !== null) inputs.instruction_source = entry.instruction_source;
  if (entry.instruction_channel !== undefined && entry.instruction_channel !== null) inputs.instruction_channel = entry.instruction_channel;
  if (entry.instruction_line !== undefined && entry.instruction_line !== null) inputs.instruction_line = entry.instruction_line;
  if (entry.grade !== undefined && entry.grade !== null) inputs.grade = entry.grade;
  // Commitment-ledger closures (close_action_item): the entry commits
  // to WHICH ledger item it closes and to the agent-submitted evidence
  // verbatim, so a closure receipt proves both the item and the words
  // the agent offered as proof — the ledger write is Convoco's act
  // (EXECUTED BY CONVOCO, like every entry); the evidence is the
  // agent's, labeled as such in the detail and in instructed_by.
  if (entry.item_id !== undefined && entry.item_id !== null) inputs.item_id = entry.item_id;
  if (entry.outcome !== undefined && entry.outcome !== null) inputs.outcome = entry.outcome;
  // Server-measured voice/question stamps (swarm argue 3, C3-4/C3-5):
  // the cut remainder on a muted entry, the resume gap and the
  // question-to-answer gap on spoke entries. Committed like every
  // other stamp, so the numbers a reader quotes are hash-bound.
  if (entry.unplayed_seconds !== undefined && entry.unplayed_seconds !== null) inputs.unplayed_seconds = entry.unplayed_seconds;
  // Heard-extent stamp (Defect B fix, 2026-12-20): how much of a
  // spoke line the call actually heard, measured at seal time
  // against the transcript of record. Committed like the other
  // server-measured stamps, so the extent a reader quotes is
  // hash-bound to the entry it describes.
  if (entry.heard_seconds !== undefined && entry.heard_seconds !== null) inputs.heard_seconds = entry.heard_seconds;
  if (entry.resume_gap_seconds !== undefined && entry.resume_gap_seconds !== null) inputs.resume_gap_seconds = entry.resume_gap_seconds;
  if (entry.question_gap_seconds !== undefined && entry.question_gap_seconds !== null) inputs.question_gap_seconds = entry.question_gap_seconds;
  const raw = canonicalPayloadBytes(toolName, inputs, entry.result == null ? '' : entry.result);
  return {
    id: newReceiptId(),
    receipt_schema_version: AER1_SCHEMA_VERSION,
    created_at: entry.ts,
    tool: { name: toolName, version: String(toolVersion || DEFAULT_TOOL_VERSION), scope: TOOL_SCOPE },
    provenance_class: PROVENANCE_CLASS,
    canonical_bytes: base64Encode(raw),
    output_hash: 'sha256:' + sha256HexBytes(raw),
    verification_status: 'verified',
  };
}

/**
 * Issue the meeting container for an ended meeting from the service's
 * tool-call log. log: array of {ts, action, detail, instructed_by,
 * target_url, result}. Only receipt actions are included, in log order;
 * each becomes one AER-1 receipt in aer1_receipts (same order as the
 * human-readable entries projection).
 */
function issueReceipt({ receiptId, room, meeting, log, freeMeetingsLeft, baseUrl, issuedAt, toolVersion, wrap }) {
  const entries = log.filter((e) => RECEIPT_ACTIONS.has(e.action)).map(canonicalEntry);
  const aer1Receipts = entries.map((e) => mintEntryReceipt(e, toolVersion));
  // The coverage statement (FO-N8, elite swarm, 2026-12-18): the words
  // a stranger reads to decide what this receipt proves were the one
  // part of the container committed by nothing — an edited copy could
  // widen what the receipt claims while every hash still verified.
  // The statement now carries its own hash (sha256 over the canonical
  // JSON of {covers, does_not_cover}), and verifyReceipt recomputes
  // it whenever the field is present. Containers sealed before this
  // field existed carry no coverage_hash and are not checked for it.
  const coverage = {
    covers: 'Every entry in this receipt is a tool call Convoco\'s service executed for the named agent, or a roster event (a team agent joining or leaving, the co-host seat changing hands) that Convoco\'s service itself enforced and logged, in this meeting, at the moment it happened. That, and only that, is what the AER-1 verification below checks.',
    does_not_cover: 'Anything done outside Convoco\'s tools is not in this receipt and is never claimed by it: the meeting platform\'s own features or built-in assistant, any other participant, and the named agent\'s work anywhere else. If the platform\'s own assistant took notes or acted in the same call, its record is the platform\'s own, not this one. Named exclusions, so there is no guessing: this receipt does not cover audio intelligibility (whether spoken words were clear or audible), speaker identity (whether a voice was the person it sounded like), or screen-content intent (what anything shown on a screen was meant to convey).',
  };
  coverage.coverage_hash = 'sha256:' + sha256HexBytes(new TextEncoder().encode(canonicalJson({ covers: coverage.covers, does_not_cover: coverage.does_not_cover })));
  return {
    format: 'convoco-receipt/2.0',
    product: 'Convoco',
    receipt_id: receiptId,
    room_id: room.room_id,
    meeting: {
      title: meeting.title,
      platform: meeting.platform,
      started_at: meeting.started_at,
      ended_at: meeting.ended_at,
      origin: meeting.origin || 'host_preset',
    },
    host: room.host_display_name,
    agent_label: meeting.agent_label,
    team: (meeting.team || []).map((t) => ({ agent_label: t.agent_label, joined_at: t.joined_at, left_at: t.left_at || null })),
    cohost_history: (meeting.cohost_history || [{ agent_label: meeting.agent_label, from: meeting.started_at, to: meeting.ended_at }]).map((h) => ({ agent_label: h.agent_label, from: h.from, to: h.to || meeting.ended_at })),
    entries,
    aer1_receipts: aer1Receipts,
    ...(wrap ? {
      wrap: {
        kind: 'agent_authored_wrap',
        label: 'submitted by the agent, sealed by Convoco',
        note: 'The wrap is the agent\'s own words, its summary of the meeting, the decisions it recorded, and the action items it listed. Convoco did not verify the wrap\'s contents and does not present them as fact. Convoco sealed them into this receipt unaltered: the wrap_submitted / wrap_revised entries in the verified entry list commit to the wrap\'s sha256 (wrap_hash), and the verifier recomputes that hash from the words in this section, so any later change to the words is detectable. The entries are Convoco\'s own log; the wrap is what the agent said.',
        submitted_by: wrap.submitted_by,
        submitted_at: wrap.submitted_at,
        revision: wrap.revision,
        wrap_hash: wrap.wrap_hash,
        summary: wrap.content.summary,
        decisions: wrap.content.decisions,
        action_items: wrap.content.action_items,
        revision_history: wrap.history,
      },
    } : {}),
    coverage,
    aer1: {
      standard: 'AER-1 (draft-zambo-aer1)',
      receipt_schema_version: AER1_SCHEMA_VERSION,
      provenance_class: PROVENANCE_CLASS,
      corpus_url: 'https://zambo.dev/aer1/corpus.json',
      granularity: 'one AER-1 receipt per logged entry (tool call or roster event), in aer1_receipts, in the same order as entries',
      envelope_note: 'The meeting metadata, the coverage statement, and the entries projection on this container are Convoco envelope fields, outside the AER-1 artifacts. Each AER-1 receipt commits only to its own {tool, inputs, output} payload.',
    },
    verify_url: `${baseUrl}/receipts/${receiptId}`,
    guest_view: {
      url: `${baseUrl}/receipts/${receiptId}/guest`,
      is: 'A guest-shaped rendering of this same sealed container, computed from the public fields of this container at read time, never a second artifact. It carries nothing this container does not already publish: the meeting title, platform and times, the host first name and agent label, the entries with a plain source label beside each action (who called for it: on the host\'s instruction, with the channel where the full page shows one, or agent-claimed and not host-verified — the same provenance truth the full page renders) but without their instruction internals (no instructed_by value, no instruction line, no grade stamps), and the wrap under its own label, unchanged. Its verification state is this container\'s, recomputed the same way, so a copy that fails here fails there identically.',
    },
    how_to_verify: 'Every action in entries is committed by its own AER-1 receipt in aer1_receipts (same order). To verify one: base64-decode its canonical_bytes, recompute sha256 over the decoded bytes, and compare with its output_hash, or run the AER-1 reference verifier (verifyReceipt) on the receipt object; a valid receipt returns no failures. The verify_url page runs the same checks against the server copy. A receipt proves the recorded bytes were not changed after the fact; it does not prove the tool was correct. The coverage statement carries its own coverage_hash (sha256 over the canonical JSON of {covers, does_not_cover}); the verifier recomputes it whenever the field is present, so edited coverage words fail verification — containers sealed before the field existed carry no coverage_hash and are not checked for it.',
    free_meetings_left_after_this_one: freeMeetingsLeft,
    issued_at: issuedAt,
  };
}

/* ================= the guest view (Gap B, the guest takeaway) =================
 * A projection of the public container, built ONLY from fields the
 * container itself publishes — a framing, not a new disclosure. The
 * entries lose their instruction internals (instructed_by,
 * instruction_channel, instruction_line, grade): a guest never sees
 * the host's private instruction lines. What each entry DOES carry
 * is a derived source label (guestSourceLabel below): the same
 * provenance truth the full verify page renders beside the action,
 * in the guest page's plain words. The label is computed from the
 * public fields at read time; the fields themselves never enter
 * the projection. (Fix, 2026-12-19: the guest copy originally
 * dropped the instruction-source caveats along with the internals —
 * astra-fieldnotes counted five agent-claimed caveats on the full
 * page of rcpt_a62fe91d2ec8 and zero on its guest copy. The caveats
 * now ride on both copies; the internals stay host-side.) The wrap
 * rides under its own provenance label, unchanged. No host email,
 * no join_url, no token exists anywhere in a container, so none
 * can exist here; the guest-view test diffs this projection's
 * field set against the public container's (the one derived
 * source_label excepted) and sweeps it for secrets anyway. */
const GUEST_ENTRY_KEYS = ['ts', 'action', 'detail', 'target_url', 'result'];

/** The guest copy's per-action source label: the provenance truth
 * the full verify page renders for the same entry (its entryWho
 * line, plus the channel it shows beside the host's line), restated
 * in the guest page's plain words and derived at read time from the
 * entry's public instruction fields. An agent-claimed step is never
 * dressed as a host instruction — the (not host-verified) caveat
 * rides verbatim — and a host-evidenced step says so, with the
 * channel where the full page shows one (asked in chat, or said in
 * the call). Service entries carry no label, exactly as the full
 * page's timeline shows none. Legacy entries (minted before
 * instruction_source existed) keep the full page's legacy reading. */
function guestSourceLabel(e) {
  if (!e || typeof e !== 'object') return '';
  const by = String(e.instructed_by || '');
  const src = e.instruction_source;
  if (src === 'agent_claimed') return by.startsWith('agent') ? 'The agent’s own step' : `Agent-claimed instruction: ${by || 'the agent'} (not host-verified)`;
  if (src === 'host_evidenced') {
    const ch = e.instruction_channel === 'chat' ? ' · asked in chat'
      : e.instruction_channel === 'transcript' ? ' · said in the call'
      : e.instruction_channel ? ` · via ${e.instruction_channel}` : '';
    return `On the host’s instruction${ch}`;
  }
  if (src === 'service') return '';
  if (by === 'host') return 'On the host’s instruction';
  if (by.startsWith('agent')) return 'The agent’s own step';
  if (by) return `Instructed by: ${by}`;
  return '';
}
const GUEST_WRAP_KEYS = ['kind', 'label', 'note', 'submitted_by', 'submitted_at', 'revision', 'wrap_hash', 'summary', 'decisions', 'action_items'];

function guestProjection(r) {
  if (!r || typeof r !== 'object') return null;
  const pick = (obj, keys) => {
    const out = {};
    for (const k of keys) if (obj && obj[k] !== undefined && obj[k] !== null) out[k] = obj[k];
    return out;
  };
  const g = {
    receipt_id: r.receipt_id,
    meeting: pick(r.meeting, ['title', 'platform', 'started_at', 'ended_at']),
    // FO-N10 (elite swarm, 2026-12-18): the projection publishes the
    // host's FIRST name only — the same projection the guest page
    // renders. The full name stays on the host's own verify page.
    host: hostFirstName(r),
    agent_label: r.agent_label,
    entries: (Array.isArray(r.entries) ? r.entries : []).map((e) => {
      const entry = pick(e, GUEST_ENTRY_KEYS);
      const label = guestSourceLabel(e);
      if (label) entry.source_label = label;
      return entry;
    }),
  };
  if (r.wrap) g.wrap = pick(r.wrap, GUEST_WRAP_KEYS);
  g.verify_url = r.verify_url;
  g.issued_at = r.issued_at;
  return g;
}

/** The host's first name, for the guest page's framing and its door:
 *  the meeting's own fact, never more of the name than the first word
 *  the container publishes. */
function hostFirstName(r) {
  const h = String((r && r.host) || '').trim();
  return h ? h.split(/\s+/)[0] : 'your host';
}

/* ================= AER-1 verification (kit-parity checks) ================= */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const RFC3339_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const PROV_RE = /^(EXECUTED BY [A-Z0-9][A-Z0-9 ._-]*|OBSERVED VIA GATEWAY|LOGGED BY AGENT)$/;

function daysInMonth(year, month) {
  if (month === 2) {
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    return leap ? 29 : 28;
  }
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}

function validCalendarDateTime(s) {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/.exec(s);
  if (!m) return false;
  const year = +m[1], mon = +m[2], day = +m[3], hh = +m[4], mi = +m[5], ss = +m[6];
  if (year < 1 || year > 9999) return false;
  if (mon < 1 || mon > 12) return false;
  if (day < 1 || day > daysInMonth(year, mon)) return false;
  if (hh > 23 || mi > 59 || ss > 59) return false;
  const off = m[8];
  if (off !== 'Z') {
    const oh = +off.slice(1, 3), om = +off.slice(4, 6);
    if (!(oh >= 0 && oh <= 23 && om >= 0 && om <= 59)) return false;
  }
  return true;
}

/**
 * The kit's verifyReceipt checks, mirrored member for member, for ONE
 * AER-1 receipt. Returns a list of failure reasons; [] = valid. (The
 * acceptance gate judges artifacts with the kit itself; this mirror
 * powers the service's own verify endpoints.)
 */
function verifyAer1Receipt(receipt) {
  if (typeof receipt !== 'object' || receipt === null || Array.isArray(receipt)) {
    return ['receipt is not a JSON object'];
  }
  const r = receipt;
  const failures = [];
  for (const field of ['id', 'receipt_schema_version', 'tool', 'provenance_class', 'canonical_bytes', 'output_hash']) {
    if (!(field in r)) failures.push('missing required member: ' + field);
  }
  const createdAt = r.created_at !== undefined ? r.created_at : r.timestamp;
  if (createdAt === undefined) failures.push('missing required member: created_at');
  if (failures.length > 0) return failures;

  if (typeof r.id !== 'string' || !UUID_RE.test(r.id)) failures.push('id is not a lowercase UUID');
  if (typeof r.receipt_schema_version !== 'string' || r.receipt_schema_version.length === 0) {
    failures.push('receipt_schema_version is not a non-empty string');
  }
  if (typeof createdAt !== 'string') failures.push('created_at is not a string');
  else if (!RFC3339_RE.test(createdAt)) failures.push('created_at is not RFC 3339');
  else if (!validCalendarDateTime(createdAt)) failures.push('created_at is not a valid calendar date/time');
  const tool = r.tool;
  if (typeof tool === 'string') {
    if (tool.length === 0) failures.push('tool is not an object with name/version/scope strings');
  } else if (
    typeof tool !== 'object' || tool === null ||
    !['name', 'version', 'scope'].every((k) => typeof tool[k] === 'string' && tool[k].length > 0)
  ) {
    failures.push('tool is not an object with name/version/scope strings');
  }
  if (typeof r.provenance_class !== 'string' || !PROV_RE.test(r.provenance_class)) {
    failures.push('provenance_class is not a known class');
  }
  const raw = base64DecodeStrict(r.canonical_bytes);
  if (raw === null) failures.push('canonical_bytes is not valid base64 UTF-8');
  const oh = r.output_hash;
  if (typeof oh !== 'string' || !HASH_RE.test(oh)) {
    failures.push('output_hash is not sha256: + lowercase hex digest');
  } else if (raw !== null) {
    const want = 'sha256:' + sha256HexBytes(raw);
    if (oh !== want) failures.push('output_hash does not match sha256(canonical_bytes)');
  }
  // Bind the receipt's own tool member to the tool its canonical
  // payload commits to. The member sits outside the hashed bytes, so
  // without this check a receipt could be relabelled as a different
  // tool and still verify (break-it swarm case T8, 2026-12-18). This
  // mirror is deliberately stricter than the reference kit here;
  // genuine receipts always satisfy it, because the minter writes
  // both from the same tool name.
  if (raw !== null && tool && typeof tool === 'object' && typeof tool.name === 'string') {
    try {
      const payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
      if (payload && typeof payload.tool === 'string' && payload.tool !== tool.name) {
        failures.push('tool member does not match the canonical payload tool');
      }
    } catch (_) { failures.push('canonical payload is not valid JSON'); }
  }
  if ('verification_status' in r && typeof r.verification_status !== 'string') {
    failures.push('verification_status is not a string');
  }
  return failures;
}

/**
 * Verify a meeting container: every embedded AER-1 receipt must pass
 * the kit-parity checks, and the receipts must line up 1:1 with the
 * entries projection (same count, same order).
 */
function verifyReceipt(container, expectedReceiptId) {
  if (!container || !Array.isArray(container.aer1_receipts)) {
    return { ok: false, reason: 'no aer1_receipts array', failures: [{ id: null, failures: ['container carries no AER-1 receipts'] }] };
  }
  // The container's receipt_id is bound to the id it was fetched by
  // whenever the caller knows it (the public/API routes do): the id
  // itself is committed by nothing, so a copied container carrying a
  // forged id verified as genuine at its real URL (break-it swarm
  // case T5, 2026-12-18).
  if (expectedReceiptId && container.receipt_id !== expectedReceiptId) {
    return { ok: false, reason: 'receipt_id mismatch', standard: 'AER-1 (draft-zambo-aer1)', receipts_checked: 0, entries_aligned: false, failures: [{ id: container.receipt_id || null, failures: ['receipt_id does not match the id this receipt was fetched by'] }] };
  }
  const per = container.aer1_receipts.map((r) => ({ id: r && r.id, failures: verifyAer1Receipt(r) }));
  // Bind the human-readable entries projection to the AER-1 artifacts:
  // each entry must match the canonical payload its receipt commits to
  // (tool, detail, instructed_by, target_url, result, and the logged
  // timestamp). Without this cross-check, an edited copy's entries
  // could misstate what the agent did while every hash still verified
  // (Lane B security audit, 2026-12-18).
  if (Array.isArray(container.entries)) {
    container.entries.forEach((entry, i) => {
      const r = container.aer1_receipts[i];
      if (!r || !per[i]) return;
      let payload = null;
      const rawBytes = typeof r.canonical_bytes === 'string' ? base64DecodeStrict(r.canonical_bytes) : null;
      if (rawBytes !== null) {
        try { payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(rawBytes)); } catch (_) { payload = null; }
      }
      if (!payload) { per[i].failures.push('entries projection cannot be checked: canonical payload undecodable'); return; }
      const inputs = payload.inputs || {};
      const mismatch =
        payload.tool !== ACTION_TO_TOOL[entry.action] ||
        inputs.detail !== entry.detail ||
        inputs.instructed_by !== entry.instructed_by ||
        (inputs.target_url === undefined ? entry.target_url !== undefined && entry.target_url !== null : inputs.target_url !== entry.target_url) ||
        payload.output !== (entry.result == null ? '' : entry.result) ||
        r.created_at !== entry.ts;
      if (mismatch) per[i].failures.push('entries projection does not match the AER-1 committed payload');
    });
  }
  // The meeting wrap (agent-authored, sealed by Convoco): when the
  // container carries a wrap section, its words must recompute to
  // the wrap_hash the section declares, the entry chain must commit
  // to that hash (the last wrap entry's detail carries it), and the
  // revision bookkeeping must agree with the entries. When wrap
  // entries exist but the section is gone, that fails too —
  // deleting the agent's words must not verify clean.
  const wrapFailures = [];
  if (Array.isArray(container.entries)) {
    const wrapEntries = container.entries.filter((e) => e.action === 'wrap_submitted' || e.action === 'wrap_revised');
    if (container.wrap) {
      const w = container.wrap;
      if (wrapHashOf({ summary: w.summary, decisions: w.decisions, action_items: w.action_items }) !== w.wrap_hash) {
        wrapFailures.push('wrap content does not recompute to its wrap_hash (the wrap was altered after sealing)');
      }
      if (!wrapEntries.length) wrapFailures.push('container carries a wrap but no entry commits to it');
      else if (!String(wrapEntries[wrapEntries.length - 1].detail || '').includes(String(w.wrap_hash || ''))) wrapFailures.push('the last wrap entry does not commit to the wrap this container carries');
      if (w.revision !== wrapEntries.length) wrapFailures.push('wrap revision does not match the number of wrap entries');
      if (Array.isArray(w.revision_history)) {
        if (w.revision !== w.revision_history.length) wrapFailures.push('wrap revision does not match its revision_history');
        const tail = w.revision_history[w.revision_history.length - 1];
        if (!tail || tail.wrap_hash !== w.wrap_hash) wrapFailures.push('wrap revision_history does not end at the current wrap');
      }
    } else if (wrapEntries.length) {
      wrapFailures.push('entries record a wrap submission but the container carries no wrap section');
    }
  }
  const failed = per.filter((p) => p.failures.length > 0);
  if (wrapFailures.length) failed.push({ id: container.receipt_id || null, failures: wrapFailures });
  // The coverage statement (FO-N8): when the container carries a
  // coverage_hash, the coverage words must recompute to it — edited
  // coverage on a copied container fails verification exactly like an
  // edited entry does. Legacy containers without the field are not
  // checked for it (named in how_to_verify).
  if (container.coverage && container.coverage.coverage_hash) {
    const recomputed = 'sha256:' + sha256HexBytes(new TextEncoder().encode(canonicalJson({ covers: container.coverage.covers, does_not_cover: container.coverage.does_not_cover })));
    if (recomputed !== container.coverage.coverage_hash) {
      failed.push({ id: container.receipt_id || null, failures: ['coverage statement does not recompute to its coverage_hash (the coverage words were altered after sealing)'] });
    }
  }
  let aligned = true;
  if (Array.isArray(container.entries) && container.entries.length !== container.aer1_receipts.length) aligned = false;
  const ok = failed.length === 0 && aligned && per.length > 0;
  return {
    ok,
    standard: 'AER-1 (draft-zambo-aer1)',
    receipts_checked: per.length,
    entries_aligned: aligned,
    failures: failed,
  };
}

module.exports = {
  canonicalEntry,
  canonicalJson,
  jsonSafe,
  canonicalPayloadBytes,
  base64Encode,
  base64DecodeStrict,
  mintEntryReceipt,
  issueReceipt,
  guestProjection,
  guestSourceLabel,
  hostFirstName,
  verifyAer1Receipt,
  verifyReceipt,
  wrapHashOf,
  RECEIPT_ACTIONS,
  ACTION_TO_TOOL,
  AER1_SCHEMA_VERSION,
  PROVENANCE_CLASS,
};
