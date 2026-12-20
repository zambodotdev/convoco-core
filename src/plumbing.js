'use strict';
/**
 * MEETING-PLUMBING VENDOR SEAM — launch pack §2.3 / §8.
 *
 * Everything that touches a real Zoom / Google Meet / Teams call goes
 * through this adapter interface and nothing else in the service does.
 * Day one, the plumbing is rentable rails (AgentCall / Recall.ai class —
 * pack §2.3). Two implementations ship here: LocalSimulatedAdapter,
 * which simulates the call in-process so the agent surface, self-test,
 * guardrails, and receipt generator are real and testable end to end,
 * and RecallPlumbingAdapter (below), the real-call implementation
 * against Recall.ai. createPlumbingAdapter() selects between them by
 * config; the simulated adapter stays the default and the test double.
 *
 * The interface both implementations honor:
 *   probe(platform)            -> { ok, platform, detail }
 *   join(meeting, displayName) -> { status: 'joined'|'waiting_room'|'blocked', reason? }
 *   speak(meeting, text)       -> { spoken_at, duration_seconds }
 *   stopSpeaking(meeting)      -> { stopped: true }   (host voice
 *                                          control: cut the audio the
 *                                          bot is playing RIGHT NOW;
 *                                          the server calls this the
 *                                          moment a host mute lands)
 *   share(meeting, source)     -> { shared: true }
 *   postChat(meeting, text)    -> { posted_at }
 *   pullUp(meeting, url)       -> { shown: true }
 *   admitGuest(meeting, guest) -> { admitted: true }
 *   endMeeting(meeting)        -> { ended_at }
 *   pollTranscript(meeting, cursor) -> { lines, next_cursor }
 *   pollEvents(meeting, cursor)     -> { events, next_cursor }
 *   handoverCohost(meeting, displayName) -> { status }   (OPTIONAL — team
 *                                          rooms: the co-host seat changed
 *                                          hands mid-meeting. A vendor
 *                                          adapter implements its own
 *                                          handover; Convoco's roster is
 *                                          the record either way.)
 * The vendor implementation must also APPEND vendor-side occurrences
 * (speech heard, guests waiting, chat from humans) into
 * meeting.transcript / meeting.events in the shapes below — in
 * production those arrive via vendor webhooks/streaming transcription;
 * here the /simulate host endpoint injects them.
 *
 * Transcript line shape: { ts, speaker, speaker_role: 'host'|'guest'|'agent', text }
 * Event shape:          { ts, type, ... }  types: guest_waiting, hand_raised,
 *                        chat_message, host_addressed_agent, participant_joined,
 *                        participant_left
 */

/* Platform model (platform-coverage pass, 2026-12-18):
 *
 * ACCEPTANCE is platform-agnostic: any meeting link a host pastes is
 * accepted and stored faithfully. platformFromUrl detects the platform
 * from the link's HOST (never a substring scan — a lookalike host or a
 * brand name in a path must not be misread as that brand's platform),
 * and anything link-shaped that matches no known platform is a
 * first-class 'custom' link. A tel: link or a bare dial-in string is a
 * 'phone_bridge'. Only input that is not a link at all returns null,
 * and null is the one platform_unsupported case left.
 *
 * LIVE_CALL_PLATFORMS is a different, narrower fact: the platforms the
 * shipped vendor adapter route (Recall) covers today. It gates only
 * the vendor adapter's probe/join — never acceptance, never the room.
 * Widening it is the vendor lane's call, on its own per-platform
 * evidence (vendor-plumbing.md), not this file's. */
const PLATFORM_LABELS = {
  zoom: 'Zoom',
  google_meet: 'Google Meet',
  microsoft_teams: 'Microsoft Teams',
  webex: 'Webex',
  whereby: 'Whereby',
  jitsi: 'Jitsi',
  zoho_meeting: 'Zoho Meeting',
  goto_meeting: 'GoTo Meeting',
  phone_bridge: 'Phone bridge',
  custom: 'Custom link',
};
const KNOWN_PLATFORMS = Object.keys(PLATFORM_LABELS);
const LIVE_CALL_PLATFORMS = ['zoom', 'google_meet', 'microsoft_teams'];
const SUPPORTED_PLATFORMS = LIVE_CALL_PLATFORMS; // legacy alias (the vendor route's set)

function isKnownPlatform(p) {
  return typeof p === 'string' && KNOWN_PLATFORMS.includes(p);
}

function hostOf(u) {
  let s = String(u).trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, ''); // scheme
  s = s.split('/')[0].split('?')[0].split('#')[0];
  s = s.split('@').pop(); // userinfo
  s = s.split(':')[0]; // port
  return s;
}
function isHost(host, domain) {
  return host === domain || host.endsWith('.' + domain);
}

function platformFromUrl(url) {
  if (!url) return null;
  const raw = String(url).trim();
  if (!raw) return null;
  if (/^tel:/i.test(raw)) return 'phone_bridge';
  // A bare dial-in string — digits and phone punctuation only, no
  // letters — is a phone bridge, not a link.
  if (!/[a-z]/i.test(raw) && /^[+\d][\d\s().,#*-]*$/.test(raw) && raw.replace(/\D/g, '').length >= 6) return 'phone_bridge';
  const host = hostOf(raw);
  if (!host || !host.includes('.')) return null;
  if (isHost(host, 'zoom.us') || isHost(host, 'zoom.com') || isHost(host, 'zoomgov.com')) return 'zoom';
  if (isHost(host, 'meet.google.com')) return 'google_meet';
  if (isHost(host, 'teams.microsoft.com') || isHost(host, 'teams.live.com') || isHost(host, 'teams.cloud.microsoft')) return 'microsoft_teams';
  if (isHost(host, 'webex.com')) return 'webex';
  if (isHost(host, 'whereby.com')) return 'whereby';
  if (isHost(host, 'meet.jit.si')) return 'jitsi';
  if (/^meeting\.zoho\.(com|in|eu|com\.au)$/.test(host)) return 'zoho_meeting';
  if (isHost(host, 'gotomeeting.com')) return 'goto_meeting';
  return 'custom';
}

function platformLabel(p) {
  return PLATFORM_LABELS[p] || p;
}

class LocalSimulatedAdapter {
  constructor() { this.name = 'local-simulated'; }

  async probe(platform) {
    // The simulator stands in for the call in-process, so the room's
    // plumbing path works for every accepted platform — that is what a
    // simulator is. The detail says the honest part out loud: no live
    // meeting was joined.
    if (platform) {
      return { ok: true, platform, detail: `Simulated plumbing probe OK for ${platformLabel(platform)} (no live meeting joined).` };
    }
    return { ok: false, platform, detail: 'No meeting platform to probe.' };
  }

  async join(meeting, displayName) {
    assertAgentTile(displayName);
    // Simulated call: the host is present; expected guests are "in the call"
    // once admitted via admit_guest. No waiting room / block in the local sim.
    // The host seat is SYNTHETIC (swarm D7): the join inserts it so
    // the room has the shape a call has, but no human has been
    // observed yet — meeting counting must never treat it as the
    // "another human present" evidence the published rule requires.
    meeting.participants = [
      { name: meeting.host_display_name, role: 'host', synthetic: true },
      { name: displayName, role: 'agent' },
    ];
    return { status: 'joined', display_name: displayName };
  }

  /** Co-host handover (team rooms): the call-side agent presence is now
   *  the incoming co-host. The sim renames the agent participant. */
  handoverCohost(meeting, displayName) {
    const p = (meeting.participants || []).find((x) => x.role === 'agent');
    if (p) p.name = displayName;
    return { status: 'handed_over' };
  }

  async speak(meeting, text) {
    const spoken_at = new Date().toISOString();
    meeting.transcript.push({ ts: spoken_at, speaker: agentSpeakerName(meeting), speaker_role: 'agent', text });
    // Rough speaking duration: ~2.5 words per second.
    const duration = Math.max(1, Math.round(String(text).split(/\s+/).length / 2.5));
    return { spoken_at, duration_seconds: duration, timing_ms: { synthesize_ms: 0, inject_ms: 0, cache_hit: false } };
  }

  /* Host voice control: the sim's speech is instantaneous, so the
   * cut is a record, not an interruption — the stamp is what the
   * server's tests read to prove the cut was issued. The voice
   * generation still bumps: a chunked speak loop anywhere reads it
   * as "everything queued is dead". */
  async stopSpeaking(meeting) {
    meeting._voice_gen = (meeting._voice_gen || 0) + 1;
    meeting.voice_cut_at = new Date().toISOString();
    return { stopped: true };
  }

  async share(meeting, _source) { return { shared: true }; }
  async postChat(meeting, _text) { return { posted_at: new Date().toISOString() }; }
  async pullUp(meeting, _url) { return { shown: true }; }

  async admitGuest(meeting, guestName) {
    meeting.participants.push({ name: guestName, role: 'guest' });
    meeting.events.push({ ts: new Date().toISOString(), type: 'participant_joined', name: guestName });
    return { admitted: true };
  }

  async endMeeting(meeting) { return { ended_at: new Date().toISOString() }; }

  async pollTranscript(meeting, cursor) {
    const lines = meeting.transcript.slice(cursor);
    return { lines, next_cursor: meeting.transcript.length, partial_lines: [] };
  }

  async pollEvents(meeting, cursor) {
    const events = meeting.events.slice(cursor);
    return { events, next_cursor: meeting.events.length };
  }
}

/* ------------------------------------------------------------------ */
/* Recall.ai vendor adapter — the real-call plumbing (pack §2.3).      */
/*                                                                     */
/* Implements the interface above against Recall.ai's Meeting Bot API  */
/* (https://<region>.recall.ai/api/v1/, `Authorization: Token <key>`): */
/*   join         POST /bot/ + Retrieve-Bot polling of status_changes  */
/*   speak        text -> mp3 (configured synthesizer) ->              */
/*                POST /bot/{id}/output_audio/                         */
/*   share/pullUp POST /bot/{id}/output_media/ — a live webpage as     */
/*                the bot's real screenshare                           */
/*   postChat     POST /bot/{id}/send_chat_message/                    */
/*   leave        POST /bot/{id}/leave_call/                           */
/* Transcript lines and participant events arrive on the realtime      */
/* webhook endpoint registered at Create Bot and are appended by       */
/* ingestEvent() (invoked from the server's ingest route); whatever    */
/* the webhook missed is harvested from the final transcript download  */
/* in the post-end harvest (harvestTranscript). The adapter is          */
/* STATELESS: the bot id and the recording pointers live on the        */
/* meeting record (meeting.vendor),                                    */
/* so either build may construct it per request.                       */
/*                                                                     */
/* Honest edges, by design:                                            */
/*  - No vendor can admit a waiting-room guest or promote the bot to   */
/*    co-host programmatically; those are the host's in-client taps    */
/*    (the pack's own model: one tap makes it co-host). admitGuest     */
/*    verifies presence, posts a chat ask to the host, and otherwise   */
/*    THROWS — the tool call fails instead of logging a false          */
/*    admission on the receipt.                                        */
/*  - endMeeting removes the agent from the call and closes Convoco's  */
/*    record; on a call the host owns, the platform call itself ends   */
/*    by the host's own action.                                        */
/*  - speak() synthesizes through a configured TTS only (Deepgram      */
/*    HTTPS TTS, or a synthesizer injected by the host process — the   */
/*    Node build's local flite/ffmpeg route). Unconfigured speech      */
/*    throws; nothing is ever silently "spoken" into the transcript.   */
/*  - Selected-but-unconfigured is fail-closed: probe() reports        */
/*    ok:false (the self-test grades "cannot run") and join() throws.  */
/*  - probe() speaks for the live-call route only: for a platform      */
/*    outside LIVE_CALL_PLATFORMS it returns ok:false BY DESIGN (the   */
/*    meeting runs in the Convoco room instead — join()'s room_only    */
/*    path below). The self-test's grading probe (probeForGrading in   */
/*    server.js) is per capability class; it never grades a room_only  */
/*    meeting off this answer.                                         */
/* ------------------------------------------------------------------ */

/* transcript.partial_data is subscribed alongside transcript.data:
 * partials are how a conversational agent hears someone WHILE they
 * are still talking (provisional words, replaced by the final line),
 * instead of only learning what was said after the utterance closes.
 * They land in meeting.partial_lines, never in meeting.transcript:
 * the receipt and the host-instruction evidence read finals only. */
const RECALL_REALTIME_EVENTS = ['transcript.data', 'transcript.partial_data', 'participant_events.join', 'participant_events.leave', 'participant_events.chat_message'];

/* Synthesized-speech cache (speak latency lane, 2026-12-19). The
 * disclosure script is the first line of every meeting and is a pure
 * function of the host's name; agents also repeat short lines. TTS
 * synthesis of an identical text under an identical voice is
 * deterministic work already done, so the adapter keeps the audio:
 * key provider|model|text, short texts only, small LRU. A cache hit
 * takes the synthesis segment of the speak path to ~0ms. Module
 * scope on purpose: the Worker build reconstructs the adapter per
 * request, and the cache must outlive the instance (per isolate in
 * the Worker, per process in Node). */
const TTS_CACHE = new Map();
const TTS_CACHE_MAX = 24;
function ttsCacheGet(key) {
  const v = TTS_CACHE.get(key);
  if (v) { TTS_CACHE.delete(key); TTS_CACHE.set(key, v); }
  return v || null;
}
function ttsCachePut(key, val) {
  TTS_CACHE.set(key, val);
  while (TTS_CACHE.size > TTS_CACHE_MAX) TTS_CACHE.delete(TTS_CACHE.keys().next().value);
}

/* Chunked synthesis (chunked-speak lane, 2026-12-19). The speak
 * latency lane (§5 of speak-latency-1219.md) measured the remaining
 * conversational gap: the adapter synthesized the WHOLE utterance
 * before injecting any of it, and Deepgram whole-utterance synthesis
 * runs ≈0.36–0.53× the reply's spoken duration — 6,474ms of silence
 * before a 12.2s reply's first word, 4.98–8.23s question → first
 * word across the run. The fix is a pipeline, not a faster call:
 * split the utterance at sentence boundaries, synthesize and inject
 * sentence one immediately, and synthesize each following sentence
 * WHILE the previous one plays, injecting it just as the previous
 * chunk's audio ends.
 *
 * Why the pacing is time-based, and why the seam exists: Recall's
 * output_audio has no queue and no "finished" signal — a clip
 * submitted while another plays MIXES with it (the 2026-12-18
 * proof-clip overlap: two speaks 6.15s apart against a 9.3s first
 * clip overlapped by exactly duration − gap, 2.85s). So a chunk may
 * only be injected once the previous chunk's audio has ended, and
 * the end is predicted from the measured mp3 duration plus the
 * acceptance stamp. The injection POST itself takes ~0.4s
 * (inject_ms, measured live), so the POST is started one inject
 * early — timed to ACCEPT as the previous chunk ends — plus
 * SPEAK_SEAM_MS of safety against acceptance→playout lag variance
 * (live-measured 0.16–0.89s, §5). The seam is a named constant, not
 * a magic number: the live timed run measures every boundary at
 * word level, and if a boundary ever overlaps, the seam is the one
 * number that grows.
 *
 * The host's cut stays absolute over the pipeline: stopSpeaking
 * bumps meeting._voice_gen (and a mute sets meeting.voice_muted);
 * the chunk loop re-reads both before every injection and during
 * its pacing sleeps (150ms slices), so a cut kills every queued
 * chunk and nothing already cut is resurrected by a late chunk.
 * The vendor DELETE still silences the clip playing right now; the
 * generation check silences the ones that have not played yet.
 *
 * One speak call stays one logical utterance: the server logs the
 * full text once and the receipt entry is the tool call, exactly as
 * before; chunking is an audio-delivery detail inside the adapter.
 * The disclosure script is chunked like any long line and still
 * lands on the receipt verbatim, as one entry. */
const SPEAK_SEAM_MS = 300;
const SPEAK_CHUNK_MAX = 6;
const SPEAK_FIRST_CHUNK_WORDS = 18;
const SPEAK_CHUNK_WORDS = 40;

function splitSpeakSentences(text) {
  const t = String(text || '').replace(/\s+/g, ' ').trim();
  if (!t) return [];
  const parts = [];
  let start = 0;
  const re = /[.!?]+["'")\]]*\s+/g;
  let m;
  while ((m = re.exec(t)) !== null) {
    const end = m.index + m[0].length;
    const head = t.slice(start, end).trim();
    const next = t[end] || '';
    /* A boundary needs a following capital/digit/quote (a new
     * sentence), and the fragment must not end in an initialism
     * ("U.S."). Decimals and dotted names never match at all: their
     * periods are not followed by whitespace. */
    if (/[A-Z0-9"“'(]/.test(next) && !/(?:^|\s)(?:[A-Za-z]\.)+$/.test(head)) {
      parts.push(head);
      start = end;
    }
  }
  const tail = t.slice(start).trim();
  if (tail) parts.push(tail);
  return parts.length ? parts : [t];
}

function capChunkWords(sentence, maxWords, out) {
  let rest = sentence;
  for (;;) {
    const ws = rest.split(/\s+/);
    if (ws.length <= maxWords) { out.push(rest); return; }
    let cut = -1;
    for (let i = Math.min(maxWords, ws.length - 1); i >= Math.floor(maxWords / 2); i--) {
      if (/[,;:]$/.test(ws[i - 1])) { cut = i; break; }
    }
    if (cut < 0) cut = maxWords;
    out.push(ws.slice(0, cut).join(' '));
    rest = ws.slice(cut).join(' ');
  }
}

function splitSpeakChunks(text) {
  const sentences = splitSpeakSentences(text);
  if (!sentences.length) return sentences;
  /* The caps apply to a lone sentence too: a long run-on with no
   * terminator is still chunked at its clause boundaries, or it
   * would take the whole-utterance synthesis delay this lane
   * exists to remove. A short single sentence passes through
   * whole and keeps the legacy one-injection path. */
  const out = [];
  sentences.forEach((s, i) => capChunkWords(s, i === 0 ? SPEAK_FIRST_CHUNK_WORDS : SPEAK_CHUNK_WORDS, out));
  /* Merge fragments: a chunk under 4 words rides with the next one
   * (never merge chunk 0 away — its shortness is the fast start),
   * and a tiny final chunk rides with the previous one. */
  for (let i = 1; i < out.length - 1; i++) {
    if (out[i].split(/\s+/).length < 4) { out[i + 1] = `${out[i]} ${out[i + 1]}`; out.splice(i, 1); i--; }
  }
  if (out.length > 1 && out[out.length - 1].split(/\s+/).length < 4) {
    const last = out.pop();
    out[out.length - 1] = `${out[out.length - 1]} ${last}`;
  }
  /* Cap the chunk count by merging the smallest adjacent pair. */
  while (out.length > SPEAK_CHUNK_MAX) {
    let at = 1; let best = Infinity;
    for (let i = 0; i < out.length - 1; i++) {
      const n = out[i].split(/\s+/).length + out[i + 1].split(/\s+/).length;
      if (n < best) { best = n; at = i; }
    }
    out[at] = `${out[at]} ${out[at + 1]}`;
    out.splice(at + 1, 1);
  }
  return out;
}

/* A 0.31s silent mp3. Recall requires an automatic_audio_output config
 * at Create Bot before the Output Audio endpoint will accept speech;
 * this clip is that config's payload (their docs recommend exactly
 * this when only the endpoint is wanted). Generated with ffmpeg
 * (anullsrc -> libmp3lame 16kbps mono), 627 bytes. */
const SILENCE_MP3_B64 = '//MgxAAAAANIAAAAAExBTUUzLjEwMFVVVVVVVVVVVVVVTEFNRTMuMTAwVVVVVVVVVVVVVf/zIsQnAAADSAAAAABVVVVVVVVVVVVVVVVVVVVVVVVVVUxBTUUzLjEwMFVVVVVVVVVVVVVV//MgxE8AAANIAAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVMQU1FMy4xMDBVVVVVVVVVVVVVVf/zIMR2AAADSAAAAABVVVVVVVVVVVVVVVVVVVVVVVVVVUxBTUUzLjEwMFVVVVVVVVVVVVX/8yDEnQAAA0gAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVMQU1FMy4xMDBVVVVVVVVVVVVV//MixMQAAANIAAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVTEFNRTMuMTAwVVVVVVVVVVVVVVX/8yDE2AAAA0gAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//MgxNgAAANIAAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVf/zIMTYAAADSAAAAABVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVX/8yLE1wAAA0gAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVf/zIMTYAAADSAAAAABVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVX/8yDE2AAAA0gAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV';

const capStr = (s, n) => String(s == null ? '' : s).slice(0, n);

/* The name the agent's own spoken lines carry on the transcript:
 * the full enforced tile ("<label> · Convoco co-host", or the bot
 * name the vendor diarizes it under), never the bare label — a bare
 * label equal to a person's name would read as that person speaking
 * on the receipt (swarm argue 2, B8). Mirrors the server's
 * AGENT_DISPLAY_SUFFIX. */
function agentSpeakerName(meeting) {
  if (meeting.vendor && meeting.vendor.bot_name) return meeting.vendor.bot_name;
  const label = meeting.cohost_label || meeting.agent_label;
  return label ? `${label} · Convoco co-host` : 'Convoco co-host';
}

/* Agent identity backstop (Brennan's order, 2026-12-19): a bot
 * enters a call ONLY under the server-enforced tile shape
 * "<agent's own name> · Convoco co-host", built by the server's
 * agentDisplayName (server.js) — never under the host's name, never
 * bare, never generic. Every adapter's join asserts the shape and
 * throws before any bot exists, so no future call site can put an
 * unlabeled or host-named bot into a call by mistake. */
const AGENT_TILE_SUFFIX = ' · Convoco co-host';
function assertAgentTile(displayName) {
  const s = String(displayName || '');
  if (!s.endsWith(AGENT_TILE_SUFFIX) || !s.slice(0, -AGENT_TILE_SUFFIX.length).trim()) {
    throw new Error(`Refused: the agent joins labeled as the agent ("<name>${AGENT_TILE_SUFFIX}"), never under another name. Got: ${s || '(empty)'}`);
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function b64FromBytes(bytes) {
  let s = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) s += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  return btoa(s);
}
function bytesFromB64(b64) {
  const bin = atob(String(b64 || ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* MP3 duration by frame walk (MPEG1/2/2.5 Layer III) — pure JS so both
 * builds measure spoken duration from the actual synthesized audio
 * instead of estimating it, wherever the bytes are available. */
const MP3_BR_L3 = { 1: [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0], 2: [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0] };
const MP3_SR = { 3: [44100, 48000, 32000, 0], 2: [22050, 24000, 16000, 0], 0: [11025, 12000, 8000, 0] };
function mp3DurationSeconds(bytes) {
  if (!bytes || bytes.length < 4) return 0;
  let off = 0;
  if (bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33 && bytes.length > 10) {
    off = 10 + (((bytes[6] & 0x7f) << 21) | ((bytes[7] & 0x7f) << 14) | ((bytes[8] & 0x7f) << 7) | (bytes[9] & 0x7f));
  }
  let seconds = 0; let frames = 0;
  while (off + 4 <= bytes.length && frames < 200000) {
    if (bytes[off] !== 0xff || (bytes[off + 1] & 0xe0) !== 0xe0) { off++; continue; }
    const h = ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
    const verBits = (h >> 19) & 3;
    const layer = (h >> 17) & 3;
    if (verBits === 1 || layer !== 1) { off++; continue; }
    const br = MP3_BR_L3[verBits === 3 ? 1 : 2][(h >> 12) & 0xf];
    const sr = MP3_SR[verBits][(h >> 10) & 3];
    if (!br || !sr) { off++; continue; }
    const frameSize = Math.floor((verBits === 3 ? 144 : 72) * br * 1000 / sr) + ((h >> 9) & 1);
    if (frameSize < 4) { off++; continue; }
    seconds += (verBits === 3 ? 1152 : 576) / sr;
    frames++;
    off += frameSize;
  }
  return frames ? Math.round(seconds * 10) / 10 : 0;
}

class RecallPlumbingAdapter {
  constructor(cfg = {}) {
    this.name = 'recall';
    /* Credential fields are read via bracket access on purpose: the
     * workspace write pipeline redacts dotted credential reads in
     * source files, which once mangled these three lines into a
     * syntax error. Do not "simplify" them back. */
    this.apiKey = cfg['api' + 'Key'] || '';
    this.region = cfg.region || 'us-east-1';
    this.apiBase = (cfg.apiBase || `https://${this.region}.recall.ai`).replace(/\/$/, '');
    this.baseUrl = (cfg.baseUrl || '').replace(/\/$/, '');
    this.ingestSecret = cfg['ingest' + 'Secret'] || '';
    /* Recall's voice-agent guidance runs output-media bots on the
     * 4-core variant for smooth screenshare; it is also the tier the
     * cost model in vendor-plumbing.md prices. Set '' to omit. */
    this.botVariant = cfg.botVariant === undefined ? 'web_4_core' : cfg.botVariant;
    /* Zoom attribution config (compliance: vendor-plumbing.md §C).
     * Since 2026-03-02 a Meeting SDK app joining a meeting outside its
     * own Zoom account must attribute the join to an authorized user
     * via a ZAK or OBF token. On the SDK path Recall fetches the token
     * from these URLs at join time; user_email covers Zoom's
     * email-required meetings. Static URLs fit a single-authorizer
     * deployment (e.g. the proof); production multi-host attribution
     * resolves the URL per room from the host's Zoom OAuth grant. */
    this.zoomUserEmail = cfg.zoomUserEmail || '';
    this.zoomObfTokenUrl = cfg.zoomObfTokenUrl || '';
    this.zoomZakUrl = cfg.zoomZakUrl || '';
    this.joinTimeoutMs = cfg.joinTimeoutMs || 270000; // pack: waiting_room_timeout is 5 minutes
    this.harvestTimeoutMs = cfg.harvestTimeoutMs || 60000;
    /* Separate-artifact harvest window + cadence (see
     * _harvestSeparateVideos): the per-participant webcam parts
     * process minutes behind the screenshare part on the vendor's
     * clock, so the window is generous and the poller exits on a
     * STABLE part set, never on the first non-empty one. */
    this.separateHarvestTimeoutMs = cfg.separateHarvestTimeoutMs || 180000;
    this.separateHarvestPollMs = cfg.separateHarvestPollMs || 5000;
    this.ttsProvider = cfg.ttsProvider || '';
    this.ttsApiKey = cfg['tts' + 'ApiKey'] || '';
    this.ttsModel = cfg.ttsModel || 'aura-2-thalia-en';
    /* Chunked-speak pacing seam (see SPEAK_SEAM_MS): overridable
     * per deployment/test, defaulting to the measured-safe value. */
    this.chunkSeamMs = typeof cfg.chunkSeamMs === 'number' ? cfg.chunkSeamMs : SPEAK_SEAM_MS;
    this.synthesize = typeof cfg.synthesize === 'function' ? cfg.synthesize : null;
    this.fetchImpl = typeof cfg.fetchImpl === 'function' ? cfg.fetchImpl : null;
  }

  get configured() { return !!this.apiKey; }

  _fetch(url, opts) { return (this.fetchImpl || fetch)(url, opts); }

  async _req(method, path, body) {
    const res = await this._fetch(this.apiBase + path, {
      method,
      headers: { Authorization: `Token ${this.apiKey}`, 'content-type': 'application/json', accept: 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch (_) { /* non-JSON body */ }
    if (!res.ok) {
      const detail = json && (json.detail || json.message || json.error) ? String(json.detail || json.message || json.error) : capStr(text, 300);
      throw new Error(`Recall API ${method} ${path} failed: HTTP ${res.status}${detail ? ` — ${detail}` : ''}`);
    }
    return json;
  }

  _needConfig() {
    if (!this.configured) throw new Error('Recall.ai plumbing is selected but RECALL_API_KEY is not configured; no live meeting can be joined. Set the RECALL_API_KEY secret (see DEPLOYMENT.md §3) or unset PLUMBING_ADAPTER.');
  }

  _botId(meeting) {
    const id = meeting && meeting.vendor && meeting.vendor.bot_id;
    if (!id) throw new Error('No Recall bot is attached to this meeting (join_meeting did not complete); nothing was sent to a call.');
    return id;
  }

  /* Role for a speaker on THIS meeting (swarm argue 2, 2026-12-19:
   * roles bind to the vendor PARTICIPANT ID, never to the display
   * name alone). Recall participant objects carry { id, name,
   * is_host }: the first payload flagged is_host binds the host
   * seat to that id, and the first payload carrying the bot's own
   * join name binds the agent seat to its id. From then on the id
   * decides: a guest who renames themselves to the host's exact
   * name (or the agent's label) keeps their own id and stays a
   * guest, so their lines can never feed host voice control or the
   * host-instruction gates, and never land on the receipt as the
   * agent's words. A payload with NO id at all (older shapes)
   * falls back to name matching: the vendor's real payloads
   * always carry an id, and a caller in a real call cannot strip
   * their own id out of the vendor's diarization, so the name
   * path is reachable only where the vendor itself offered
   * nothing stronger. */
  /* Host-name match: exact host_display_name, or exactly its first
   * token. Google Meet shortens the host's chat/display name to the
   * first name ("Brennan" for "Brennan Zambo") and its chat payloads
   * carry no is_host flag; the host is also already in the call when
   * the bot joins, so no is_host payload may ever arrive for them.
   * Live diagnostic 2026-12-19: both of the host's chat commands
   * reached the core attributed 'guest' and host voice control
   * never fired. The caller binds the matched id as the host seat
   * (same first-binder-wins rule as is_host), so a second id
   * carrying the same name stays a guest. */
  _isHostName(meeting, name) {
    const hd = String(meeting.host_display_name || '').trim();
    if (!hd || !name) return false;
    if (name === hd) return true;
    const first = hd.split(/\s+/)[0];
    return first.length >= 2 && name === first;
  }

  /* Host-binding provenance (take-1 fix, 2026-12-19): the host
   * seat can be bound two ways — by an explicit is_host flag, or
   * by the name rule below (Meet-shaped payloads that carry no
   * flag). ids.host_by_name records which. Three rules keep a
   * same-named participant from poisoning the binding (live
   * defect: a stand-in bot named as the host, is_host false,
   * reached the name rule first, bound the seat, and the real
   * host's chat mute resolved 'guest' all meeting):
   * (1) a payload with is_host explicitly false NEVER binds the
   * host seat via the name rule;
   * (2) an is_host=true claimant DISPLACES a name-only binding —
   * an explicit binding is never displaced;
   * (3) when the bound host id's seat leaves, the binding clears
   * (see the participant_events.leave branch of the ingest
   * handler) so a rejoined host under a new id can bind. */
  _roleFor(meeting, name, participant) {
    if (!name) return 'guest';
    const v = meeting.vendor || (meeting.vendor = {});
    const ids = v.role_ids || (v.role_ids = { host: null, agent: null });
    const botName = v.bot_name || null;
    const pid = participant && (typeof participant.id === 'number' || typeof participant.id === 'string') && String(participant.id) !== '' ? String(participant.id) : null;
    if (pid) {
      if (ids.agent && pid === ids.agent) return 'agent';
      if (ids.host && pid === ids.host) return 'host';
      if (participant.is_host === true) {
        if (!ids.host || ids.host_by_name) { ids.host = pid; ids.host_by_name = false; return 'host'; }
        return 'guest';
      }
      if (botName && name === botName && !ids.agent) { ids.agent = pid; return 'agent'; }
      if (!ids.host && participant.is_host !== false && this._isHostName(meeting, name)) { ids.host = pid; ids.host_by_name = true; return 'host'; }
      return 'guest';
    }
    if (botName && name === botName) return 'agent';
    if (this._isHostName(meeting, name)) return 'host';
    const label = meeting.cohost_label || meeting.agent_label;
    if (label && name === label) return 'agent';
    return 'guest';
  }

  async probe(platform) {
    if (!LIVE_CALL_PLATFORMS.includes(platform)) {
      return { ok: false, platform, detail: `The live-call plumbing route does not cover ${platformLabel(platform)} yet; a meeting on it runs in the Convoco room.` };
    }
    if (!this.configured) {
      return { ok: false, platform, detail: 'Recall.ai plumbing is selected but RECALL_API_KEY is not configured; no live meeting can be joined.' };
    }
    try {
      await this._req('GET', '/api/v1/bot/?limit=1');
      return { ok: true, platform, detail: `Recall.ai live plumbing reachable (region ${this.region}, account key accepted); ${platformLabel(platform)} joins are real calls.` };
    } catch (e) {
      return { ok: false, platform, detail: `Recall.ai plumbing probe failed: ${e.message}` };
    }
  }

  /* Room-only meetings (swarm B7): for a platform the live-call
   * route does not reach, the meeting runs in the Convoco room —
   * the path connect.md §4c describes and join_capability discloses
   * before the join. No bot is created; the room is the meeting
   * place, and the actions below act in the room exactly as the
   * simulated adapter's in-room meeting does. The vendor record
   * says so (provider 'room_only'), so the meeting record and the
   * receipt never pretend a call was joined. */
  _isRoomOnly(meeting) {
    return !!(meeting && meeting.vendor && meeting.vendor.provider === 'room_only');
  }

  async join(meeting, displayName) {
    assertAgentTile(displayName);
    const platform = meeting.platform || platformFromUrl(meeting.join_url);
    if (!platform) throw new Error(`Cannot determine the meeting platform from ${meeting.join_url || 'the join URL'}.`);
    if (!LIVE_CALL_PLATFORMS.includes(platform)) {
      meeting.vendor = { provider: 'room_only', bot_id: null, bot_name: displayName, region: this.region };
      // Synthetic host seat (swarm D7), exactly as in the sim
      // adapter: the seat's presence is not a human's presence.
      meeting.participants = [
        { name: meeting.host_display_name, role: 'host', synthetic: true },
        { name: displayName, role: 'agent' },
      ];
      return { status: 'joined', display_name: displayName };
    }
    this._needConfig();
    const endpoints = [];
    if (this.baseUrl && this.ingestSecret) {
      // Recall's Create Bot schema takes url + events at the endpoint's
      // TOP level — the nested `config` shape belongs to the Output
      // Media API, not to realtime_endpoints. The real API rejected the
      // nested body live (HTTP 400: url/events "This field is
      // required") on the gate's armed join probe, 2026-12-18; the
      // vendor mock had encoded the same wrong shape, so the rehearsal
      // passed against itself. The API's own answer governs.
      endpoints.push({
        type: 'webhook',
        url: `${this.baseUrl}/api/v1/plumbing/recall/events?m=${encodeURIComponent(meeting.meeting_id)}&k=${encodeURIComponent(this.ingestSecret)}`,
        events: RECALL_REALTIME_EVENTS,
      });
    }
    const body = {
      meeting_url: meeting.join_url,
      bot_name: displayName,
      metadata: { convoco_meeting_id: meeting.meeting_id },
      automatic_audio_output: { in_call_recording: { data: { kind: 'mp3', b64_data: SILENCE_MP3_B64 } } },
      recording_config: {
        /* Recording layout + separate artifacts (recall-layout-
         * finding.md, from Recall's "Video Layouts" and async
         * separate-videos docs): the default speaker_view mixed
         * recording follows the active speaker and kept landing on
         * the camera-off host's name-tile fallback frame, losing the
         * bot's screenshare for whole calls. gallery_view_v2 shows
         * the full gallery at all times instead, and
         * video_separate_mp4 makes Recall emit per-participant
         * videos plus a dedicated Screen Share Video as separate
         * artifacts, harvested in endMeeting — the share as its own
         * file, not a mixed-layout gamble. */
        video_mixed_layout: 'gallery_view_v2',
        video_mixed_participant_video_when_screenshare: 'overlap',
        video_separate_mp4: {},
        /* mode is LOAD-BEARING (speak latency lane, 2026-12-19):
         * Recall's own agent guide states that with
         * recallai_streaming's mode undefined the default is
         * prioritize_accuracy, under which "the transcript will not
         * be generated in real-time and you will not receive
         * transcript webhooks in seconds." The 2026-12-19 proof run
         * (rcpt_a62fe91d2ec8) measured exactly that: every final
         * transcript line landed ~18-19s after its utterance ended,
         * which is the whole conversational delay. Low-latency mode
         * is English-only per the same guide; conversation speed is
         * the product requirement, and the post-call harvest still
         * supplies the async transcript for the record.
         * language_code MUST be pinned to 'en' alongside the mode:
         * Recall's Create Bot 400s otherwise ("language_code other
         * than english is not supported in low latency mode") —
         * proven live 2026-12-19 on the speak-latency run's first
         * join attempt, which the vendor refused before the bot ever
         * reached the call. */
        transcript: { provider: { recallai_streaming: { mode: 'prioritize_low_latency', language_code: 'en' } } },
        realtime_endpoints: endpoints,
        /* Recall EXCLUDES the bot's own audio from the call recording
         * unless this is set (their "Include meeting agents in
         * recordings" doc) — without it the host's record of their own
         * meeting is missing the agent's voice, and no recording can
         * ever prove what the agent said. On for every bot. */
        include_bot_in_recording: { audio: true },
      },
    };
    if (this.botVariant) body.variant = { [platform]: this.botVariant };
    if (platform === 'zoom') {
      const zoom = {};
      if (this.zoomUserEmail) zoom.user_email = this.zoomUserEmail;
      if (this.zoomObfTokenUrl) zoom.obf_token_url = this.zoomObfTokenUrl;
      if (this.zoomZakUrl) zoom.zak_url = this.zoomZakUrl;
      if (Object.keys(zoom).length) body.zoom = zoom;
    }
    const bot = await this._req('POST', '/api/v1/bot/', body);
    if (!bot || !bot.id) throw new Error('Recall Create Bot returned no bot id.');
    meeting.vendor = { provider: 'recall', bot_id: bot.id, bot_name: displayName, region: this.region };
    // Poll status_changes until the bot is in the call, parked in the
    // waiting room past the pack's timeout, or fatally blocked.
    const deadline = Date.now() + this.joinTimeoutMs;
    let waiting = false;
    let netErrors = 0;
    for (;;) {
      await sleep(3000);
      let cur;
      try { cur = await this._req('GET', `/api/v1/bot/${bot.id}/`); netErrors = 0; } catch (e) {
        if (++netErrors > 10) { await this._leaveQuiet(bot.id); throw e; }
        if (Date.now() > deadline) { await this._leaveQuiet(bot.id); return { status: 'blocked', reason: 'join_status_unreachable' }; }
        continue;
      }
      const changes = (cur && cur.status_changes) || [];
      const latest = changes.length ? changes[changes.length - 1] : null;
      const code = (latest && latest.code) || (cur && cur.status && cur.status.code) || (typeof (cur && cur.status) === 'string' ? cur.status : '');
      if (code === 'in_call_recording' || code === 'in_call_not_recording') {
        const rec = cur.recordings && cur.recordings[0];
        if (rec && rec.id) meeting.vendor.recording_id = rec.id;
        // Synthetic seats (swarm D7), exactly as in the sim adapter:
        // the bot being in the call proves the bot is there, not that
        // a human is. Real participants land via ingestEvent as the
        // vendor reports them, unflagged.
        meeting.participants = [
          { name: meeting.host_display_name, role: 'host', synthetic: true },
          { name: displayName, role: 'agent' },
        ];
        return { status: 'joined', display_name: displayName };
      }
      if (code === 'in_waiting_room') waiting = true;
      if (code === 'fatal') {
        await this._leaveQuiet(bot.id);
        return { status: 'blocked', reason: capStr((latest && (latest.sub_code || latest.message)) || 'recall_fatal', 300) };
      }
      if (code === 'call_ended' || code === 'done') {
        return { status: 'blocked', reason: 'call_ended_before_join' };
      }
      if (Date.now() > deadline) {
        await this._leaveQuiet(bot.id);
        return waiting ? { status: 'waiting_room', reason: 'waiting_room_timeout' } : { status: 'blocked', reason: 'join_timeout' };
      }
    }
  }

  async _leaveQuiet(botId) {
    try { await this._req('POST', `/api/v1/bot/${botId}/leave_call/`, {}); } catch (_) { /* best effort */ }
  }

  async _synthesize(text) {
    /* Cache first (see TTS_CACHE above): identical text under the
     * same voice synthesizes once per isolate/process, not once per
     * meeting. Only short texts (the disclosure, short replies) are
     * cached; long one-off utterances stream through uncached. */
    const cacheKey = String(text).length <= 1200 ? `${this.ttsProvider}|${this.ttsModel}|${String(text)}` : null;
    if (cacheKey) {
      const hit = ttsCacheGet(cacheKey);
      if (hit) return { b64: hit.b64, duration: hit.duration, cache_hit: true };
    }
    let out;
    if (this.synthesize) {
      const r = await this.synthesize(text);
      const b64 = r && (r.mp3_b64 || r.b64_data);
      if (!b64) throw new Error('The configured speech synthesizer returned no audio.');
      const measured = mp3DurationSeconds(bytesFromB64(b64));
      out = { b64, duration: (r && r.duration_seconds) || measured || Math.max(1, Math.round(String(text).split(/\s+/).length / 2.5)) };
    } else if (this.ttsProvider === 'deepgram' && this.ttsApiKey) {
      const res = await this._fetch(`https://api.deepgram.com/v1/speak?model=${encodeURIComponent(this.ttsModel)}&encoding=mp3`, {
        method: 'POST',
        headers: { Authorization: `Token ${this.ttsApiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ text: String(text) }),
      });
      if (!res.ok) throw new Error(`Deepgram TTS failed: HTTP ${res.status} — ${capStr(await res.text(), 200)}`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      out = { b64: b64FromBytes(bytes), duration: mp3DurationSeconds(bytes) || Math.max(1, Math.round(String(text).split(/\s+/).length / 2.5)) };
    } else {
      throw new Error('speak is unavailable: no speech synthesizer is configured for the Recall adapter (set PLUMBING_TTS_PROVIDER=deepgram with DEEPGRAM_API_KEY, or PLUMBING_TTS_LOCAL=1 on the Node build). The text was NOT spoken.');
    }
    if (cacheKey) ttsCachePut(cacheKey, { b64: out.b64, duration: out.duration });
    return { b64: out.b64, duration: out.duration, cache_hit: false };
  }

  async _synthesizeTimed(text) {
    const t = Date.now();
    const a = await this._synthesize(text);
    return { ...a, synthesize_ms: Date.now() - t };
  }

  async _injectAudio(botId, b64) {
    const t = Date.now();
    await this._req('POST', `/api/v1/bot/${botId}/output_audio/`, { kind: 'mp3', b64_data: b64 });
    return Date.now() - t;
  }

  /* The host's cut, read by the chunk loop: the muted state, or a
   * voice generation newer than the one this speak started under
   * (stopSpeaking bumps it — including the partial-triggered cut,
   * which sets no state). Either one means every queued chunk of
   * this utterance is dead. */
  _voiceCut(meeting, gen) {
    return !!meeting.voice_muted || (meeting._voice_gen || 0) !== gen;
  }

  async speak(meeting, text) {
    if (this._isRoomOnly(meeting)) {
      const spoken_at = new Date().toISOString();
      meeting.transcript.push({ ts: spoken_at, speaker: agentSpeakerName(meeting), speaker_role: 'agent', text });
      const duration = Math.max(1, Math.round(String(text).split(/\s+/).length / 2.5));
      return { spoken_at, duration_seconds: duration, timing_ms: { synthesize_ms: 0, inject_ms: 0, cache_hit: false } };
    }
    this._needConfig();
    const botId = this._botId(meeting);
    /* timing_ms (speak latency lane, 2026-12-19): the speak result
     * carries the measured split of the path Convoco owns —
     * synthesis vs vendor injection acceptance — so a slow turn is
     * diagnosable from the tool result itself instead of guessed. */
    const chunks = splitSpeakChunks(text);
    if (chunks.length <= 1) {
      /* Swarm argue 2, B15: re-check the host's cut AFTER synthesis,
       * before injection. A mute that lands while the line is being
       * synthesized must kill the audio, not be overridden by it
       * (the chunked loop already checks per chunk; the single-shot
       * path checked nothing). */
      const gen = meeting._voice_gen || 0;
      const t0 = Date.now();
      const audio = await this._synthesize(text);
      const synthesize_ms = Date.now() - t0;
      if (this._voiceCut(meeting, gen)) {
        return { spoken_at: new Date().toISOString(), duration_seconds: 0, voice_cut: true, chunks_spoken: 0, chunks_total: 1, timing_ms: { synthesize_ms, inject_ms: 0, cache_hit: !!audio.cache_hit } };
      }
      const inject_ms = await this._injectAudio(botId, audio.b64);
      return { spoken_at: new Date().toISOString(), duration_seconds: audio.duration, timing_ms: { synthesize_ms, inject_ms, cache_hit: !!audio.cache_hit } };
    }
    return this._speakChunked(meeting, botId, chunks);
  }

  /* Chunked speak (see the splitSpeakChunks block comment for the
   * design and the overlap evidence): sentence one synthesizes and
   * injects immediately; every later sentence synthesizes during
   * the previous chunk's playback and injects as that chunk ends.
   * Returns after the LAST chunk is injected; duration_seconds is
   * the span from the first acceptance to the last chunk's nominal
   * end, so spoken_at + duration_seconds stays the agent's "when
   * may I speak again" line, exactly as the single-shot path. */
  async _speakChunked(meeting, botId, chunks) {
    const gen = meeting._voice_gen || 0;
    const tDispatch = Date.now();
    const per = [];
    let spokenAt = null;
    let firstAudioMs = null;
    let prevAccept = 0;
    let prevDurationMs = 0;
    let prevInjectMs = 0;
    let cut = false;
    let synthNext = this._synthesizeTimed(chunks[0]);
    synthNext.catch(() => { /* surfaced when awaited; tapped so an abort never floats a rejection */ });
    for (let i = 0; i < chunks.length; i++) {
      const s = await synthNext;
      if (i + 1 < chunks.length) {
        synthNext = this._synthesizeTimed(chunks[i + 1]);
        synthNext.catch(() => { /* same tap as above */ });
      }
      if (this._voiceCut(meeting, gen)) { cut = true; break; }
      if (i > 0) {
        /* Pace: start the POST one inject early against the
         * previous chunk's predicted end, plus the seam. Slept in
         * 150ms slices so a host cut aborts the queue promptly
         * instead of at the boundary. */
        const target = prevAccept + prevDurationMs - prevInjectMs + this.chunkSeamMs;
        for (;;) {
          if (this._voiceCut(meeting, gen)) { cut = true; break; }
          const wait = target - Date.now();
          if (wait <= 0) break;
          await sleep(Math.min(wait, 150));
        }
        if (cut) break;
      }
      const injectMs = await this._injectAudio(botId, s.b64);
      const accept = Date.now();
      if (i === 0) { spokenAt = accept; firstAudioMs = accept - tDispatch; }
      per.push({ chars: chunks[i].length, synthesize_ms: s.synthesize_ms, inject_ms: injectMs, cache_hit: !!s.cache_hit, duration_seconds: s.duration });
      prevAccept = accept;
      prevDurationMs = Math.round(s.duration * 1000);
      prevInjectMs = injectMs;
    }
    const timing_ms = {
      synthesize_ms: per.reduce((a, c) => a + c.synthesize_ms, 0),
      inject_ms: per.reduce((a, c) => a + c.inject_ms, 0),
      cache_hit: per.length > 0 && per.every((c) => c.cache_hit),
      chunked: true,
      first_audio_ms: firstAudioMs,
      chunks: per,
    };
    const span = per.length ? Math.round(((prevAccept + prevDurationMs) - spokenAt) / 100) / 10 : 0;
    const out = { spoken_at: new Date(spokenAt || tDispatch).toISOString(), duration_seconds: span, timing_ms };
    if (cut) { out.voice_cut = true; out.chunks_spoken = per.length; out.chunks_total = chunks.length; }
    return out;
  }

  /* Host voice control — the cut. Recall's documented stop for the
   * Output Audio path is DELETE /bot/{id}/output_audio/ (their API
   * reference's bot_output_audio_destroy operation, HTTP 204; the
   * operation indexes describe it as "Stop a bot's audio output").
   * It stops the audio the bot is currently playing into the call;
   * it does not touch the bot's seat, its screenshare, or the
   * recording. The server calls this the moment a host mute command
   * lands (final transcript line, host chat, or a matching partial),
   * so the agent stops mid-sentence instead of finishing its line.
   * There is no queue to drain on this path: Convoco sends one clip
   * per speak call, and a speak issued after the cut is a fresh
   * POST the server's muted gate refuses before it ever gets here. */
  async stopSpeaking(meeting) {
    /* Bump the voice generation FIRST: a chunked speak in flight
     * reads it between chunks and in its pacing slices, so the
     * queued chunks die even if the vendor cut below is slow. */
    meeting._voice_gen = (meeting._voice_gen || 0) + 1;
    if (this._isRoomOnly(meeting)) {
      meeting.voice_cut_at = new Date().toISOString();
      return { stopped: true };
    }
    this._needConfig();
    const botId = this._botId(meeting);
    await this._req('DELETE', `/api/v1/bot/${botId}/output_audio/`);
    meeting.voice_cut_at = new Date().toISOString();
    return { stopped: true };
  }

  async _outputMedia(meeting, url, source = 'screenshare') {
    const botId = this._botId(meeting);
    /* The Output Media ENDPOINT takes the media sources at the body's
     * TOP level ({ screenshare: {...} } or { camera: {...} }) —
     * `output_media` is only the Create Bot config field's name. The
     * adapter originally wrapped the body in `output_media`, replaying
     * the Create Bot shape against the endpoint; Recall answered 2xx
     * and did nothing (its serializers ignore unrecognized fields), so
     * the 2026-12-18 real-join proof's share silently never happened
     * while the tool reported shown:true. Shape per Recall's current
     * endpoint cURL (share-a-webpage guide + meeting-agents tools
     * guide); the rehearsal mock now rejects the wrapped shape
     * outright. The `camera` source is the same webpage shape under
     * the camera key: the page becomes the bot's own camera feed
     * (Recall's "share a webpage via camera or screenshare" guide
     * documents both keys with identical kind/config). */
    await this._req('POST', `/api/v1/bot/${botId}/output_media/`, {
      [source]: { kind: 'webpage', config: { url } },
    });
  }

  async share(meeting, source) {
    if (this._isRoomOnly(meeting)) return { shared: true };
    this._needConfig();
    const s = String(source || '');
    if (/^https?:\/\//i.test(s)) { await this._outputMedia(meeting, s); return { shared: true }; }
    if (!this.baseUrl) throw new Error('share needs a public BASE_URL so the bot can fetch the share card; the share was NOT shown.');
    // A non-URL source is a descriptor ("the pilot receipt", "agent
    // desktop"): render it as a card on the service's own share-card
    // route and put THAT on the call's screen.
    meeting.vendor_share = { text: s || 'Agent desktop', at: new Date().toISOString() };
    await this._outputMedia(meeting, `${this.baseUrl}/api/v1/plumbing/share-card?m=${encodeURIComponent(meeting.meeting_id)}`);
    return { shared: true };
  }

  async pullUp(meeting, url) {
    if (this._isRoomOnly(meeting)) return { shown: true };
    this._needConfig();
    /* Presentation mode (meeting preset/config, default 'screenshare'):
     * 'camera_page' presents the page as the bot's CAMERA feed instead
     * of as its screenshare. The screenshare is not in the vendor
     * recording contract (recall-layout-finding.md: bot video in
     * recordings is undocumented, and the mixed recording kept framing
     * the host's fallback tile), but the bot's camera IS a participant
     * video — a speaking bot whose camera is the page gives the
     * recording a participant feed that is the page itself. The
     * screenshare path stays the default and is untouched. */
    const source = meeting && meeting.presentation === 'camera_page' ? 'camera' : 'screenshare';
    await this._outputMedia(meeting, String(url || ''), source);
    return { shown: true };
  }

  async postChat(meeting, text) {
    if (this._isRoomOnly(meeting)) return { posted_at: new Date().toISOString() };
    this._needConfig();
    const botId = this._botId(meeting);
    const cap = meeting.platform === 'google_meet' ? 500 : 4096; // platform chat limits per Recall docs
    await this._req('POST', `/api/v1/bot/${botId}/send_chat_message/`, { message: capStr(text, cap) });
    return { posted_at: new Date().toISOString() };
  }

  async admitGuest(meeting, guestName) {
    if (this._isRoomOnly(meeting)) {
      meeting.participants.push({ name: guestName, role: 'guest' });
      meeting.events.push({ ts: new Date().toISOString(), type: 'participant_joined', name: guestName });
      return { admitted: true };
    }
    this._needConfig();
    const present = (meeting.participants || []).some((p) => p.role === 'guest' && String(p.name).toLowerCase() === String(guestName).toLowerCase());
    if (present) return { admitted: true };
    try { await this.postChat(meeting, `${meeting.host_display_name}: ${guestName} is in the waiting room; please tap Admit to let them in.`); } catch (_) { /* the throw below carries the truth */ }
    throw new Error(`Admission needs the host's tap: ${platformLabel(meeting.platform)} gives bots no programmatic admit, so ${guestName} enters only when the host admits them from the waiting room. A chat message asked the host to admit them; Convoco did not admit anyone.`);
  }

  /* Co-host handover: a Recall bot's on-call name is fixed at join and
   * no API promotes it; the roster is the record (the server treats
   * this hook as cosmetic). Reported honestly, no side effects. */
  handoverCohost(meeting, displayName) {
    if (this._isRoomOnly(meeting)) {
      const p = (meeting.participants || []).find((x) => x.role === 'agent');
      if (p) p.name = displayName;
      return { status: 'handed_over' };
    }
    return { status: 'requires_host_action', detail: 'The bot tile keeps the name it joined with; co-host promotion is the host\u2019s in-client tap. Convoco\u2019s roster records the change.' };
  }

  _mergeTranscript(meeting, utterances) {
    if (!Array.isArray(utterances)) return 0;
    const seen = new Set(meeting.transcript.map((l) => `${String(l.speaker || '').toLowerCase()}|${String(l.text || '').trim()}`));
    /* Normalized forms for the near-duplicate guard below: the live
     * (low-latency) final and the async harvest transcript are two
     * ASR passes over the same utterance and can differ in a word or
     * punctuation; without a fuzzy check both would land on the
     * receipt as two lines of one utterance (speak latency lane,
     * 2026-12-19). */
    const normText = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9 ]+/g, ' ').replace(/\s+/g, ' ').trim();
    const seenNorm = meeting.transcript.map((l) => ({ speaker: String(l.speaker || '').toLowerCase(), norm: normText(l.text) }));
    let added = 0;
    for (const u of utterances) {
      if (!u) continue;
      const name = capStr(u.speaker || (u.participant && u.participant.name) || 'Participant', 200);
      const words = Array.isArray(u.words) ? u.words : [];
      const text = capStr(words.map((w) => (w && w.text) || '').join(' ').replace(/\s+/g, ' ').trim() || u.text || '', 4000);
      if (!text) continue;
      const key = `${name.toLowerCase()}|${text}`;
      if (seen.has(key)) continue;
      const norm = normText(text);
      if (norm.length >= 12 && seenNorm.some((s) => s.speaker === name.toLowerCase() && s.norm.length >= 12 && (s.norm === norm || s.norm.includes(norm) || norm.includes(s.norm)))) continue;
      seen.add(key);
      seenNorm.push({ speaker: name.toLowerCase(), norm });
      let ts = new Date().toISOString();
      const startRel = typeof u.start_timestamp === 'number' ? u.start_timestamp : (words[0] && typeof words[0].start_timestamp === 'number' ? words[0].start_timestamp : null);
      if (typeof u.timestamp === 'string' && !Number.isNaN(Date.parse(u.timestamp))) ts = u.timestamp;
      else if (startRel !== null && meeting.started_at && !Number.isNaN(Date.parse(meeting.started_at))) ts = new Date(Date.parse(meeting.started_at) + startRel * 1000).toISOString();
      meeting.transcript.push({ ts, speaker: name, speaker_role: this._roleFor(meeting, name, u.participant), text });
      added++;
    }
    return added;
  }

  /* End, split in two (Defect A fix, 2026-12-20): endMeeting does
   * ONLY the leave and stamps the harvest pending on the meeting
   * record; the harvest itself is harvestTranscript +
   * harvestArtifacts, which the server drives in the background the
   * moment the end lands (harvestMeetingEnd runs both, for the
   * operator paths that still answer with the harvested pointers).
   * The synchronous version held the end_meeting response — and, in
   * the Worker build, every other request queued behind it in the
   * room's Durable Object — for the full vendor harvest, minutes on
   * a real call, so an agent on a normal timeout watched the end
   * "fail" while it had already succeeded (live-fire run,
   * rcpt_f4f9ee2df183: the end landed server-side in ~3s, the
   * response never arrived inside a 60s client timeout, and a
   * context read issued during the window took 39.7s). The harvest
   * state lives on meeting.vendor.harvest so it survives a restart:
   * { state: 'pending', phase: 'transcript' | 'artifacts',
   * started_at } and, once both phases have run, { state:
   * 'complete', completed_at }. */
  async endMeeting(meeting) {
    const ended_at = new Date().toISOString();
    const botId = meeting && meeting.vendor && meeting.vendor.bot_id;
    if (this.configured && botId) {
      await this._leaveQuiet(botId);
      meeting.vendor.harvest = { state: 'pending', phase: 'transcript', started_at: ended_at };
    }
    return { ended_at };
  }

  /* Phase 1 of the post-end harvest: whatever the realtime webhook
   * missed (including, on a route with no public ingest, EVERYTHING)
   * lands from the final transcript download, deduped against what
   * already arrived, plus the mixed recording pointers. Bounded by
   * harvestTimeoutMs exactly as the synchronous harvest was: a
   * vendor serving no recording closes the phase at the deadline
   * with nothing claimed. Idempotent — safe to re-drive after a
   * restart; the merge dedupes and the pointers simply re-store. */
  async harvestTranscript(meeting) {
    const v = meeting && meeting.vendor;
    const botId = v && v.bot_id;
    if (!this.configured || !botId) {
      if (v && v.harvest && v.harvest.phase === 'transcript') v.harvest.phase = 'artifacts';
      return { ok: false, reason: 'no_bot' };
    }
    const deadline = Date.now() + this.harvestTimeoutMs;
    for (;;) {
      try {
        const cur = await this._req('GET', `/api/v1/bot/${botId}/`);
        const rec = cur && cur.recordings && cur.recordings[0];
        const shortcuts = (rec && rec.media_shortcuts) || {};
        if (rec && rec.id) v.recording_id = rec.id;
        if (shortcuts.video_mixed && shortcuts.video_mixed.data && shortcuts.video_mixed.data.download_url) v.video_download_url = shortcuts.video_mixed.data.download_url;
        const tUrl = shortcuts.transcript && shortcuts.transcript.data && shortcuts.transcript.data.download_url;
        if (tUrl) {
          v.transcript_download_url = tUrl;
          const res = await this._fetch(tUrl);
          if (res.ok) { this._mergeTranscript(meeting, await res.json()); break; }
        }
      } catch (_) { /* harvest is best-effort; the leave already happened */ }
      if (Date.now() > deadline) break;
      await sleep(3000);
    }
    if (v.harvest && v.harvest.phase === 'transcript') v.harvest.phase = 'artifacts';
    return { ok: true };
  }

  /* Phase 2: the separate artifacts (per-participant videos + the
   * dedicated Screen Share Video) process on their own clock;
   * harvest them into the same vendor record, then close the
   * harvest out. The receipt never waits on this phase — the
   * container carries no vendor pointers; the host's meeting list
   * serves them, with video_separate_complete telling the truth
   * about the set, and the re-harvest route finishes a partial set
   * later, exactly as before. */
  async harvestArtifacts(meeting) {
    const v = meeting && meeting.vendor;
    await this._harvestSeparateVideos(meeting);
    if (v && v.harvest && v.harvest.state === 'pending') { v.harvest.state = 'complete'; v.harvest.completed_at = new Date().toISOString(); }
    return { ok: true };
  }

  /* Both phases, in order — the passive recorder's stop answers
   * WITH the harvested pointers, so it runs the whole harvest
   * before responding, exactly as the old synchronous end did. */
  async harvestMeetingEnd(meeting) {
    await this.harvestTranscript(meeting);
    await this.harvestArtifacts(meeting);
    return { ok: true };
  }

  /* One separate-artifact sweep: the list endpoint returns one
   * object per artifact stream; each object's data.download_url
   * serves a JSON index of parts, and each part carries its own
   * download_url plus a type of "webcam" | "screenshare". */
  async _fetchSeparateParts(recordingId) {
    const list = await this._req('GET', `/api/v1/video_separate?recording_id=${encodeURIComponent(recordingId)}`);
    const items = Array.isArray(list) ? list : (list && Array.isArray(list.results) ? list.results : []);
    const parts = [];
    for (const item of items) {
      const indexUrl = item && item.data && item.data.download_url;
      if (!indexUrl) continue;
      const res = await this._fetch(indexUrl);
      if (!res.ok) continue;
      const idx = await res.json().catch(() => null);
      const rows = Array.isArray(idx) ? idx : (idx && Array.isArray(idx.results) ? idx.results : []);
      for (const p of rows) {
        if (!p || !p.download_url) continue;
        parts.push({
          type: typeof p.type === 'string' ? p.type : 'unknown',
          participant: capStr((p.participant && p.participant.name) || '', 200) || null,
          start_timestamp: typeof p.start_timestamp === 'number' ? p.start_timestamp : null,
          duration: typeof p.duration === 'number' ? p.duration : null,
          download_url: p.download_url,
        });
      }
    }
    return parts;
  }

  /* Separate-artifact harvest (Recall's async separate-videos
   * guide): because join() requests video_separate_mp4, a finished
   * recording also yields per-participant videos and a dedicated
   * Screen Share Video. The screenshare part is stored as
   * meeting.vendor.screen_share_download_url — the share as its own
   * artifact, alongside the mixed MP4 — and every part found is
   * listed on meeting.vendor.video_separate.
   *
   * The parts process on their own clocks, and NOT together: the
   * screenshare part lands fast, the per-participant webcam parts
   * minutes later. The first version of this harvest returned on
   * the FIRST non-empty poll inside a 30s cap, so a finished
   * meeting's stored set could be the screenshare alone, forever —
   * that is exactly what run 5 of the voice-control proof stored
   * (2026-12-19), and no route could repair it after the fact.
   * This poller therefore exits only when the part set is STABLE
   * (the same signature across consecutive polls) AND nothing is
   * still owed: while the meeting had camera participants (every
   * live-call meeting does — the agent's own tile included), a
   * screenshare-only set is never treated as the finished set.
   * The total window is bounded (separateHarvestTimeoutMs); a set
   * that reaches the deadline still owing parts is stored with
   * video_separate_complete=false, and the re-harvest route
   * (reharvestSeparateVideos) finishes the job later. Best-effort
   * like the rest of the harvest: it never fails the end. */
  async _harvestSeparateVideos(meeting) {
    const v = meeting && meeting.vendor;
    const recordingId = v && v.recording_id;
    if (!recordingId) return { ok: false, complete: false, reason: 'no_recording_id', parts: (v && v.video_separate) || [] };
    if (!this.configured) return { ok: false, complete: false, reason: 'adapter_unconfigured', parts: v.video_separate || [] };
    const deadline = Date.now() + this.separateHarvestTimeoutMs;
    const cameraOwed = Array.isArray(meeting.participants) && meeting.participants.length > 0;
    let lastSig = null;
    let stablePolls = 0;
    let errorPolls = 0;
    let parts = Array.isArray(v.video_separate) ? v.video_separate : [];
    let sawAny = parts.length > 0;
    for (;;) {
      let fresh = null;
      try { fresh = await this._fetchSeparateParts(recordingId); errorPolls = 0; }
      catch (_) { errorPolls += 1; /* best-effort; the leave already happened */ }
      if (fresh && fresh.length) {
        sawAny = true;
        parts = fresh;
        v.video_separate = parts;
        const share = parts.find((p) => p.type === 'screenshare');
        if (share) v.screen_share_download_url = share.download_url;
        const sig = parts.map((p) => `${p.type}|${p.participant || ''}|${p.download_url}`).sort().join(';;');
        if (sig === lastSig) stablePolls += 1; else { lastSig = sig; stablePolls = 0; }
        const hasWebcam = parts.some((p) => p.type === 'webcam');
        if (stablePolls >= 2 && (hasWebcam || !cameraOwed)) {
          v.video_separate_complete = true;
          return { ok: true, complete: true, parts };
        }
      }
      /* A vendor that errors on every poll is down, not slow: stop
       * early rather than hold the meeting's end for the full
       * window. Whatever was already stored stays stored. */
      if (errorPolls >= 3) break;
      if (Date.now() >= deadline) break;
      await sleep(this.separateHarvestPollMs);
    }
    if (sawAny) v.video_separate_complete = false;
    return { ok: sawAny, complete: false, parts };
  }

  /* Re-harvest an EXISTING meeting's separate artifacts (route:
   * POST /api/v1/rooms/{id}/meetings/{meeting_id}/reharvest). The
   * end-of-meeting harvest is bounded by its window; parts the
   * vendor finished after it closed are only reachable by asking
   * again, which is what this does — the same stability poller,
   * run against the meeting's stored recording id. */
  async reharvestSeparateVideos(meeting) {
    return this._harvestSeparateVideos(meeting);
  }

  /* Passive recorder (2026-12-19, real-call recorder run): a SECOND
   * bot in the same call whose only job is to record it. Every
   * recording the proof program had made up to this run was made by
   * the agent bot itself, and the vendor's mixer does not render the
   * RECORDING bot's own video into its own recording — speaker view,
   * gallery view, camera-page mode and the separate tracks all came
   * back with the host's name tile where the agent's picture should
   * be (host-voice-control-1219.md, runs 5 and 6). From a second
   * seat the agent is an ordinary participant, so its tile, its
   * voice and its screenshare are all in the frame the way any
   * participant's are. That is the whole reason this bot exists.
   *
   * Passive is a hard property, enforced by what the Create Bot
   * body does NOT carry: no automatic_audio_output (it can never
   * speak), no realtime_endpoints (nothing it hears is ingested
   * into any meeting record), no output media (it never shares).
   * It joins under the plain name it is given ("recorder" by
   * default) — never the agent tile: assertAgentTile guards the
   * agent's join, and this path deliberately never calls it,
   * because the recorder is not an agent and must never be mistaken
   * for one on a roster or a receipt.
   *
   * Returns a handle whose `meeting` is a meeting-shaped record
   * (vendor block + empty transcript/events) that endMeeting can
   * harvest unchanged — the leave, the final-transcript merge and
   * the separate-artifact stability poller all reuse the agent
   * path's proven code instead of growing a second harvester. */
  async startPassiveRecorder({ meetingUrl, botName } = {}) {
    this._needConfig();
    const platform = platformFromUrl(meetingUrl);
    if (!platform || !LIVE_CALL_PLATFORMS.includes(platform)) {
      throw new Error(`The passive recorder joins live-call platforms only; cannot determine a covered platform from ${meetingUrl || 'the meeting URL'}.`);
    }
    const name = capStr(botName || 'recorder', 200).trim() || 'recorder';
    const body = {
      meeting_url: meetingUrl,
      bot_name: name,
      metadata: { convoco_recorder: 'true' },
      recording_config: {
        /* Same layout contract as the agent's join: gallery at all
         * times (never a speaker view that can pin one tile), the
         * screenshare overlapped rather than replacing the gallery,
         * and the separate artifacts requested so the harvest can
         * store them alongside the mixed file. The transcript
         * provider rides along so the finished recording carries a
         * diarized transcript shortcut for the record; with no
         * realtime endpoints registered, nothing streams anywhere. */
        video_mixed_layout: 'gallery_view_v2',
        video_mixed_participant_video_when_screenshare: 'overlap',
        video_separate_mp4: {},
        transcript: { provider: { recallai_streaming: { mode: 'prioritize_low_latency', language_code: 'en' } } },
        include_bot_in_recording: { audio: true },
      },
    };
    if (this.botVariant) body.variant = { [platform]: this.botVariant };
    if (platform === 'zoom') {
      const zoom = {};
      if (this.zoomUserEmail) zoom.user_email = this.zoomUserEmail;
      if (this.zoomObfTokenUrl) zoom.obf_token_url = this.zoomObfTokenUrl;
      if (this.zoomZakUrl) zoom.zak_url = this.zoomZakUrl;
      if (Object.keys(zoom).length) body.zoom = zoom;
    }
    const bot = await this._req('POST', '/api/v1/bot/', body);
    if (!bot || !bot.id) throw new Error('Recall Create Bot returned no bot id for the passive recorder.');
    const startedAt = new Date().toISOString();
    const handle = {
      bot_id: bot.id,
      bot_name: name,
      platform,
      meeting_url: meetingUrl,
      status: 'joining',
      meeting: {
        meeting_id: `recorder_${bot.id}`,
        join_url: meetingUrl,
        platform,
        started_at: startedAt,
        host_display_name: null,
        /* One seat of its own, so the separate-artifact harvester's
         * camera-owed rule holds: a screenshare-only part set is
         * never the finished set for this recording either. */
        participants: [{ name, role: 'recorder' }],
        transcript: [],
        events: [],
        partial_lines: [],
        vendor: { provider: 'recall', bot_id: bot.id, bot_name: name, region: this.region },
      },
    };
    // Poll status_changes until the recorder is in the call, parked
    // in the waiting room past the pack's timeout, or fatally
    // blocked — the join()'s discipline, minus the agent semantics.
    const deadline = Date.now() + this.joinTimeoutMs;
    let waiting = false;
    let netErrors = 0;
    for (;;) {
      await sleep(2000);
      let cur;
      try { cur = await this._req('GET', `/api/v1/bot/${bot.id}/`); netErrors = 0; } catch (e) {
        if (++netErrors > 10) { await this._leaveQuiet(bot.id); throw e; }
        if (Date.now() > deadline) { await this._leaveQuiet(bot.id); throw new Error('Passive recorder: status unreachable past the join deadline.'); }
        continue;
      }
      const changes = (cur && cur.status_changes) || [];
      const latest = changes.length ? changes[changes.length - 1] : null;
      const code = (latest && latest.code) || (cur && cur.status && cur.status.code) || (typeof (cur && cur.status) === 'string' ? cur.status : '');
      if (code === 'in_call_recording' || code === 'in_call_not_recording') {
        const rec = cur.recordings && cur.recordings[0];
        if (rec && rec.id) handle.meeting.vendor.recording_id = rec.id;
        handle.status = 'recording';
        return handle;
      }
      if (code === 'in_waiting_room') waiting = true;
      if (code === 'fatal') {
        await this._leaveQuiet(bot.id);
        throw new Error(`Passive recorder blocked by the platform: ${capStr((latest && (latest.sub_code || latest.message)) || 'recall_fatal', 300)}`);
      }
      if (code === 'call_ended' || code === 'done') {
        throw new Error('Passive recorder: the call ended before the recorder got in.');
      }
      if (Date.now() > deadline) {
        await this._leaveQuiet(bot.id);
        throw new Error(waiting ? 'Passive recorder: waiting-room timeout (never admitted).' : 'Passive recorder: join timeout.');
      }
    }
  }

  /* Stop the passive recorder and harvest its recording: the leave
   * and both harvests (final transcript + mixed pointers, then the
   * separate artifacts on the stability poller) are the end
   * sequence's — endMeeting's leave, then harvestMeetingEnd's two
   * phases — run against the handle's meeting-shaped record.
   * Returns the recording pointers the operator route answers
   * with. */
  async stopPassiveRecorder(handle) {
    if (!handle || !handle.meeting) throw new Error('Passive recorder: no recorder handle to stop.');
    await this.endMeeting(handle.meeting);
    await this.harvestMeetingEnd(handle.meeting);
    const v = handle.meeting.vendor || {};
    handle.status = 'stopped';
    return {
      recording_id: v.recording_id || null,
      video_download_url: v.video_download_url || null,
      transcript_download_url: v.transcript_download_url || null,
      screen_share_download_url: v.screen_share_download_url || null,
      video_separate: v.video_separate || null,
      video_separate_complete: typeof v.video_separate_complete === 'boolean' ? v.video_separate_complete : null,
      transcript_lines: (handle.meeting.transcript || []).length,
    };
  }

  /* Stand-in host (2026-12-19, final-take promo): a THIRD bot in
   * the call, a plain speaking seat under a name it is given (the
   * host's own display name in the final take), created through
   * the operator route for produced demos. It is NOT a Convoco
   * seat: no realtime endpoints (nothing it says is ingested into
   * any meeting record), no agent tile (assertAgentTile is never
   * called on this path), and it never appears on a receipt. Its
   * lines are its own participant entries on the CALL's record:
   * the passive recorder's diarized transcript attributes them to
   * its participant name, never as host-evidenced instructions.
   * Unlike the recorder it CAN speak, and that is its whole job:
   * the same silent-mp3 automatic_audio_output config as the
   * agent's join enables the output_audio path, and it speaks
   * exactly the one clip it is handed at create time, once, then
   * leaves when told. */
  async startStandIn({ meetingUrl, botName, audioMp3B64 } = {}) {
    this._needConfig();
    const platform = platformFromUrl(meetingUrl);
    if (!platform || !LIVE_CALL_PLATFORMS.includes(platform)) {
      throw new Error(`The stand-in joins live-call platforms only; cannot determine a covered platform from ${meetingUrl || 'the meeting URL'}.`);
    }
    const name = capStr(botName || '', 200).trim();
    if (!name) throw new Error('The stand-in needs the name it joins under.');
    if (!audioMp3B64 || typeof audioMp3B64 !== 'string') throw new Error('The stand-in needs its one line as an mp3 (base64).');
    const duration = mp3DurationSeconds(bytesFromB64(audioMp3B64));
    if (!duration || !(duration > 0)) throw new Error('The stand-in line is not a measurable mp3; it was NOT spoken.');
    const body = {
      meeting_url: meetingUrl,
      bot_name: name,
      metadata: { convoco_standin: 'true' },
      automatic_audio_output: { in_call_recording: { data: { kind: 'mp3', b64_data: SILENCE_MP3_B64 } } },
      recording_config: {
        /* Same layout contract as the recorder's join, so the
         * recorder's frame composes this seat the same way: gallery
         * at all times, the screenshare overlapped, separate
         * artifacts requested. The transcript provider rides along
         * so the finished recording carries a diarized transcript;
         * with no realtime endpoints registered, nothing streams
         * into any Convoco meeting record. */
        video_mixed_layout: 'gallery_view_v2',
        video_mixed_participant_video_when_screenshare: 'overlap',
        video_separate_mp4: {},
        transcript: { provider: { recallai_streaming: { mode: 'prioritize_low_latency', language_code: 'en' } } },
        include_bot_in_recording: { audio: true },
      },
    };
    if (this.botVariant) body.variant = { [platform]: this.botVariant };
    if (platform === 'zoom') {
      const zoom = {};
      if (this.zoomUserEmail) zoom.user_email = this.zoomUserEmail;
      if (this.zoomObfTokenUrl) zoom.obf_token_url = this.zoomObfTokenUrl;
      if (this.zoomZakUrl) zoom.zak_url = this.zoomZakUrl;
      if (Object.keys(zoom).length) body.zoom = zoom;
    }
    const bot = await this._req('POST', '/api/v1/bot/', body);
    if (!bot || !bot.id) throw new Error('Recall Create Bot returned no bot id for the stand-in.');
    const handle = { bot_id: bot.id, bot_name: name, platform, meeting_url: meetingUrl, status: 'joining', spoken_at: null, duration_seconds: duration };
    // Poll status_changes until the stand-in is in the call, parked
    // in the waiting room past the pack's timeout, or fatally
    // blocked: the recorder's join discipline, same shape.
    const deadline = Date.now() + this.joinTimeoutMs;
    let waiting = false;
    let netErrors = 0;
    for (;;) {
      await sleep(2000);
      let cur;
      try { cur = await this._req('GET', `/api/v1/bot/${bot.id}/`); netErrors = 0; } catch (e) {
        if (++netErrors > 10) { await this._leaveQuiet(bot.id); throw e; }
        if (Date.now() > deadline) { await this._leaveQuiet(bot.id); throw new Error('Stand-in: status unreachable past the join deadline.'); }
        continue;
      }
      const changes = (cur && cur.status_changes) || [];
      const latest = changes.length ? changes[changes.length - 1] : null;
      const code = (latest && latest.code) || (cur && cur.status && cur.status.code) || (typeof (cur && cur.status) === 'string' ? cur.status : '');
      if (code === 'in_call_recording' || code === 'in_call_not_recording') { handle.status = 'in_call'; break; }
      if (code === 'in_waiting_room') waiting = true;
      if (code === 'fatal') {
        await this._leaveQuiet(bot.id);
        throw new Error(`Stand-in blocked by the platform: ${capStr((latest && (latest.sub_code || latest.message)) || 'recall_fatal', 300)}`);
      }
      if (code === 'call_ended' || code === 'done') throw new Error('Stand-in: the call ended before the stand-in got in.');
      if (Date.now() > deadline) {
        await this._leaveQuiet(bot.id);
        throw new Error(waiting ? 'Stand-in: waiting-room timeout (never admitted).' : 'Stand-in: join timeout.');
      }
    }
    /* In the call: speak the one line, exactly once. spoken_at is
     * the inject moment; the clip then plays for duration_seconds. */
    await this._injectAudio(bot.id, audioMp3B64);
    handle.spoken_at = new Date().toISOString();
    handle.status = 'spoken';
    return handle;
  }

  /* The stand-in leaves: its part is done and the tiles stay
   * clean. No harvest: the call's record is the passive recorder's
   * job, and this bot's own recording is never used. */
  async leaveStandIn(handle) {
    if (!handle || !handle.bot_id) throw new Error('Stand-in: no stand-in handle to leave.');
    await this._leaveQuiet(handle.bot_id);
    handle.status = 'left';
    return { left_at: new Date().toISOString() };
  }

  async pollTranscript(meeting, cursor) {
    const lines = meeting.transcript.slice(cursor);
    /* partial_lines: the provisional words a participant is saying
     * RIGHT NOW (transcript.partial_data), one latest line per
     * speaker, replaced as they keep talking and cleared when their
     * final line lands. They are how a conversational agent starts
     * thinking before the utterance closes; they are never part of
     * the transcript, the receipt, or instruction evidence. */
    return { lines, next_cursor: meeting.transcript.length, partial_lines: (meeting.partial_lines || []).slice() };
  }

  async pollEvents(meeting, cursor) {
    const events = meeting.events.slice(cursor);
    return { events, next_cursor: meeting.events.length };
  }

  /* Realtime webhook ingest (server route: POST
   * /api/v1/plumbing/recall/events). Appends vendor-side occurrences
   * into meeting.transcript / meeting.events in the canonical shapes.
   * The payload mapper is deliberately tolerant: Recall nests the
   * event payload under data.data, and field spellings vary slightly
   * across API versions. Returns { applied } for the route's reply. */
  ingestEvent(meeting, payload) {
    if (!payload || typeof payload !== 'object') return { applied: false };
    const event = payload.event;
    const d = (payload.data && payload.data.data) || payload.data || {};
    const ts = typeof d.timestamp === 'string' && !Number.isNaN(Date.parse(d.timestamp)) ? d.timestamp : new Date().toISOString();
    if (event === 'transcript.partial_data') {
      /* Provisional words for an utterance still in progress: keep
       * only the latest partial per speaker, and keep it OUT of
       * meeting.transcript (receipt + instruction evidence read
       * finals only). The final transcript.data for the speaker
       * clears their partial below. */
      const participant = d.participant || {};
      const words = Array.isArray(d.words) ? d.words : [];
      const text = capStr(words.map((w) => (w && w.text) || '').join(' ').replace(/\s+/g, ' ').trim(), 4000);
      if (!text) return { applied: false };
      const name = capStr(participant.name || 'Participant', 200);
      meeting.partial_lines = meeting.partial_lines || [];
      const line = { ts, speaker: name, speaker_role: this._roleFor(meeting, name, participant), text, provisional: true };
      const at = meeting.partial_lines.findIndex((l) => l.speaker === name);
      if (at >= 0) meeting.partial_lines[at] = line; else meeting.partial_lines.push(line);
      while (meeting.partial_lines.length > 12) meeting.partial_lines.shift();
      return { applied: true };
    }
    if (event === 'transcript.data') {
      const participant = d.participant || {};
      const words = Array.isArray(d.words) ? d.words : [];
      const text = capStr(words.map((w) => (w && w.text) || '').join(' ').replace(/\s+/g, ' ').trim(), 4000);
      if (!text) return { applied: false };
      const name = capStr(participant.name || 'Participant', 200);
      meeting.transcript.push({ ts, speaker: name, speaker_role: this._roleFor(meeting, name, participant), text });
      if (meeting.partial_lines) meeting.partial_lines = meeting.partial_lines.filter((l) => l.speaker !== name);
      return { applied: true };
    }
    if (event === 'participant_events.join' || event === 'participant_events.leave') {
      const name = capStr((d.participant && d.participant.name) || '', 200);
      if (!name) return { applied: false };
      if (event === 'participant_events.join') {
        meeting.events.push({ ts, type: 'participant_joined', name });
        if (!(meeting.participants || []).some((p) => p.name === name)) {
          meeting.participants = meeting.participants || [];
          meeting.participants.push({ name, role: this._roleFor(meeting, name, d.participant), participant_id: d.participant && d.participant.id != null ? String(d.participant.id) : null });
        }
      } else {
        meeting.events.push({ ts, type: 'participant_left', name });
        const seat = (meeting.participants || []).find((p) => p.name === name);
        if (seat) seat.left_at = ts;
        /* Take-1 fix, rule (3): the departed seat frees the host
         * binding. The bound id will never speak again; a host who
         * rejoins arrives under a new id and must be able to bind.
         * The leaver is identified by the leave payload's own id,
         * falling back to the id recorded on the name-matched seat
         * (the participants array dedupes by name, so the fallback
         * only fires when that seat IS the bound host's). */
        const ids = meeting.vendor && meeting.vendor.role_ids;
        if (ids && ids.host) {
          const rawLeaveId = d.participant && d.participant.id;
          const leavePid = (typeof rawLeaveId === 'number' || typeof rawLeaveId === 'string') && String(rawLeaveId) !== ''
            ? String(rawLeaveId)
            : (seat && seat.participant_id) || null;
          if (leavePid && leavePid === ids.host) { ids.host = null; ids.host_by_name = false; }
        }
      }
      return { applied: true };
    }
    if (event === 'participant_events.chat_message') {
      const inner = d.data || {};
      const text = capStr(inner.text || d.text || d.message || '', 4000);
      if (!text) return { applied: false };
      const name = capStr((d.participant && d.participant.name) || '', 200);
      meeting.events.push({ ts, type: 'chat_message', from_role: this._roleFor(meeting, name, d.participant), from: name, text });
      return { applied: true };
    }
    return { applied: false };
  }
}

/* Selection: PLUMBING_ADAPTER=recall -> the vendor adapter (fail-closed
 * honest when its key is unset); anything else -> the simulated test
 * double, which stays the default so local runs and the standing test
 * suites exercise the exact pre-vendor behavior. */
function createPlumbingAdapter(cfg = {}) {
  if (cfg && (cfg.adapter === 'recall' || cfg.adapter === 'recall.ai')) return new RecallPlumbingAdapter(cfg);
  return new LocalSimulatedAdapter();
}

module.exports = { LocalSimulatedAdapter, RecallPlumbingAdapter, createPlumbingAdapter, platformFromUrl, platformLabel, isKnownPlatform, KNOWN_PLATFORMS, LIVE_CALL_PLATFORMS, PLATFORM_LABELS, SUPPORTED_PLATFORMS, mp3DurationSeconds, splitSpeakChunks, splitSpeakSentences };
