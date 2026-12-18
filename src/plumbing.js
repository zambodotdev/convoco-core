'use strict';
/**
 * MEETING-PLUMBING VENDOR SEAM — launch pack §2.3 / §8.
 *
 * Everything that touches a real Zoom / Google Meet / Teams call goes
 * through this adapter interface and nothing else in the service does.
 * Day one, the plumbing is rentable rails (AgentCall / Recall.ai class —
 * pack §2.3); NO vendor account exists yet, so the only implementation
 * shipped here is LocalSimulatedAdapter, which simulates the call
 * in-process so the agent surface, self-test, guardrails, and receipt
 * generator are real and testable end to end.
 *
 * To go live, implement this same interface against the chosen vendor:
 *   probe(platform)            -> { ok, platform, detail }
 *   join(meeting, displayName) -> { status: 'joined'|'waiting_room'|'blocked', reason? }
 *   speak(meeting, text)       -> { spoken_at, duration_seconds }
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

const SUPPORTED_PLATFORMS = ['zoom', 'google_meet', 'microsoft_teams'];

function platformFromUrl(url) {
  if (!url) return null;
  const u = String(url).toLowerCase();
  if (u.includes('zoom.us') || u.includes('zoom.com')) return 'zoom';
  if (u.includes('meet.google.com')) return 'google_meet';
  if (u.includes('teams.microsoft.com') || u.includes('teams.live.com')) return 'microsoft_teams';
  return null;
}

function platformLabel(p) {
  return { zoom: 'Zoom', google_meet: 'Google Meet', microsoft_teams: 'Microsoft Teams' }[p] || p;
}

class LocalSimulatedAdapter {
  constructor() { this.name = 'local-simulated'; }

  async probe(platform) {
    if (SUPPORTED_PLATFORMS.includes(platform)) {
      return { ok: true, platform, detail: `Simulated plumbing probe OK for ${platformLabel(platform)} (no live meeting joined).` };
    }
    return { ok: false, platform, detail: `Platform not supported: ${platform}` };
  }

  async join(meeting, displayName) {
    // Simulated call: the host is present; expected guests are "in the call"
    // once admitted via admit_guest. No waiting room / block in the local sim.
    meeting.participants = [
      { name: meeting.host_display_name, role: 'host' },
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
    meeting.transcript.push({ ts: spoken_at, speaker: meeting.cohost_label || meeting.agent_label, speaker_role: 'agent', text });
    // Rough speaking duration: ~2.5 words per second.
    const duration = Math.max(1, Math.round(String(text).split(/\s+/).length / 2.5));
    return { spoken_at, duration_seconds: duration };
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
    return { lines, next_cursor: meeting.transcript.length };
  }

  async pollEvents(meeting, cursor) {
    const events = meeting.events.slice(cursor);
    return { events, next_cursor: meeting.events.length };
  }
}

module.exports = { LocalSimulatedAdapter, platformFromUrl, platformLabel, SUPPORTED_PLATFORMS };
