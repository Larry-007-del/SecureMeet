/**
 * Structured minutes generator implementing the exact SecureMeet template:
 * - Meeting Title, Date, Venue, Attendees, Apologies
 * - Agenda Items
 * - Discussions (Summary)
 * - Decisions Made
 * - Action Items: [Task, Owner, Deadline]
 * - Next Meeting Date
 *
 * Uses deterministic extraction by default so the app runs offline with zero API keys.
 * Ready to swap in an LLM provider (OpenAI / Ollama / Gemini) via generateMinutesFromTranscript.
 */

const DECISION_KEYWORDS = /\b(decided|agreed|approved|resolved|will proceed|confirmed|finalized|we will)\b/i;
const ACTION_KEYWORDS = /\b(action item|todo|follow up|will send|will prepare|will review|deadline|by friday|by monday|by \d{4}-\d{2}-\d{2}|assigned to|owner:)\b/i;

function extractOwner(sentence, defaultSpeaker) {
  const ownerMatch = sentence.match(/\b([A-Z][a-z]+)\s+(?:will|to|should)\b/);
  if (ownerMatch) return ownerMatch[1];
  return defaultSpeaker || 'TBD';
}

function extractDeadline(sentence) {
  const isoMatch = sentence.match(/\b(\d{4}-\d{2}-\d{2})\b/);
  if (isoMatch) return isoMatch[1];
  const byMatch = sentence.match(/\bby\s+(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|January|February|March|April|May|June|July|August|September|October|November|December|[A-Z][a-z]+\s+\d{1,2})\b/i);
  if (byMatch) return byMatch[1];
  return 'TBD';
}

export function generateMinutesFromTranscript({ meeting, transcriptLines = [], overrides = {} }) {
  const discussions = [];
  const decisions = [];
  const actionItems = [];
  const agendaItems = new Set(Array.isArray(overrides.agenda_items) ? overrides.agenda_items : []);

  for (const line of transcriptLines) {
    const text = String(line.text || '').trim();
    if (!text) continue;

    discussions.push(`${line.speaker} (${line.start_time}): ${text}`);

    if (DECISION_KEYWORDS.test(text)) {
      decisions.push(text);
    }

    if (ACTION_KEYWORDS.test(text)) {
      actionItems.push({
        task: text,
        owner: extractOwner(text, line.speaker),
        deadline: extractDeadline(text),
      });
    }

    if (agendaItems.size === 0 && text.toLowerCase().includes('agenda')) {
      agendaItems.add(text);
    }
  }

  if (agendaItems.size === 0) {
    agendaItems.add('Opening Remarks & Review');
    agendaItems.add('Key Discussions & Decisions');
    agendaItems.add('Action Items & Next Steps');
  }

  const summary =
    overrides.summary ||
    (discussions.length > 0
      ? `Meeting covered ${discussions.length} transcript segment(s), resulting in ${decisions.length} recorded decision(s) and ${actionItems.length} action item(s).`
      : 'No transcript segments provided yet.');

  return {
    title: meeting.title,
    date: meeting.meeting_date,
    venue: meeting.venue,
    attendees: meeting.attendees || [],
    apologies: meeting.apologies || [],
    agenda_items: Array.from(agendaItems),
    summary,
    discussions: overrides.discussions || discussions,
    decisions: overrides.decisions || decisions,
    action_items: overrides.action_items || actionItems,
    next_meeting_date: meeting.next_meeting || null,
  };
}

/**
 * Compute a lightweight structural diff between two minutes objects
 * for version history inspection.
 */
export function diffMinutes(previousContent, nextContent) {
  const changedFields = [];
  const keys = new Set([
    ...Object.keys(previousContent || {}),
    ...Object.keys(nextContent || {}),
  ]);

  for (const key of keys) {
    const prevVal = JSON.stringify(previousContent?.[key]);
    const nextVal = JSON.stringify(nextContent?.[key]);
    if (prevVal !== nextVal) {
      changedFields.push(key);
    }
  }
  return { changedFields };
}
