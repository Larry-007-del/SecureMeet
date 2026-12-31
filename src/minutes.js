import { newId } from './crypto.js';

const DECISION_KEYWORDS = /\b(decided|agreed|approved|resolved|will proceed|confirmed|finalized|we will)\b/i;
const ACTION_KEYWORDS = /\b(action item|todo|follow up|will send|will prepare|will review|deadline|by friday|by monday|by \d{4}-\d{2}-\d{2}|assigned to|owner:)\b/i;
const STRING_ARRAY_FIELDS = ['attendees', 'apologies', 'agenda_items', 'discussions', 'decisions'];

function extractOwner(sentence, defaultSpeaker) {
  const ownerMatch = sentence.match(/\b([A-Z][a-z]+)\s+(?:will|to|should)\b/);
  if (ownerMatch && !['We', 'They', 'This', 'That', 'Today', 'Finance', 'Operations'].includes(ownerMatch[1])) {
    return ownerMatch[1];
  }
  return defaultSpeaker || 'TBD';
}

function extractDeadline(sentence) {
  const isoMatch = sentence.match(/\b(\d{4}-\d{2}-\d{2})\b/);
  if (isoMatch) return isoMatch[1];
  const byMatch = sentence.match(
    /\bby\s+(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|January|February|March|April|May|June|July|August|September|October|November|December|[A-Z][a-z]+\s+\d{1,2})\b/i
  );
  if (byMatch) return byMatch[1];
  return 'TBD';
}

export function asTextItem(item) {
  if (item && typeof item === 'object' && typeof item.text === 'string') {
    return { id: item.id || null, text: item.text };
  }
  return { id: null, text: String(item ?? '') };
}

function buildIdQueues(previousItems, keyFn) {
  const queues = new Map();
  for (const item of previousItems || []) {
    if (!item || typeof item !== 'object' || !item.id) continue;
    const key = keyFn(item);
    if (!queues.has(key)) queues.set(key, []);
    queues.get(key).push(item.id);
  }
  return queues;
}

function takeReusableId(queues, key) {
  const q = queues.get(key);
  return q && q.length > 0 ? q.shift() : newId();
}

/**
 * Normalize structured minutes content so every array item has a stable UUID.
 * Plain-string updates reuse existing UUIDs when text matches, preventing
 * redaction drift on insert, delete, or reorder.
 */
export function normalizeMinutesContent(rawContent = {}, previousContent = null) {
  const normalized = {
    title: String(rawContent.title ?? ''),
    date: rawContent.date ?? null,
    venue: String(rawContent.venue ?? ''),
    summary: String(rawContent.summary ?? ''),
    next_meeting_date: rawContent.next_meeting_date ?? null,
  };

  for (const field of STRING_ARRAY_FIELDS) {
    const incoming = Array.isArray(rawContent[field]) ? rawContent[field] : [];
    const prevItems = Array.isArray(previousContent?.[field]) ? previousContent[field] : [];
    const queues = buildIdQueues(prevItems, (item) => String(item.text ?? ''));
    const usedIds = new Set();

    normalized[field] = incoming.map((entry) => {
      if (entry && typeof entry === 'object' && typeof entry.text === 'string') {
        const id = entry.id && !usedIds.has(entry.id) ? String(entry.id) : takeReusableId(queues, entry.text);
        usedIds.add(id);
        return { id, text: entry.text };
      }
      const text = String(entry ?? '');
      let id = takeReusableId(queues, text);
      while (usedIds.has(id)) id = newId();
      usedIds.add(id);
      return { id, text };
    });
  }

  const incomingActions = Array.isArray(rawContent.action_items) ? rawContent.action_items : [];
  const prevActions = Array.isArray(previousContent?.action_items) ? previousContent[fieldOrAction('action_items')] : [];
  const actionKey = (a) => `${a.task ?? ''}||${a.owner ?? ''}||${a.deadline ?? ''}`;
  const actionQueues = buildIdQueues(prevActions, actionKey);
  const usedActionIds = new Set();

  normalized.action_items = incomingActions.map((entry) => {
    const item = {
      task: String(entry?.task ?? ''),
      owner: String(entry?.owner ?? 'TBD'),
      deadline: String(entry?.deadline ?? 'TBD'),
    };
    if (entry?.id && !usedActionIds.has(entry.id)) {
      usedActionIds.add(String(entry.id));
      return { id: String(entry.id), ...item };
    }
    let id = takeReusableId(actionQueues, actionKey(item));
    while (usedActionIds.has(id)) id = newId();
    usedActionIds.add(id);
    return { id, ...item };
  });

  return normalized;
}

function fieldOrAction(k) {
  return k;
}

/**
 * Strip internal item UUIDs to produce plain strings/objects for diffs or legacy views.
 */
export function toPlainMinutesContent(content = {}) {
  const plain = {
    title: content.title ?? '',
    date: content.date ?? null,
    venue: content.venue ?? '',
    summary: content.summary ?? '',
    next_meeting_date: content.next_meeting_date ?? null,
  };
  for (const field of STRING_ARRAY_FIELDS) {
    plain[field] = (content[field] || []).map((entry) => asTextItem(entry).text);
  }
  plain.action_items = (content.action_items || []).map((a) => ({
    task: String(a?.task ?? ''),
    owner: String(a?.owner ?? 'TBD'),
    deadline: String(a?.deadline ?? 'TBD'),
  }));
  return plain;
}

export function generateMinutesFromTranscript({ meeting, transcriptLines = [], overrides = {}, previousContent = null }) {
  const discussions = [];
  const decisions = [];
  const actionItems = [];
  const agendaItems = new Set(
    Array.isArray(overrides.agenda_items)
      ? overrides.agenda_items.map((a) => asTextItem(a).text)
      : []
  );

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

  return normalizeMinutesContent({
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
  }, previousContent);
}

/**
 * Compute structural and item-level diff between two minutes objects.
 */
export function diffMinutes(previousContent, nextContent) {
  const prevPlain = toPlainMinutesContent(previousContent || {});
  const nextPlain = toPlainMinutesContent(nextContent || {});
  const changedFields = [];
  const itemChanges = {};
  const keys = new Set([...Object.keys(prevPlain), ...Object.keys(nextPlain)]);

  for (const key of keys) {
    const prevVal = prevPlain[key];
    const nextVal = nextPlain[key];
    if (JSON.stringify(prevVal) !== JSON.stringify(nextVal)) {
      changedFields.push(key);
      if (Array.isArray(prevVal) && Array.isArray(nextVal)) {
        const prevCounts = new Map();
        const nextCounts = new Map();
        for (const item of prevVal) {
          const k = JSON.stringify(item);
          prevCounts.set(k, (prevCounts.get(k) || 0) + 1);
        }
        for (const item of nextVal) {
          const k = JSON.stringify(item);
          nextCounts.set(k, (nextCounts.get(k) || 0) + 1);
        }
        let added = 0;
        let removed = 0;
        for (const [k, c] of nextCounts) {
          if (c > (prevCounts.get(k) || 0)) added += c - (prevCounts.get(k) || 0);
        }
        for (const [k, c] of prevCounts) {
          if (c > (nextCounts.get(k) || 0)) removed += c - (nextCounts.get(k) || 0);
        }
        itemChanges[key] = { added, removed };
      }
    }
  }
  return { changedFields, itemChanges };
}
