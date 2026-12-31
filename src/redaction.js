import { encryptText, decryptText, blindIndex, newId } from './crypto.js';

/**
 * Lower sensitivity_level number = higher secrecy:
 *   1 = Admin / CEO / Board only
 *   2 = Manager / HOD and above
 *   3 = Staff / Member and above (hidden from Guest / Intern)
 */
const ENTITY_PATTERNS = [
  {
    type: 'PASSWORD',
    sensitivityLevel: 1,
    mask: '[REDACTED - CONFIDENTIAL]',
    regex: /\b(?:password|passcode|secret\s+key|api\s+key)\s*(?:is|:|=)\s*\S+/gi,
  },
  {
    type: 'SALARY',
    sensitivityLevel: 1,
    mask: '[REDACTED - LEVEL 1+]',
    regex:
      /\b(?:salary|salaries|compensation|bonus|payroll)\b[^.;\n]{0,40}?(?:[$£€₵]|\b(?:GHS|USD|EUR|GBP)\s*)\d[\d,.]*(?:k|m|b)?\b|\b(?:salary|salaries|compensation|bonus|payroll)\b[^.;\n]{0,40}?\b\d[\d,.]*(?:k|m|b)?\b|\b(?:[$£€₵]|\b(?:GHS|USD|EUR|GBP)\s*)\d[\d,.]*(?:k|m|b)?\s+(?:salary|compensation|bonus|payroll)\b/gi,
  },
  {
    type: 'STAFF_ACTION',
    sensitivityLevel: 1,
    mask: '[REDACTED]',
    regex:
      /\b(?:cut|lay\s*off|laying\s+off|terminate|fire|let\s+go)\s+\d+\s+(?:staff|employees|people|engineers|workers|headcount)\b|\breduce\s+headcount(?:\s+by\s+\d+)?\b|\bredundancies\b/gi,
  },
  {
    type: 'CONTRACT_AMOUNT',
    sensitivityLevel: 1, // Financial secrets hidden from Managers too per README hierarchy
    mask: '[REDACTED]',
    regex:
      /\b(?:budget|contract|settlement|deal|retainer)\s*(?::|=|\b(?:is|of|worth|at)\b)?\s*(?:[$£€₵]|\b(?:GHS|USD|EUR|GBP)\s*)?\d[\d,.]*(?:k|m|b|million|billion)?\b/gi,
  },
  {
    type: 'LEGAL_ISSUE',
    sensitivityLevel: 1,
    mask: '[REDACTED - CONFIDENTIAL]',
    regex:
      /\b(?:lawsuit|litigation|subpoena|nda breach|legal dispute|regulatory investigation)\b[^.;\n]{0,240}/gi,
  },
  {
    type: 'EMAIL',
    sensitivityLevel: 3,
    mask: '[HIDDEN - LEVEL 3+]',
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
  },
  {
    type: 'PHONE',
    sensitivityLevel: 3,
    mask: '[HIDDEN - LEVEL 3+]',
    regex:
      /\+\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b|\b\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g,
  },
];

export function redactionFingerprint(fieldPath, originalText) {
  return blindIndex(`${fieldPath}::${originalText}`);
}

/**
 * Detect sensitive spans in a single string.
 * Returns non-overlapping matches sorted start -> end (most restrictive wins ties).
 */
export function detectSensitiveEntities(text) {
  const input = String(text || '');
  const candidates = [];

  for (const rule of ENTITY_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(input)) !== null) {
      candidates.push({
        start: match.index,
        end: match.index + match[0].length,
        originalText: match[0],
        entityType: rule.type,
        sensitivityLevel: rule.sensitivityLevel,
        maskedText: rule.mask,
      });
    }
  }

  candidates.sort(
    (a, b) =>
      a.start - b.start ||
      a.sensitivityLevel - b.sensitivityLevel ||
      (b.end - b.start) - (a.end - a.start)
  );

  const nonOverlapping = [];
  let cursor = 0;
  for (const item of candidates) {
    if (item.start >= cursor) {
      nonOverlapping.push(item);
      cursor = item.end;
    }
  }
  return nonOverlapping;
}

export function createRedactionRecord({
  minuteId,
  entityType,
  originalText,
  maskedText,
  fieldPath,
  sensitivityLevel = 1,
  source = 'auto',
  createdBy = null,
}) {
  return {
    id: newId(),
    minute_id: minuteId,
    entity_type: entityType,
    original_text_enc: encryptText(originalText),
    original_text_hmac: redactionFingerprint(fieldPath, originalText),
    masked_text: maskedText || '[REDACTED - CONFIDENTIAL]',
    field_path: fieldPath,
    sensitivity_level: Number(sensitivityLevel),
    source,
    created_by: createdBy,
    created_at: new Date().toISOString(),
  };
}

export function revealRedaction(redactionRecord) {
  return decryptText(redactionRecord.original_text_enc);
}

/**
 * Scan structured minutes fields consistently using stable item UUID anchors
 * (<field>:<uuid> and action_items:<uuid>.<subkey>) when items carry ids.
 */
export function scanMinutesForRedactions({ minuteId, content, createdBy = null }) {
  const redactions = [];
  const seen = new Set();

  const scanString = (text, fieldPath) => {
    const hits = detectSensitiveEntities(text);
    for (const hit of hits) {
      const fp = redactionFingerprint(fieldPath, hit.originalText);
      if (seen.has(fp)) continue;
      seen.add(fp);
      redactions.push(
        createRedactionRecord({
          minuteId,
          entityType: hit.entityType,
          originalText: hit.originalText,
          maskedText: hit.maskedText,
          fieldPath,
          sensitivityLevel: hit.sensitivityLevel,
          source: 'auto',
          createdBy,
        })
      );
    }
  };

  const scanArray = (items, prefix) => {
    if (!Array.isArray(items)) return;
    items.forEach((item, index) => {
      if (typeof item === 'string') {
        scanString(item, `${prefix}[${index}]`);
      } else if (item && typeof item === 'object') {
        const anchor = item.id ? `${prefix}:${item.id}` : `${prefix}[${index}]`;
        if (typeof item.text === 'string' && Object.keys(item).every((k) => k === 'id' || k === 'text')) {
          scanString(item.text, anchor);
          return;
        }
        for (const [key, value] of Object.entries(item)) {
          if (key === 'id') continue;
          if (typeof value === 'string') {
            scanString(value, `${anchor}.${key}`);
          }
        }
      }
    });
  };

  if (typeof content.title === 'string') scanString(content.title, 'title');
  if (typeof content.venue === 'string') scanString(content.venue, 'venue');
  scanArray(content.attendees, 'attendees');
  scanArray(content.apologies, 'apologies');
  if (typeof content.summary === 'string') scanString(content.summary, 'summary');
  scanArray(content.agenda_items, 'agenda_items');
  scanArray(content.discussions, 'discussions');
  scanArray(content.decisions, 'decisions');
  scanArray(content.action_items, 'action_items');

  return redactions;
}

/**
 * Apply redactions using span merging where denied spans always win over
 * overlapping allowed spans and lower sensitivity_level numbers win mask labels.
 */
export function applyRedactionsToText(text, fieldRedactions, allowedIds) {
  const input = String(text || '');
  if (!input || fieldRedactions.length === 0) {
    return { text: input, applied: [] };
  }

  const allMatches = [];
  for (const r of fieldRedactions) {
    const original = revealRedaction(r);
    if (!original) continue;
    let idx = input.indexOf(original);
    while (idx !== -1) {
      allMatches.push({
        start: idx,
        end: idx + original.length,
        r,
        denied: !allowedIds.has(r.id),
      });
      idx = input.indexOf(original, idx + 1);
    }
  }

  if (allMatches.length === 0) {
    return { text: input, applied: [] };
  }

  const deniedMatches = allMatches
    .filter((m) => m.denied)
    .sort(
      (a, b) =>
        a.start - b.start ||
        a.r.sensitivity_level - b.r.sensitivity_level ||
        (b.end - b.start) - (a.end - a.start)
    );

  const mergedDenied = [];
  for (const m of deniedMatches) {
    const prev = mergedDenied[mergedDenied.length - 1];
    if (!prev || m.start >= prev.end) {
      mergedDenied.push({
        start: m.start,
        end: m.end,
        mask: m.r.masked_text,
        sensitivityLevel: m.r.sensitivity_level,
      });
    } else {
      prev.end = Math.max(prev.end, m.end);
      if (m.r.sensitivity_level < prev.sensitivityLevel) {
        prev.sensitivityLevel = m.r.sensitivity_level;
        prev.mask = m.r.masked_text;
      }
    }
  }

  let output = '';
  let cursor = 0;
  for (const span of mergedDenied) {
    output += input.slice(cursor, span.start) + span.mask;
    cursor = span.end;
  }
  output += input.slice(cursor);

  const appliedMap = new Map();
  for (const m of allMatches) {
    const overlapsDenied = mergedDenied.some((d) => m.start < d.end && m.end > d.start);
    const isRedacted = m.denied || overlapsDenied;
    const prev = appliedMap.get(m.r.id);
    if (!prev || (isRedacted && !prev.redacted)) {
      appliedMap.set(m.r.id, {
        id: m.r.id,
        entity_type: m.r.entity_type,
        sensitivity_level: m.r.sensitivity_level,
        redacted: isRedacted,
        masked_text: m.r.masked_text,
      });
    }
  }

  return { text: output, applied: Array.from(appliedMap.values()) };
}
