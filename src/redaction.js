import { encryptText, decryptText, newId } from './crypto.js';

/**
 * Built-in sensitive entity detectors inspired by Microsoft Presidio / pii-protect.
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
    regex: /\b(?:salary|salaries|compensation|bonus|payroll)\b[^.;\n]{0,40}\$?\d[\d,.]*k?\b|\b\$\d{2,3}(?:,\d{3})+\b/gi,
  },
  {
    type: 'STAFF_ACTION',
    sensitivityLevel: 1,
    mask: '[REDACTED]',
    regex: /\b(?:cut|lay\s*off|terminate|fire)\s+\d+\s+(?:staff|employees|people|headcount)\b/gi,
  },
  {
    type: 'CONTRACT_AMOUNT',
    sensitivityLevel: 2,
    mask: '[REDACTED]',
    regex: /\b(?:budget|contract|settlement|deal|retainer)\s+(?:is|of|worth|at)?\s*\$?\d[\d,.]*(?:k|m|b|million|billion)?\b/gi,
  },
  {
    type: 'LEGAL_ISSUE',
    sensitivityLevel: 1,
    mask: '[REDACTED - CONFIDENTIAL]',
    regex: /\b(?:lawsuit|litigation|subpoena|nda breach|legal dispute|regulatory investigation)\b[^.;\n]{0,40}/gi,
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
    regex: /\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b/g,
  },
];

/**
 * Detect sensitive spans in a single string.
 * Returns non-overlapping matches sorted from start to end.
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

  candidates.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));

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

/**
 * Create a redaction record with AES-256-GCM encrypted original_text.
 */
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
 * Scan structured minutes object fields and return auto-detected redaction records.
 */
export function scanMinutesForRedactions({ minuteId, content, createdBy = null }) {
  const redactions = [];
  const seen = new Set();

  const scanString = (text, fieldPath) => {
    const hits = detectSensitiveEntities(text);
    for (const hit of hits) {
      const key = `${fieldPath}::${hit.originalText}`;
      if (seen.has(key)) continue;
      seen.add(key);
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
        for (const [key, value] of Object.entries(item)) {
          if (typeof value === 'string') {
            scanString(value, `${prefix}[${index}].${key}`);
          }
        }
      }
    });
  };

  if (typeof content.summary === 'string') scanString(content.summary, 'summary');
  scanArray(content.agenda_items, 'agenda_items');
  scanArray(content.discussions, 'discussions');
  scanArray(content.decisions, 'decisions');
  scanArray(content.action_items, 'action_items');

  return redactions;
}

/**
 * Apply redactions to a single string based on viewer permissions.
 * `allowedIds` is a Set of redaction IDs the viewer can see unredacted.
 * Returns { text, applied: [...] } so the UI can show inline disclosure buttons.
 */
export function applyRedactionsToText(text, fieldRedactions, allowedIds) {
  let output = String(text || '');
  const applied = [];

  for (const r of fieldRedactions) {
    const original = revealRedaction(r);
    if (!original || !output.includes(original)) continue;

    if (allowedIds.has(r.id)) {
      applied.push({
        id: r.id,
        entity_type: r.entity_type,
        sensitivity_level: r.sensitivity_level,
        redacted: false,
        masked_text: r.masked_text,
      });
    } else {
      output = output.split(original).join(r.masked_text);
      applied.push({
        id: r.id,
        entity_type: r.entity_type,
        sensitivity_level: r.sensitivity_level,
        redacted: true,
        masked_text: r.masked_text,
      });
    }
  }

  return { text: output, applied };
}
