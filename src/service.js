import { newId, hashPassword, verifyPassword, signJwt, verifyJwt, sha256Hex } from './crypto.js';
import {
  ROLE_LEVELS,
  getRoleName,
  canViewAudio,
  canViewTranscript,
  canEditMinutes,
  canRedactManually,
  canApproveDisclosure,
  canRollback,
  canSeeOriginalByRole,
} from './roles.js';
import {
  createRedactionRecord,
  scanMinutesForRedactions,
  applyRedactionsToText,
  revealRedaction,
  redactionFingerprint,
} from './redaction.js';
import { generateMinutesFromTranscript, diffMinutes } from './minutes.js';

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const VALID_FIELD_PATH =
  /^(\*|title|venue|summary|(attendees|apologies|agenda_items|discussions|decisions)\[\d+\]|action_items\[\d+\]\.(task|owner|deadline))$/;

function publicUser(user) {
  if (!user) return null;
  const { password_hash, ...rest } = user;
  return rest;
}

function isFieldVisibleToRole(roleLevel, fieldPath) {
  if (fieldPath === '*') return true;
  if (fieldPath.startsWith('discussions[')) return roleLevel <= ROLE_LEVELS.MANAGER;
  if (fieldPath === 'summary' || fieldPath.startsWith('agenda_items[')) {
    return roleLevel <= ROLE_LEVELS.STAFF;
  }
  return true;
}

function fieldPathBelongsToKey(fieldPath, key) {
  return (
    fieldPath === '*' ||
    fieldPath === key ||
    fieldPath.startsWith(`${key}[`) ||
    fieldPath.startsWith(`${key}.`)
  );
}

function readFieldAtPath(content, fieldPath) {
  if (!content) return null;
  if (['title', 'venue', 'summary'].includes(fieldPath)) {
    return typeof content[fieldPath] === 'string' ? content[fieldPath] : null;
  }
  const arrMatch = fieldPath.match(/^(attendees|apologies|agenda_items|discussions|decisions)\[(\d+)\]$/);
  if (arrMatch) {
    const val = content[arrMatch[1]]?.[Number(arrMatch[2])];
    return typeof val === 'string' ? val : null;
  }
  const actionMatch = fieldPath.match(/^action_items\[(\d+)\]\.(task|owner|deadline)$/);
  if (actionMatch) {
    const val = content.action_items?.[Number(actionMatch[1])]?.[actionMatch[2]];
    return typeof val === 'string' ? val : null;
  }
  return null;
}

function computeAuditHash(entry) {
  return sha256Hex(
    JSON.stringify({
      id: entry.id,
      prev_hash: entry.prev_hash,
      actor_id: entry.actor_id,
      action: entry.action,
      resource_type: entry.resource_type,
      resource_id: entry.resource_id,
      metadata: entry.metadata,
      created_at: entry.created_at,
    })
  );
}

export class SecureMeetService {
  constructor(store) {
    this.store = store;
  }

  // ---- Audit (hash-chained) ----
  logAudit({ actor, action, resourceType, resourceId = null, metadata = {} }) {
    const prevHash = this.store.state.audit_logs[0]?.entry_hash || 'GENESIS';
    const entry = {
      id: newId(),
      prev_hash: prevHash,
      actor_id: actor?.id || null,
      actor_name: actor?.name || 'System',
      action,
      resource_type: resourceType,
      resource_id: resourceId,
      metadata,
      created_at: new Date().toISOString(),
    };
    entry.entry_hash = computeAuditHash(entry);
    this.store.state.audit_logs.unshift(entry);
    this.store.save();
    return entry;
  }

  verifyAuditChain() {
    const logs = this.store.state.audit_logs;
    for (let i = 0; i < logs.length; i++) {
      const entry = logs[i];
      const expectedPrev = i + 1 < logs.length ? logs[i + 1].entry_hash : 'GENESIS';
      if (entry.prev_hash !== expectedPrev) return { valid: false, brokenAtId: entry.id };
      if (entry.entry_hash !== computeAuditHash(entry)) {
        return { valid: false, brokenAtId: entry.id };
      }
    }
    return { valid: true, count: logs.length };
  }

  listAuditLogs(actor, limit = 100) {
    if (actor.role_level > ROLE_LEVELS.ADMIN) {
      throw new HttpError(403, 'Only Admin / CEO / Board can view the full audit trail.');
    }
    return this.store.state.audit_logs.slice(0, limit);
  }

  // ---- Auth ----
  createUser({ name, email, password, roleLevel = ROLE_LEVELS.STAFF, department = 'General' }, actor = null) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!name || !normalizedEmail || !password) {
      throw new HttpError(400, 'Name, email, and password are required.');
    }
    if (String(password).length < 8) {
      throw new HttpError(400, 'Password must be at least 8 characters long.');
    }
    const existing = this.store.state.users.find((u) => u.email === normalizedEmail);
    if (existing) {
      throw new HttpError(409, 'A user with that email already exists.');
    }
    const level = Number(roleLevel);
    if (!Number.isInteger(level) || level < 1 || level > 4) {
      throw new HttpError(400, 'role_level must be an integer between 1 and 4.');
    }
    const user = {
      id: newId(),
      name: String(name).trim(),
      email: normalizedEmail,
      password_hash: hashPassword(password),
      role_level: level,
      role_name: getRoleName(level),
      department: String(department || 'General').trim(),
      created_at: new Date().toISOString(),
    };
    this.store.state.users.push(user);
    this.store.save();
    this.logAudit({
      actor,
      action: 'user.create',
      resourceType: 'user',
      resourceId: user.id,
      metadata: { role_level: user.role_level, email: user.email },
    });
    return publicUser(user);
  }

  registerUser(actor, payload) {
    if (actor && actor.role_level === ROLE_LEVELS.ADMIN) {
      return this.createUser(
        {
          name: payload.name,
          email: payload.email,
          password: payload.password,
          roleLevel: payload.role_level ?? ROLE_LEVELS.GUEST,
          department: payload.department,
        },
        actor
      );
    }
    if (process.env.SECUREMEET_ALLOW_PUBLIC_REGISTER === 'true') {
      return this.createUser(
        {
          name: payload.name,
          email: payload.email,
          password: payload.password,
          roleLevel: ROLE_LEVELS.GUEST, // Always lowest privilege on self-registration
          department: payload.department,
        },
        null
      );
    }
    throw new HttpError(403, 'Only Admin / CEO / Board can register accounts.');
  }

  login({ email, password }) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    const user = this.store.state.users.find((u) => u.email === normalizedEmail);
    if (!user || !verifyPassword(password, user.password_hash)) {
      throw new HttpError(401, 'Invalid email or password.');
    }
    const token = signJwt({ sub: user.id, role_level: user.role_level, email: user.email });
    this.logAudit({ actor: user, action: 'user.login', resourceType: 'user', resourceId: user.id });
    return { token, user: publicUser(user) };
  }

  logout(actor, token) {
    const payload = verifyJwt(token);
    if (payload?.jti) {
      const now = Math.floor(Date.now() / 1000);
      this.store.state.revoked_tokens = this.store.state.revoked_tokens.filter((t) => t.exp > now);
      if (!this.store.state.revoked_tokens.some((t) => t.jti === payload.jti)) {
        this.store.state.revoked_tokens.push({ jti: payload.jti, exp: payload.exp });
      }
      this.store.save();
    }
    if (actor) {
      this.logAudit({ actor, action: 'user.logout', resourceType: 'user', resourceId: actor.id });
    }
  }

  authenticate(token) {
    const payload = verifyJwt(token);
    if (!payload) return null;
    if (payload.jti && this.store.state.revoked_tokens.some((t) => t.jti === payload.jti)) {
      return null;
    }
    return this.store.state.users.find((u) => u.id === payload.sub) || null;
  }

  listUsers(actor) {
    if (actor.role_level > ROLE_LEVELS.MANAGER) {
      throw new HttpError(403, 'Insufficient clearance to list users.');
    }
    return this.store.state.users.map(publicUser);
  }

  // ---- Redaction Dedupe Helper ----
  addRedactionsDeduped(minuteId, candidates) {
    const existingFingerprints = new Set(
      this.store.state.redactions
        .filter((r) => r.minute_id === minuteId)
        .map((r) => r.original_text_hmac || redactionFingerprint(r.field_path, revealRedaction(r)))
    );

    let added = 0;
    for (const r of candidates) {
      const fp = r.original_text_hmac || redactionFingerprint(r.field_path, revealRedaction(r));
      if (existingFingerprints.has(fp)) continue;
      existingFingerprints.add(fp);
      this.store.state.redactions.push(r);
      added += 1;
    }
    return added;
  }

  // ---- Meetings & Transcripts ----
  createMeeting(actor, payload) {
    if (!canEditMinutes(actor.role_level)) {
      throw new HttpError(403, 'Only Admin or Manager can create meetings.');
    }
    if (!payload.title) {
      throw new HttpError(400, 'Meeting title is required.');
    }
    const now = new Date().toISOString();
    const meeting = {
      id: newId(),
      title: String(payload.title).trim(),
      meeting_date: payload.meeting_date || now.slice(0, 10),
      venue: payload.venue || 'Main Conference Room',
      attendees: Array.isArray(payload.attendees) ? payload.attendees : [],
      apologies: Array.isArray(payload.apologies) ? payload.apologies : [],
      next_meeting: payload.next_meeting || null,
      audio_path: payload.audio_path || null,
      status: 'draft',
      created_by: actor.id,
      created_at: now,
      updated_at: now,
    };
    this.store.state.meetings.push(meeting);

    const transcriptLines = Array.isArray(payload.transcript) ? payload.transcript : [];
    transcriptLines.forEach((line, index) => {
      this.store.state.transcripts.push({
        id: newId(),
        meeting_id: meeting.id,
        speaker: line.speaker || `Speaker ${index + 1}`,
        text: String(line.text || '').trim(),
        start_time: line.start_time || `00:${String(index * 15).padStart(2, '0')}`,
        seq: index,
        created_at: now,
      });
    });

    this.store.save();
    this.logAudit({
      actor,
      action: 'meeting.create',
      resourceType: 'meeting',
      resourceId: meeting.id,
      metadata: { title: meeting.title, transcript_lines: transcriptLines.length },
    });

    if (payload.auto_generate_minutes !== false && transcriptLines.length > 0) {
      this.generateMinutes(actor, meeting.id, payload.minutes_overrides || {});
    }
    return meeting;
  }

  listMeetings(actor) {
    return this.store.state.meetings.map((m) => {
      const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === m.id);
      const visibleRedactionCount = minutes
        ? this.store.state.redactions.filter(
            (r) =>
              r.minute_id === minutes.id &&
              (!actor || isFieldVisibleToRole(actor.role_level, r.field_path))
          ).length
        : 0;
      return {
        id: m.id,
        title: m.title,
        meeting_date: m.meeting_date,
        venue: m.venue,
        status: m.status,
        audio_path: actor && canViewAudio(actor.role_level) ? m.audio_path : null,
        has_minutes: Boolean(minutes),
        current_version: minutes ? minutes.version : 0,
        redaction_count: visibleRedactionCount,
      };
    });
  }

  // ---- Minutes Generation & Versioning ----
  generateMinutes(actor, meetingId, overrides = {}) {
    if (!canEditMinutes(actor.role_level)) {
      throw new HttpError(403, 'Only Admin or Manager can generate minutes.');
    }
    const meeting = this.store.state.meetings.find((m) => m.id === meetingId);
    if (!meeting) throw new HttpError(404, 'Meeting not found.');

    const transcriptLines = this.store.state.transcripts
      .filter((t) => t.meeting_id === meetingId)
      .sort((a, b) => a.seq - b.seq);

    const content = generateMinutesFromTranscript({ meeting, transcriptLines, overrides });
    let minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    const now = new Date().toISOString();

    if (!minutes) {
      minutes = {
        id: newId(),
        meeting_id: meetingId,
        version: 1,
        content,
        created_by: actor.id,
        updated_at: now,
      };
      this.store.state.minutes.push(minutes);
      this.store.state.minutes_versions.push({
        id: newId(),
        minute_id: minutes.id,
        version: 1,
        content: structuredClone(content),
        summary_note: 'Initial generated minutes',
        diff: { changedFields: Object.keys(content) },
        changed_by: actor.id,
        changed_by_name: actor.name,
        created_at: now,
      });
    } else {
      const diff = diffMinutes(minutes.content, content);
      minutes.version += 1;
      minutes.content = content;
      minutes.updated_at = now;
      this.store.state.minutes_versions.push({
        id: newId(),
        minute_id: minutes.id,
        version: minutes.version,
        content: structuredClone(content),
        summary_note: 'Regenerated from transcript',
        diff,
        changed_by: actor.id,
        changed_by_name: actor.name,
        created_at: now,
      });
    }

    const autoRedactions = scanMinutesForRedactions({
      minuteId: minutes.id,
      content,
      createdBy: actor.id,
    });
    const addedCount = this.addRedactionsDeduped(minutes.id, autoRedactions);

    meeting.status = 'summarized';
    meeting.updated_at = now;
    this.store.save();

    this.logAudit({
      actor,
      action: 'minutes.generate',
      resourceType: 'minutes',
      resourceId: minutes.id,
      metadata: {
        meeting_id: meetingId,
        version: minutes.version,
        auto_redactions_created: addedCount,
      },
    });
    return minutes;
  }

  updateMinutes(actor, meetingId, newContent = {}, summaryNote = 'Edited minutes') {
    if (!canEditMinutes(actor.role_level)) {
      throw new HttpError(403, 'Only Admin or Manager can edit minutes.');
    }
    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    if (!minutes) throw new HttpError(404, 'Minutes not found for this meeting.');

    const patch = newContent && typeof newContent === 'object' ? newContent : {};
    const patchKeys = Object.keys(patch);

    // Prevent Managers from overwriting any section containing redactions above their clearance
    if (actor.role_level > ROLE_LEVELS.ADMIN && patchKeys.length > 0) {
      const allowedIds = this.getAllowedRedactionIds(actor, minutes.id);
      const minuteRedactions = this.store.state.redactions.filter((r) => r.minute_id === minutes.id);
      for (const key of patchKeys) {
        const blocksEdit = minuteRedactions.some(
          (r) => !allowedIds.has(r.id) && fieldPathBelongsToKey(r.field_path, key)
        );
        if (blocksEdit) {
          throw new HttpError(
            403,
            `Cannot edit "${key}" because it contains redactions above your clearance.`
          );
        }
      }
    }

    const merged = { ...minutes.content, ...patch };
    const diff = diffMinutes(minutes.content, merged);
    const now = new Date().toISOString();

    let versionRecord;
    if (diff.changedFields.length === 0) {
      versionRecord = this.store.state.minutes_versions.find(
        (v) => v.minute_id === minutes.id && v.version === minutes.version
      ) || {
        id: newId(),
        minute_id: minutes.id,
        version: minutes.version,
        summary_note: summaryNote,
        diff,
        changed_by: actor.id,
        changed_by_name: actor.name,
        created_at: minutes.updated_at,
      };
    } else {
      minutes.version += 1;
      minutes.content = merged;
      minutes.updated_at = now;

      versionRecord = {
        id: newId(),
        minute_id: minutes.id,
        version: minutes.version,
        content: structuredClone(merged),
        summary_note: summaryNote,
        diff,
        changed_by: actor.id,
        changed_by_name: actor.name,
        created_at: now,
      };
      this.store.state.minutes_versions.push(versionRecord);

      const newRedactions = scanMinutesForRedactions({
        minuteId: minutes.id,
        content: merged,
        createdBy: actor.id,
      });
      this.addRedactionsDeduped(minutes.id, newRedactions);
      this.store.save();

      this.logAudit({
        actor,
        action: 'minutes.edit',
        resourceType: 'minutes',
        resourceId: minutes.id,
        metadata: { version: minutes.version, changed_fields: diff.changedFields, note: summaryNote },
      });
    }

    // Never return raw unredacted content directly
    const projected = this.projectMinutesForUser(actor, minutes);
    return {
      id: versionRecord.id,
      minute_id: versionRecord.minute_id,
      version: versionRecord.version,
      summary_note: versionRecord.summary_note,
      diff: versionRecord.diff,
      changed_by: versionRecord.changed_by,
      changed_by_name: versionRecord.changed_by_name,
      created_at: versionRecord.created_at,
      content: projected.content,
      redactions: projected.redactions,
      access_tier: projected.access_tier,
    };
  }

  addManualRedaction(actor, meetingId, payload) {
    if (!canRedactManually(actor.role_level)) {
      throw new HttpError(403, 'Only Admin / CEO / Board can create manual redactions.');
    }
    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    if (!minutes) throw new HttpError(404, 'Minutes not found.');

    const {
      original_text,
      masked_text,
      field_path,
      sensitivity_level = 1,
      entity_type = 'MANUAL',
    } = payload;
    if (!original_text || !field_path) {
      throw new HttpError(400, 'original_text and field_path are required.');
    }
    const level = Number(sensitivity_level);
    if (!Number.isInteger(level) || level < 1 || level > 3) {
      throw new HttpError(400, 'sensitivity_level must be an integer between 1 and 3.');
    }
    if (!VALID_FIELD_PATH.test(field_path)) {
      throw new HttpError(400, 'Invalid field_path format.');
    }
    if (field_path !== '*') {
      const targetText = readFieldAtPath(minutes.content, field_path);
      if (targetText === null || !targetText.includes(String(original_text))) {
        throw new HttpError(400, 'original_text was not found at the specified field_path.');
      }
    }

    const record = createRedactionRecord({
      minuteId: minutes.id,
      entityType: entity_type,
      originalText: original_text,
      maskedText: masked_text || `[REDACTED - LEVEL ${level}+]`,
      fieldPath: field_path,
      sensitivityLevel: level,
      source: 'manual',
      createdBy: actor.id,
    });
    const added = this.addRedactionsDeduped(minutes.id, [record]);
    if (!added) {
      throw new HttpError(409, 'An identical redaction already exists for that field.');
    }
    this.store.save();

    this.logAudit({
      actor,
      action: 'redaction.manual_create',
      resourceType: 'redaction',
      resourceId: record.id,
      metadata: { minute_id: minutes.id, field_path, sensitivity_level: level },
    });
    return {
      id: record.id,
      minute_id: record.minute_id,
      entity_type: record.entity_type,
      masked_text: record.masked_text,
      field_path: record.field_path,
      sensitivity_level: record.sensitivity_level,
      source: record.source,
      created_at: record.created_at,
    };
  }

  // ---- Hierarchy Projection ----
  getAllowedRedactionIds(user, minuteId) {
    const nowMs = Date.now();
    const minuteRedactions = this.store.state.redactions.filter((r) => r.minute_id === minuteId);
    const allowed = new Set();
    const disclosedIds = [];

    let changed = false;
    for (const req of this.store.state.disclosure_requests) {
      if (req.status === 'approved' && req.expires_at && Date.parse(req.expires_at) <= nowMs) {
        req.status = 'expired';
        changed = true;
      }
    }
    if (changed) this.store.save();

    for (const r of minuteRedactions) {
      if (canSeeOriginalByRole(user.role_level, r.sensitivity_level)) {
        allowed.add(r.id);
        continue;
      }
      const activeGrant = this.store.state.disclosure_requests.find(
        (req) =>
          req.user_id === user.id &&
          req.redaction_id === r.id &&
          req.status === 'approved' &&
          (!req.expires_at || Date.parse(req.expires_at) > nowMs)
      );
      if (activeGrant) {
        allowed.add(r.id);
        disclosedIds.push(r.id);
      }
    }
    allowed.disclosedIds = disclosedIds;
    return allowed;
  }

  projectMinutesForUser(user, minutes) {
    if (!minutes) return null;
    const redactions = this.store.state.redactions.filter((r) => r.minute_id === minutes.id);
    const allowedIds = this.getAllowedRedactionIds(user, minutes.id);
    const raw = structuredClone(minutes.content);
    const redactionSummary = [];

    const maskField = (value, fieldPath) => {
      const relevant = redactions.filter((r) => r.field_path === fieldPath || r.field_path === '*');
      if (relevant.length === 0) return value;
      const { text, applied } = applyRedactionsToText(value, relevant, allowedIds);
      for (const a of applied) {
        redactionSummary.push({ ...a, field_path: fieldPath });
      }
      return text;
    };

    const projected = {
      title: maskField(raw.title || '', 'title'),
      date: raw.date,
      venue: maskField(raw.venue || '', 'venue'),
      attendees: (raw.attendees || []).map((item, i) => maskField(item, `attendees[${i}]`)),
      apologies: (raw.apologies || []).map((item, i) => maskField(item, `apologies[${i}]`)),
      next_meeting_date: raw.next_meeting_date,
    };

    if (user.role_level <= ROLE_LEVELS.STAFF) {
      projected.summary = maskField(raw.summary || '', 'summary');
      projected.agenda_items = (raw.agenda_items || []).map((item, i) =>
        maskField(item, `agenda_items[${i}]`)
      );
    } else {
      projected.summary = 'Guest view: showing public decisions and action items only.';
      projected.agenda_items = [];
    }

    if (user.role_level <= ROLE_LEVELS.MANAGER) {
      projected.discussions = (raw.discussions || []).map((item, i) =>
        maskField(item, `discussions[${i}]`)
      );
    } else {
      projected.discussions = [];
    }

    projected.decisions = (raw.decisions || []).map((item, i) =>
      maskField(item, `decisions[${i}]`)
    );
    projected.action_items = (raw.action_items || []).map((item, i) => ({
      ...item,
      task: maskField(item.task || '', `action_items[${i}].task`),
      owner: maskField(item.owner || '', `action_items[${i}].owner`),
      deadline: maskField(item.deadline || '', `action_items[${i}].deadline`),
    }));

    return {
      id: minutes.id,
      meeting_id: minutes.meeting_id,
      version: minutes.version,
      updated_at: minutes.updated_at,
      content: projected,
      redactions: redactionSummary,
      disclosed_redaction_ids: allowedIds.disclosedIds || [],
      access_tier: getRoleName(user.role_level),
    };
  }

  getMeetingForUser(actor, meetingId) {
    const meeting = this.store.state.meetings.find((m) => m.id === meetingId);
    if (!meeting) throw new HttpError(404, 'Meeting not found.');

    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    const projectedMinutes = this.projectMinutesForUser(actor, minutes);
    const transcript = canViewTranscript(actor.role_level)
      ? this.store.state.transcripts
          .filter((t) => t.meeting_id === meetingId)
          .sort((a, b) => a.seq - b.seq)
      : null;

    this.logAudit({
      actor,
      action: 'meeting.view',
      resourceType: 'meeting',
      resourceId: meetingId,
      metadata: {
        role_level: actor.role_level,
        version: projectedMinutes?.version ?? null,
        disclosed_redaction_ids: projectedMinutes?.disclosed_redaction_ids || [],
      },
    });

    return {
      meeting: {
        ...meeting,
        audio_path: canViewAudio(actor.role_level) ? meeting.audio_path : null,
      },
      minutes: projectedMinutes,
      transcript,
      permissions: {
        can_view_audio: canViewAudio(actor.role_level),
        can_view_transcript: canViewTranscript(actor.role_level),
        can_edit_minutes: canEditMinutes(actor.role_level),
        can_redact_manually: canRedactManually(actor.role_level),
        can_approve_disclosure: canApproveDisclosure(actor.role_level),
        can_rollback: canRollback(actor.role_level),
      },
    };
  }

  // ---- Version History & Rollback ----
  listVersions(actor, meetingId) {
    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    if (!minutes) throw new HttpError(404, 'Minutes not found.');
    const canSeeHistoryDetails = actor.role_level <= ROLE_LEVELS.MANAGER;

    this.logAudit({
      actor,
      action: 'minutes.versions_view',
      resourceType: 'minutes',
      resourceId: minutes.id,
      metadata: { meeting_id: meetingId, detailed: canSeeHistoryDetails },
    });

    return this.store.state.minutes_versions
      .filter((v) => v.minute_id === minutes.id)
      .sort((a, b) => b.version - a.version)
      .map((v) =>
        canSeeHistoryDetails
          ? {
              id: v.id,
              minute_id: v.minute_id,
              version: v.version,
              summary_note: v.summary_note,
              diff: v.diff,
              changed_by: v.changed_by,
              changed_by_name: v.changed_by_name,
              created_at: v.created_at,
            }
          : {
              version: v.version,
              summary_note: '',
              changed_by_name: '',
              created_at: v.created_at,
            }
      );
  }

  rollbackMinutes(actor, meetingId, targetVersion) {
    if (!canRollback(actor.role_level)) {
      throw new HttpError(403, 'Only Admin / CEO / Board can rollback minutes.');
    }
    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    if (!minutes) throw new HttpError(404, 'Minutes not found.');

    const target = this.store.state.minutes_versions.find(
      (v) => v.minute_id === minutes.id && v.version === Number(targetVersion)
    );
    if (!target) throw new HttpError(404, `Version v${targetVersion} not found.`);

    const previousVersion = minutes.version;
    const restoredContent = structuredClone(target.content);
    const diff = diffMinutes(minutes.content, restoredContent);
    const now = new Date().toISOString();

    minutes.version += 1;
    minutes.content = restoredContent;
    minutes.updated_at = now;

    const newVersionRecord = {
      id: newId(),
      minute_id: minutes.id,
      version: minutes.version,
      content: structuredClone(restoredContent),
      summary_note: `Rollback to v${target.version}`,
      diff,
      changed_by: actor.id,
      changed_by_name: actor.name,
      created_at: now,
    };
    this.store.state.minutes_versions.push(newVersionRecord);

    // Ensure restored content is auto-scanned while preserving manual redactions
    const rescanned = scanMinutesForRedactions({
      minuteId: minutes.id,
      content: restoredContent,
      createdBy: actor.id,
    });
    this.addRedactionsDeduped(minutes.id, rescanned);
    this.store.save();

    this.logAudit({
      actor,
      action: 'minutes.rollback',
      resourceType: 'minutes',
      resourceId: minutes.id,
      metadata: {
        from_version: previousVersion,
        restored_from: target.version,
        new_version: minutes.version,
      },
    });
    return newVersionRecord;
  }

  // ---- Disclosure Workflow ----
  requestDisclosure(actor, { redaction_id, reason }) {
    const redaction = this.store.state.redactions.find((r) => r.id === redaction_id);
    if (!redaction) throw new HttpError(404, 'Redaction item not found.');
    if (!reason || !String(reason).trim()) {
      throw new HttpError(400, 'A justification reason is required.');
    }
    if (!isFieldVisibleToRole(actor.role_level, redaction.field_path)) {
      throw new HttpError(403, 'You do not have access to the section containing that redaction.');
    }
    if (canSeeOriginalByRole(actor.role_level, redaction.sensitivity_level)) {
      throw new HttpError(400, 'This item is already visible at your clearance level.');
    }
    const existingPending = this.store.state.disclosure_requests.find(
      (r) => r.user_id === actor.id && r.redaction_id === redaction_id && r.status === 'pending'
    );
    if (existingPending) {
      throw new HttpError(409, 'You already have a pending disclosure request for this item.');
    }

    const request = {
      id: newId(),
      user_id: actor.id,
      user_name: actor.name,
      user_role_level: actor.role_level,
      redaction_id,
      entity_type: redaction.entity_type,
      masked_text: redaction.masked_text,
      field_path: redaction.field_path,
      reason: String(reason).trim(),
      status: 'pending',
      approved_by: null,
      approved_by_name: null,
      decision_note: null,
      expires_at: null,
      created_at: new Date().toISOString(),
      decided_at: null,
    };
    this.store.state.disclosure_requests.unshift(request);
    this.store.save();

    this.logAudit({
      actor,
      action: 'disclosure.request',
      resourceType: 'disclosure_request',
      resourceId: request.id,
      metadata: { redaction_id, reason: request.reason },
    });
    return request;
  }

  listDisclosures(actor) {
    if (canApproveDisclosure(actor.role_level)) {
      return this.store.state.disclosure_requests;
    }
    return this.store.state.disclosure_requests.filter((r) => r.user_id === actor.id);
  }

  decideDisclosure(actor, requestId, { decision, hours = 24, note = '' }) {
    if (!canApproveDisclosure(actor.role_level)) {
      throw new HttpError(403, 'Only Admin / CEO / Board can approve or reject disclosures.');
    }
    const req = this.store.state.disclosure_requests.find((r) => r.id === requestId);
    if (!req) throw new HttpError(404, 'Disclosure request not found.');
    if (req.status !== 'pending') {
      throw new HttpError(409, `Cannot decide a request that is already "${req.status}".`);
    }
    if (!['approved', 'rejected'].includes(decision)) {
      throw new HttpError(400, 'decision must be "approved" or "rejected".');
    }

    const now = new Date();
    req.status = decision;
    req.approved_by = actor.id;
    req.approved_by_name = actor.name;
    req.decision_note = String(note || '').trim();
    req.decided_at = now.toISOString();

    if (decision === 'approved') {
      const ttlHours = Math.max(1, Math.min(Number(hours) || 24, 168));
      req.expires_at = new Date(now.getTime() + ttlHours * 60 * 60 * 1000).toISOString();
    } else {
      req.expires_at = null;
    }

    this.store.save();
    this.logAudit({
      actor,
      action: `disclosure.${decision}`,
      resourceType: 'disclosure_request',
      resourceId: req.id,
      metadata: { redaction_id: req.redaction_id, expires_at: req.expires_at, note: req.decision_note },
    });
    return req;
  }

  revokeDisclosure(actor, requestId, { note = '' } = {}) {
    if (!canApproveDisclosure(actor.role_level)) {
      throw new HttpError(403, 'Only Admin / CEO / Board can revoke disclosures.');
    }
    const req = this.store.state.disclosure_requests.find((r) => r.id === requestId);
    if (!req) throw new HttpError(404, 'Disclosure request not found.');
    if (req.status !== 'approved') {
      throw new HttpError(409, `Only active approved disclosures can be revoked (status: "${req.status}").`);
    }
    const now = new Date().toISOString();
    req.status = 'expired';
    req.expires_at = now;
    req.revoked_by = actor.id;
    req.revoked_at = now;
    req.decision_note = String(note || req.decision_note || 'Revoked early by admin').trim();
    this.store.save();

    this.logAudit({
      actor,
      action: 'disclosure.revoked',
      resourceType: 'disclosure_request',
      resourceId: req.id,
      metadata: { redaction_id: req.redaction_id, note: req.decision_note },
    });
    return req;
  }
}
