import { newId, hashPassword, verifyPassword, signJwt, verifyJwt } from './crypto.js';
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
} from './redaction.js';
import { generateMinutesFromTranscript, diffMinutes } from './minutes.js';

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function publicUser(user) {
  if (!user) return null;
  const { password_hash, ...rest } = user;
  return rest;
}

export class SecureMeetService {
  constructor(store) {
    this.store = store;
  }

  // ---- Audit ----
  logAudit({ actor, action, resourceType, resourceId = null, metadata = {} }) {
    const entry = {
      id: newId(),
      actor_id: actor?.id || null,
      actor_name: actor?.name || 'System',
      action,
      resource_type: resourceType,
      resource_id: resourceId,
      metadata,
      created_at: new Date().toISOString(),
    };
    this.store.state.audit_logs.unshift(entry);
    this.store.save();
    return entry;
  }

  listAuditLogs(actor, limit = 100) {
    if (actor.role_level > ROLE_LEVELS.ADMIN) {
      throw new HttpError(403, 'Only Admin / CEO / Board can view the full audit trail.');
    }
    return this.store.state.audit_logs.slice(0, limit);
  }

  // ---- Auth ----
  createUser({ name, email, password, roleLevel = ROLE_LEVELS.STAFF, department = 'General' }) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!name || !normalizedEmail || !password) {
      throw new HttpError(400, 'Name, email, and password are required.');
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
    return publicUser(user);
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

  authenticate(token) {
    const payload = verifyJwt(token);
    if (!payload) return null;
    return this.store.state.users.find((u) => u.id === payload.sub) || null;
  }

  listUsers(actor) {
    if (actor.role_level > ROLE_LEVELS.MANAGER) {
      throw new HttpError(403, 'Insufficient clearance to list users.');
    }
    return this.store.state.users.map(publicUser);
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

  listMeetings() {
    return this.store.state.meetings.map((m) => {
      const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === m.id);
      const redactionCount = minutes
        ? this.store.state.redactions.filter((r) => r.minute_id === minutes.id).length
        : 0;
      return {
        ...m,
        has_minutes: Boolean(minutes),
        current_version: minutes ? minutes.version : 0,
        redaction_count: redactionCount,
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

    // Auto-run redaction scanner
    const autoRedactions = scanMinutesForRedactions({
      minuteId: minutes.id,
      content,
      createdBy: actor.id,
    });
    for (const r of autoRedactions) {
      this.store.state.redactions.push(r);
    }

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
        auto_redactions_created: autoRedactions.length,
      },
    });
    return minutes;
  }

  updateMinutes(actor, meetingId, newContent, summaryNote = 'Edited minutes') {
    if (!canEditMinutes(actor.role_level)) {
      throw new HttpError(403, 'Only Admin or Manager can edit minutes.');
    }
    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    if (!minutes) throw new HttpError(404, 'Minutes not found for this meeting.');

    const merged = { ...minutes.content, ...newContent };
    const diff = diffMinutes(minutes.content, merged);
    const now = new Date().toISOString();

    minutes.version += 1;
    minutes.content = merged;
    minutes.updated_at = now;

    const versionRecord = {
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

    // Re-scan newly added content for sensitive entities
    const newRedactions = scanMinutesForRedactions({
      minuteId: minutes.id,
      content: merged,
      createdBy: actor.id,
    });
    const existingKeys = new Set(
      this.store.state.redactions
        .filter((r) => r.minute_id === minutes.id)
        .map((r) => `${r.field_path}::${r.entity_type}::${r.masked_text}`)
    );
    for (const r of newRedactions) {
      const k = `${r.field_path}::${r.entity_type}::${r.masked_text}`;
      if (!existingKeys.has(k)) {
        this.store.state.redactions.push(r);
      }
    }

    this.store.save();
    this.logAudit({
      actor,
      action: 'minutes.edit',
      resourceType: 'minutes',
      resourceId: minutes.id,
      metadata: { version: minutes.version, changed_fields: diff.changedFields, note: summaryNote },
    });
    return versionRecord;
  }

  addManualRedaction(actor, meetingId, payload) {
    if (!canRedactManually(actor.role_level)) {
      throw new HttpError(403, 'Only Admin / CEO / Board can create manual redactions.');
    }
    const minutes = this.store.state.minutes.find((mn) => mn.meeting_id === meetingId);
    if (!minutes) throw new HttpError(404, 'Minutes not found.');

    const { original_text, masked_text, field_path, sensitivity_level = 1, entity_type = 'MANUAL' } = payload;
    if (!original_text || !field_path) {
      throw new HttpError(400, 'original_text and field_path are required.');
    }

    const record = createRedactionRecord({
      minuteId: minutes.id,
      entityType: entity_type,
      originalText: original_text,
      maskedText: masked_text || `[REDACTED - LEVEL ${sensitivity_level}+]`,
      fieldPath: field_path,
      sensitivityLevel: sensitivity_level,
      source: 'manual',
      createdBy: actor.id,
    });
    this.store.state.redactions.push(record);
    this.store.save();

    this.logAudit({
      actor,
      action: 'redaction.manual_create',
      resourceType: 'redaction',
      resourceId: record.id,
      metadata: { minute_id: minutes.id, field_path, sensitivity_level },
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

    // Auto-expire elapsed approved disclosures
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
      }
    }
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

    const maskedSummary = maskField(raw.summary || '', 'summary');
    const maskedAgenda = (raw.agenda_items || []).map((item, i) => maskField(item, `agenda_items[${i}]`));
    const maskedDiscussions = (raw.discussions || []).map((item, i) => maskField(item, `discussions[${i}]`));
    const maskedDecisions = (raw.decisions || []).map((item, i) => maskField(item, `decisions[${i}]`));
    const maskedActions = (raw.action_items || []).map((item, i) => ({
      ...item,
      task: maskField(item.task || '', `action_items[${i}].task`),
    }));

    // Enforce Level 1–4 content shaping from Damocles.docx
    const projected = {
      title: raw.title,
      date: raw.date,
      venue: raw.venue,
      attendees: raw.attendees,
      apologies: raw.apologies,
      next_meeting_date: raw.next_meeting_date,
      summary: maskedSummary,
    };

    if (user.role_level === ROLE_LEVELS.ADMIN || user.role_level === ROLE_LEVELS.MANAGER) {
      projected.agenda_items = maskedAgenda;
      projected.discussions = maskedDiscussions;
      projected.decisions = maskedDecisions;
      projected.action_items = maskedActions;
    } else if (user.role_level === ROLE_LEVELS.STAFF) {
      // Level 3: Summary minutes + decisions + action items (no raw discussions)
      projected.agenda_items = maskedAgenda;
      projected.discussions = [];
      projected.decisions = maskedDecisions;
      projected.action_items = maskedActions;
    } else {
      // Level 4: Public decisions + action items only
      projected.summary = 'Guest view: showing public decisions and action items only.';
      projected.agenda_items = [];
      projected.discussions = [];
      projected.decisions = maskedDecisions;
      projected.action_items = maskedActions;
    }

    return {
      id: minutes.id,
      meeting_id: minutes.meeting_id,
      version: minutes.version,
      updated_at: minutes.updated_at,
      content: projected,
      redactions: redactionSummary,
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
      metadata: { role_level: actor.role_level },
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
    const versions = this.store.state.minutes_versions
      .filter((v) => v.minute_id === minutes.id)
      .sort((a, b) => b.version - a.version)
      .map((v) => ({
        id: v.id,
        minute_id: v.minute_id,
        version: v.version,
        summary_note: v.summary_note,
        diff: v.diff,
        changed_by: v.changed_by,
        changed_by_name: v.changed_by_name,
        created_at: v.created_at,
      }));
    return versions;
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
}
