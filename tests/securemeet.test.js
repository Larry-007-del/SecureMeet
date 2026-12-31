import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { encryptText, decryptText, signJwt, verifyJwt } from '../src/crypto.js';
import { detectSensitiveEntities, applyRedactionsToText, createRedactionRecord } from '../src/redaction.js';
import { JsonStore } from '../src/store.js';
import { seedDemoData } from '../src/seed.js';
import { buildMinutesPdfBuffer, renderMinutesPrintableHtml } from '../src/pdf-layout.js';
import { createAppServer } from '../src/server.js';

function makeTempDb(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securemeet-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return path.join(dir, 'test.json');
}

test('AES-256-GCM encryption round-trip and JWT verification', () => {
  const secret = 'We will cut 20 staff in Finance in January, budget is 500k.';
  const encrypted = encryptText(secret);
  assert.ok(!encrypted.includes('500k'));
  assert.equal(decryptText(encrypted), secret);

  const token = signJwt({ sub: 'u1', role_level: 3 }, 60);
  const decoded = verifyJwt(token);
  assert.equal(decoded.sub, 'u1');
  assert.equal(decoded.role_level, 3);
  assert.ok(decoded.jti);
  assert.equal(verifyJwt(`${token}tampered`), null);
});

test('Auto-redaction detects staff cuts, budgets (incl. colon/GHS), salaries, legal issues, emails, and phones', () => {
  const text =
    'We will cut 20 staff in Finance in January, budget: GHS 500k. Salary cap is $120,000. Pending legal dispute with Acme Corp regarding a very long clause exceeding forty characters that must stay completely masked. Contact ops@securemeet.local or +233 24 123 4567.';
  const hits = detectSensitiveEntities(text);
  const types = hits.map((h) => h.entityType);
  assert.ok(types.includes('STAFF_ACTION'));
  assert.ok(types.includes('CONTRACT_AMOUNT'));
  assert.ok(types.includes('SALARY'));
  assert.ok(types.includes('LEGAL_ISSUE'));
  assert.ok(types.includes('EMAIL'));
  assert.ok(types.includes('PHONE'));

  const legalHit = hits.find((h) => h.entityType === 'LEGAL_ISSUE');
  assert.ok(legalHit.originalText.includes('completely masked'));
});

test('Overlapping allowed span never exposes a nested denied secret', () => {
  const text = 'Agreed salary is $120,000 and bonus review.';
  const denied = createRedactionRecord({
    minuteId: 'm1',
    entityType: 'SALARY',
    originalText: 'salary is $120,000',
    maskedText: '[REDACTED - LEVEL 1+]',
    fieldPath: 'decisions[0]',
    sensitivityLevel: 1,
  });
  const allowed = createRedactionRecord({
    minuteId: 'm1',
    entityType: 'MANUAL',
    originalText: 'Agreed salary is $120,000 and bonus',
    maskedText: '[HIDDEN]',
    fieldPath: 'decisions[0]',
    sensitivityLevel: 2,
  });
  const { text: out, applied } = applyRedactionsToText(text, [allowed, denied], new Set([allowed.id]));
  assert.ok(!out.includes('$120,000'));
  assert.ok(out.includes('[REDACTED - LEVEL 1+]'));
  assert.equal(applied.find((a) => a.id === denied.id).redacted, true);
  assert.equal(applied.find((a) => a.id === allowed.id).redacted, true);
});

test('RBAC Levels 1-4 enforce redaction, hide audio/transcript, and avoid cross-tier leaks', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;

  const admin = store.state.users.find((u) => u.role_level === 1);
  const manager = store.state.users.find((u) => u.role_level === 2);
  const staff = store.state.users.find((u) => u.role_level === 3);
  const guest = store.state.users.find((u) => u.role_level === 4);

  const adminView = service.getMeetingForUser(admin, meetingId);
  assert.ok(adminView.transcript.length > 0);
  assert.ok(adminView.meeting.audio_path !== null);
  assert.ok(adminView.minutes.content.decisions.some((d) => d.includes('cut 20 staff')));

  const managerView = service.getMeetingForUser(manager, meetingId);
  assert.equal(managerView.transcript, null);
  assert.equal(managerView.meeting.audio_path, null);
  assert.equal(service.listMeetings(manager)[0].audio_path, null);
  assert.ok(!managerView.minutes.content.decisions.some((d) => d.includes('cut 20 staff')));
  assert.ok(!managerView.minutes.content.decisions.some((d) => d.includes('500k')));

  const staffView = service.getMeetingForUser(staff, meetingId);
  assert.equal(staffView.minutes.content.discussions.length, 0);
  assert.ok(!staffView.minutes.redactions.some((r) => r.field_path.startsWith('discussions[') || r.field_path.startsWith('discussions:')));
  assert.ok(!staffView.minutes.content.decisions.some((d) => d.includes('500k')));

  const guestView = service.getMeetingForUser(guest, meetingId);
  assert.equal(guestView.minutes.content.agenda_items.length, 0);
  assert.equal(guestView.minutes.content.discussions.length, 0);
  assert.ok(!guestView.minutes.redactions.some((r) => r.field_path === 'summary'));
  assert.ok(guestView.minutes.content.decisions.length > 0);
  assert.ok(guestView.minutes.content.action_items.length > 0);

  // Version metadata is scrubbed for Staff/Guest
  const guestVersions = service.listVersions(guest, meetingId);
  assert.equal(guestVersions[0].summary_note, '');
  assert.equal(guestVersions[0].changed_by_name, '');
});

test('Manager PUT /minutes cannot read secrets or overwrite Level 1 fields', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const manager = store.state.users.find((u) => u.role_level === 2);

  const res = service.updateMinutes(manager, meetingId, {}, 'No-op probe');
  assert.ok(!JSON.stringify(res).includes('cut 20 staff'));
  assert.ok(!JSON.stringify(res).includes('$120,000'));

  assert.throws(
    () => service.updateMinutes(manager, meetingId, { decisions: ['wiped'] }, 'Overwrite'),
    { status: 403 }
  );
});

test('Blind-index dedupe catches multiple distinct amounts and prevents duplicate regeneration', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);
  const guest = store.state.users.find((u) => u.role_level === 4);

  const beforeCount = store.state.redactions.length;
  service.generateMinutes(admin, meetingId);
  assert.equal(store.state.redactions.length, beforeCount);

  service.updateMinutes(
    admin,
    meetingId,
    {
      decisions: ['Initial budget is 500k and contingency budget is 900k.'],
      action_items: [{ task: 'Follow up', owner: 'ops@securemeet.local', deadline: 'Friday' }],
    },
    'Add second budget and email owner'
  );

  const staffView = service.getMeetingForUser(staff, meetingId);
  assert.ok(!staffView.minutes.content.decisions[0].includes('500k'));
  assert.ok(!staffView.minutes.content.decisions[0].includes('900k'));

  const guestView = service.getMeetingForUser(guest, meetingId);
  assert.ok(!guestView.minutes.content.action_items[0].owner.includes('ops@securemeet.local'));
});

test('Controlled disclosure approves, blocks double-decision, revokes early, and expires', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);

  const staffBefore = service.getMeetingForUser(staff, meetingId);
  const target = staffBefore.minutes.redactions.find((r) => r.redacted && r.entity_type === 'STAFF_ACTION');
  assert.ok(target);

  const req = service.requestDisclosure(staff, { redaction_id: target.id, reason: 'Need for audit' });
  assert.equal(req.status, 'pending');

  assert.throws(() => service.requestDisclosure(staff, { redaction_id: target.id, reason: 'Duplicate' }), {
    status: 409,
  });
  assert.throws(() => service.decideDisclosure(staff, req.id, { decision: 'approved' }), { status: 403 });

  const approved = service.decideDisclosure(admin, req.id, { decision: 'approved', hours: 24 });
  assert.equal(approved.status, 'approved');
  assert.throws(() => service.decideDisclosure(admin, req.id, { decision: 'rejected' }), { status: 409 });

  const staffDuring = service.getMeetingForUser(staff, meetingId);
  assert.equal(staffDuring.minutes.redactions.find((r) => r.id === target.id).redacted, false);

  service.revokeDisclosure(admin, req.id, { note: 'Audit complete' });
  const staffAfter = service.getMeetingForUser(staff, meetingId);
  assert.equal(staffAfter.minutes.redactions.find((r) => r.id === target.id).redacted, true);
  assert.equal(approved.status, 'expired');
});

test('Version rollback restores state and audit log hash chain detects tampering', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);

  const originalSummary = store.state.minutes[0].content.summary;
  const v2 = service.updateMinutes(admin, meetingId, { summary: 'Accidental disclosure edit' }, 'Oops');
  assert.equal(v2.version, 2);
  assert.throws(() => service.rollbackMinutes(staff, meetingId, 1), { status: 403 });

  const v3 = service.rollbackMinutes(admin, meetingId, 1);
  assert.equal(v3.version, 3);
  assert.equal(v3.content.summary, originalSummary);

  assert.equal(service.verifyAuditChain().valid, true);
  store.state.audit_logs[0].action = 'tampered.action';
  assert.equal(service.verifyAuditChain().valid, false);
});

test('Provisional PDF and printable HTML exporters produce valid output', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const staff = store.state.users.find((u) => u.role_level === 3);

  const view = service.getMeetingForUser(staff, meetingId);
  const html = renderMinutesPrintableHtml(view);
  assert.ok(html.includes('Provisional Template'));
  assert.ok(!html.includes('cut 20 staff'));

  const pdfBuf = buildMinutesPdfBuffer(view);
  assert.ok(pdfBuf.toString('utf8').startsWith('%PDF-1.4'));
  assert.ok(pdfBuf.toString('utf8').includes('%%EOF'));
});

test('HTTP security: blocks unauth admin register, query tokens, traversal, and oversized bodies; supports logout', async (t) => {
  const { server } = createAppServer({ dbPath: makeTempDb(t), seed: true });
  await new Promise((resolve) => server.listen(0, resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const regRes = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'Eve', email: 'eve@test.local', password: 'password123', role_level: 1 }),
  });
  assert.equal(regRes.status, 403);

  const healthRes = await fetch(`${baseUrl}/api/health`);
  assert.equal(healthRes.status, 200);
  assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(healthRes.headers.get('cache-control'), 'no-store');

  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@securemeet.local', password: 'password123' }),
  });
  assert.equal(loginRes.status, 200);
  assert.ok((loginRes.headers.get('set-cookie') || '').includes('HttpOnly'));
  const { token } = await loginRes.json();

  // Query-string token auth is rejected
  const queryRes = await fetch(`${baseUrl}/api/meetings?token=${encodeURIComponent(token)}`);
  assert.equal(queryRes.status, 401);

  const meetingsRes = await fetch(`${baseUrl}/api/meetings`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const { meetings } = await meetingsRes.json();
  assert.equal(meetings.length, 1);

  const pdfRes = await fetch(`${baseUrl}/api/meetings/${meetings[0].id}/export/pdf`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(pdfRes.status, 200);
  assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');
  assert.ok((await pdfRes.text()).startsWith('%PDF-1.4'));

  // Traversal blocked
  const travRes = await fetch(`${baseUrl}/../package.json`);
  assert.equal(travRes.status, 404);

  // Oversized body blocked
  const bigRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pad: 'x'.repeat(1024 * 1024 + 100) }),
  });
  assert.equal(bigRes.status, 413);

  // Logout revokes token
  const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(logoutRes.status, 200);
  const afterLogout = await fetch(`${baseUrl}/api/me`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(afterLogout.status, 401);
});

test('Inserting or reordering decisions keeps UUID-anchored redactions locked', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);

  const beforeAdmin = service.getMeetingForUser(admin, meetingId);
  const beforeDecisions = beforeAdmin.minutes.content.decisions;
  const beforeIds = beforeAdmin.minutes.item_ids.decisions;
  assert.ok(beforeDecisions.length >= 2);
  assert.ok(beforeIds.every(Boolean));

  // Prepend a new public decision and reverse the existing decisions
  service.updateMinutes(
    admin,
    meetingId,
    { decisions: ['New public announcement for Q3.', ...beforeDecisions.slice().reverse()] },
    'Insert top line and reorder'
  );

  const afterStaff = service.getMeetingForUser(staff, meetingId);
  const afterAdmin = service.getMeetingForUser(admin, meetingId);
  assert.equal(afterAdmin.minutes.item_ids.decisions[1], beforeIds[beforeIds.length - 1]);
  assert.equal(afterAdmin.minutes.item_ids.decisions[afterAdmin.minutes.item_ids.decisions.length - 1], beforeIds[0]);
  assert.ok(afterStaff.minutes.content.decisions[0].includes('Q3'));
  assert.ok(!afterStaff.minutes.content.decisions.some((d) => d.includes('cut 20 staff')));
  assert.ok(!afterStaff.minutes.content.decisions.some((d) => d.includes('500k')));
});

test('Rollback restores version redaction snapshot while preserving manual redactions and version immutability', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);

  const v1RowSnapshot = structuredClone(store.state.minutes_versions.find((v) => v.version === 1));
  service.addManualRedaction(admin, meetingId, {
    original_text: 'public product launch',
    field_path: 'decisions[2]', // legacy index path resolved to UUID
    masked_text: '[MANUAL MASK]',
    sensitivity_level: 1,
  });

  // v1 row in minutes_versions must remain unchanged (immutable)
  const v1RowAfter = store.state.minutes_versions.find((v) => v.version === 1);
  assert.deepEqual(v1RowAfter.redaction_ids, v1RowSnapshot.redaction_ids);

  // v2 adds a new secret, then v3 rolls back to v1
  service.updateMinutes(admin, meetingId, { summary: 'Temp secret budget is 999k.' }, 'Oops');
  service.rollbackMinutes(admin, meetingId, 1);

  const staffAfter = service.getMeetingForUser(staff, meetingId);
  assert.ok(!staffAfter.minutes.content.summary.includes('999k'));
  assert.ok(!staffAfter.minutes.redactions.some((r) => r.field_path === 'summary'));
  assert.ok(staffAfter.minutes.content.decisions.some((d) => d.includes('[MANUAL MASK]')));
});

test('Multi-page PDF avoids truncation, encodes Unicode via WinAnsi, and watermarks disclosed copies', (t) => {
  const store = new JsonStore(makeTempDb(t));
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;
  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);

  const longDiscussions = Array.from(
    { length: 75 },
    (_, i) => `Speaker 1 (00:${String(i % 60).padStart(2, '0')}): Item #${i + 1} with £100, €200, ₵500, René — ${'x'.repeat(110)}`
  );
  service.updateMinutes(admin, meetingId, { discussions: longDiscussions }, 'Multi-page stress test');

  const adminView = service.getMeetingForUser(admin, meetingId);
  const pdfBuf = buildMinutesPdfBuffer(adminView, service.getExportMetadata(admin, adminView));
  const pdfText = pdfBuf.toString('ascii');
  assert.ok(pdfText.startsWith('%PDF-1.4'));
  assert.ok(pdfText.includes('/Count 3') || /\/Count [2-9]/.test(pdfText));
  assert.ok(pdfText.includes('Item #75'));
  assert.ok(pdfText.includes('\\243100')); // £ via WinAnsi octal
  assert.ok(pdfText.includes('\\200200')); // € via WinAnsi octal
  assert.ok(pdfText.includes('GHS 500')); // ₵ transliterated cleanly
  assert.ok(pdfText.includes('Ren\\351')); // é via WinAnsi octal
  assert.ok(pdfText.includes('Page 1 of'));

  // Grant disclosure to Staff and confirm dynamic disclosure watermark appears
  const staffBefore = service.getMeetingForUser(staff, meetingId);
  const target = staffBefore.minutes.redactions.find((r) => r.redacted && r.entity_type === 'STAFF_ACTION');
  const req = service.requestDisclosure(staff, { redaction_id: target.id, reason: 'Audit' });
  service.decideDisclosure(admin, req.id, { decision: 'approved', hours: 12 });

  const staffView = service.getMeetingForUser(staff, meetingId);
  const meta = service.getExportMetadata(staff, staffView);
  const disclosedHtml = renderMinutesPrintableHtml(staffView, meta);
  const disclosedPdf = buildMinutesPdfBuffer(staffView, meta).toString('ascii');
  assert.ok(disclosedHtml.includes('Active Temporary Disclosure Copy'));
  assert.ok(disclosedHtml.includes(meta.documentHash.slice(0, 16)));
  assert.ok(disclosedPdf.includes('DISCLOSED COPY'));
  assert.ok(disclosedPdf.includes('ACTIVE TEMPORARY DISCLOSURES'));
});

test('Legacy bracket-path redactions migrate to UUID paths on service boot', (t) => {
  const dbPath = makeTempDb(t);
  const store = new JsonStore(dbPath);
  const service = seedDemoData(store);
  const minutes = store.state.minutes[0];

  // Simulate legacy plain-string decision and bracket-path redaction
  minutes.content.decisions = minutes.content.decisions.map((d) => d.text);
  const r = store.state.redactions.find((x) => x.field_path.startsWith('decisions:'));
  r.field_path = 'decisions[0]';
  delete minutes.active_redaction_ids;
  store.save();

  const reloadedStore = new JsonStore(dbPath);
  const migratedService = new (service.constructor)(reloadedStore);
  assert.ok(reloadedStore.state.minutes[0].content.decisions[0].id);
  assert.ok(reloadedStore.state.redactions.find((x) => x.id === r.id).field_path.startsWith('decisions:'));
  assert.ok(Array.isArray(reloadedStore.state.minutes[0].active_redaction_ids));
  assert.ok(migratedService);
});
