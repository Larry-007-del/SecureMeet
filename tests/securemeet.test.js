import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { encryptText, decryptText, signJwt, verifyJwt } from '../src/crypto.js';
import { detectSensitiveEntities } from '../src/redaction.js';
import { JsonStore } from '../src/store.js';
import { seedDemoData } from '../src/seed.js';
import { buildMinutesPdfBuffer, renderMinutesPrintableHtml } from '../src/pdf-layout.js';
import { createAppServer } from '../src/server.js';

function makeTempDb() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securemeet-test-'));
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
  assert.equal(verifyJwt(`${token}tampered`), null);
});

test('Auto-redaction detects staff cuts, budgets, salaries, legal issues, and emails', () => {
  const text =
    'We will cut 20 staff in Finance in January, budget is 500k. Salary cap is $120,000. Pending legal dispute with Acme. Contact ops@securemeet.local.';
  const hits = detectSensitiveEntities(text);
  const types = hits.map((h) => h.entityType);
  assert.ok(types.includes('STAFF_ACTION'));
  assert.ok(types.includes('CONTRACT_AMOUNT'));
  assert.ok(types.includes('SALARY'));
  assert.ok(types.includes('LEGAL_ISSUE'));
  assert.ok(types.includes('EMAIL'));
});

test('RBAC Levels 1-4 enforce content-aware redaction, audio, and transcript access', () => {
  const dbPath = makeTempDb();
  const store = new JsonStore(dbPath);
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
  assert.ok(managerView.minutes.content.discussions.length > 0);
  assert.ok(managerView.minutes.content.decisions.some((d) => d.includes('[REDACTED]')));
  assert.ok(!managerView.minutes.content.decisions.some((d) => d.includes('cut 20 staff')));

  const staffView = service.getMeetingForUser(staff, meetingId);
  assert.equal(staffView.minutes.content.discussions.length, 0);
  assert.ok(staffView.minutes.content.decisions.length > 0);
  assert.ok(!staffView.minutes.content.decisions.some((d) => d.includes('500k')));

  const guestView = service.getMeetingForUser(guest, meetingId);
  assert.equal(guestView.minutes.content.agenda_items.length, 0);
  assert.equal(guestView.minutes.content.discussions.length, 0);
  assert.ok(guestView.minutes.content.decisions.length > 0);
  assert.ok(guestView.minutes.content.action_items.length > 0);
});

test('Controlled disclosure workflow grants temporary access and expires properly', () => {
  const dbPath = makeTempDb();
  const store = new JsonStore(dbPath);
  const service = seedDemoData(store);
  const meetingId = store.state.meetings[0].id;

  const admin = store.state.users.find((u) => u.role_level === 1);
  const staff = store.state.users.find((u) => u.role_level === 3);

  const staffBefore = service.getMeetingForUser(staff, meetingId);
  const targetRedaction = staffBefore.minutes.redactions.find(
    (r) => r.redacted && r.entity_type === 'STAFF_ACTION'
  );
  assert.ok(targetRedaction, 'Expected a redacted STAFF_ACTION item for staff');

  const req = service.requestDisclosure(staff, {
    redaction_id: targetRedaction.id,
    reason: 'Need for audit',
  });
  assert.equal(req.status, 'pending');

  // Non-admin cannot approve
  assert.throws(() => service.decideDisclosure(staff, req.id, { decision: 'approved' }), {
    status: 403,
  });

  // Admin approves for 24h
  const approved = service.decideDisclosure(admin, req.id, { decision: 'approved', hours: 24 });
  assert.equal(approved.status, 'approved');
  assert.ok(approved.expires_at);

  const staffDuring = service.getMeetingForUser(staff, meetingId);
  const revealedEntry = staffDuring.minutes.redactions.find((r) => r.id === targetRedaction.id);
  assert.equal(revealedEntry.redacted, false);

  // Force expiry and verify access is revoked automatically
  approved.expires_at = new Date(Date.now() - 1000).toISOString();
  store.save();
  const staffAfter = service.getMeetingForUser(staff, meetingId);
  const reHiddenEntry = staffAfter.minutes.redactions.find((r) => r.id === targetRedaction.id);
  assert.equal(reHiddenEntry.redacted, true);
  assert.equal(approved.status, 'expired');
});

test('Version control edits and rollback restore prior minutes state', () => {
  const dbPath = makeTempDb();
  const store = new JsonStore(dbPath);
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
});

test('Provisional PDF and printable HTML exporters produce valid output', () => {
  const dbPath = makeTempDb();
  const store = new JsonStore(dbPath);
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

test('HTTP server serves health check, login, and role-filtered PDF download', async () => {
  const dbPath = makeTempDb();
  const { server } = createAppServer({ dbPath });
  await new Promise((resolve) => server.listen(0, resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, 'ok');

    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@securemeet.local', password: 'password123' }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = await loginRes.json();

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
    const pdfText = await pdfRes.text();
    assert.ok(pdfText.startsWith('%PDF-1.4'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
