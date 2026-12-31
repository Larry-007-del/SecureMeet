const state = {
  user: null,
  meetings: [],
  selectedMeetingId: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add('hidden'), 3000);
}

async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  const res = await fetch(path, { credentials: 'same-origin', ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/api/auth/login' && path !== '/api/me') {
    state.user = null;
    showLogin();
    throw new Error('Session expired. Please sign in again.');
  }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function renderAuthBar() {
  const bar = $('#auth-bar');
  if (!state.user) {
    bar.innerHTML = '<span class="muted">Not signed in</span>';
    return;
  }
  bar.innerHTML = `
    <span class="role-pill">Level ${state.user.role_level}: ${esc(state.user.role_name)}</span>
    <span>${esc(state.user.name)}</span>
    <button class="btn small" id="logout-btn">Sign out</button>
  `;
  $('#logout-btn').addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local UI state even if session was already expired
    }
    state.user = null;
    state.selectedMeetingId = null;
    showLogin();
  });
}

function showLogin() {
  $('#login-view').classList.remove('hidden');
  $('#app-view').classList.add('hidden');
  renderAuthBar();
}

function showApp() {
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  const isAdmin = state.user.role_level === 1;
  const isAdminOrMgr = state.user.role_level <= 2;
  $$('.admin-only').forEach((el) => el.classList.toggle('hidden', !isAdmin));
  const newMeetingTab = $('[data-tab="new-meeting"]');
  if (newMeetingTab) newMeetingTab.classList.toggle('hidden', !isAdminOrMgr);
  renderAuthBar();
  loadMeetings().catch((err) => toast(err.message));
  loadDisclosures().catch((err) => toast(err.message));
}

async function login(email, password) {
  $('#login-error').classList.add('hidden');
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    state.user = data.user;
    showApp();
  } catch (err) {
    $('#login-error').textContent = err.message;
    $('#login-error').classList.remove('hidden');
  }
}

async function loadMeetings() {
  const data = await api('/api/meetings');
  state.meetings = data.meetings;
  const list = $('#meetings-list');
  if (state.meetings.length === 0) {
    list.innerHTML = '<p class="muted">No meetings yet.</p>';
    return;
  }
  if (!state.selectedMeetingId || !state.meetings.some((m) => m.id === state.selectedMeetingId)) {
    state.selectedMeetingId = state.meetings[0].id;
  }
  list.innerHTML = state.meetings
    .map(
      (m) => `
      <button class="meeting-item ${m.id === state.selectedMeetingId ? 'active' : ''}" data-id="${m.id}">
        <strong>${esc(m.title)}</strong>
        <small>${esc(m.meeting_date)} &bull; v${m.current_version} &bull; ${m.redaction_count} redaction(s)</small>
      </button>`
    )
    .join('');

  $$('.meeting-item').forEach((btn) =>
    btn.addEventListener('click', () => {
      state.selectedMeetingId = btn.dataset.id;
      loadMeetings();
    })
  );

  await loadMeetingDetail(state.selectedMeetingId);
}

async function loadMeetingDetail(meetingId) {
  const [view, versionsData] = await Promise.all([
    api(`/api/meetings/${meetingId}`),
    api(`/api/meetings/${meetingId}/versions`),
  ]);

  const m = view.minutes?.content || {};
  const perms = view.permissions;
  const redactions = view.minutes?.redactions || [];

  const redactionHtml = redactions.length
    ? `<div class="redaction-box">
        <strong>Detected Redactions (${redactions.length})</strong>
        ${redactions
          .map(
            (r) => `
          <div class="redaction-row">
            <div>
              <code>${esc(r.entity_type)}</code> on <code>${esc(r.field_path)}</code>
              &bull; ${r.redacted ? `<strong>${esc(r.masked_text)}</strong>` : '<span class="badge-ok">Visible to you</span>'}
            </div>
            ${
              r.redacted
                ? `<button class="btn small req-disclosure-btn" data-id="${r.id}">Request Disclosure</button>`
                : ''
            }
          </div>`
          )
          .join('')}
      </div>`
    : '';

  const actionRows = (m.action_items || []).length
    ? `<table><thead><tr><th>Task</th><th>Owner</th><th>Deadline</th></tr></thead><tbody>
        ${m.action_items
          .map((a) => `<tr><td>${esc(a.task)}</td><td>${esc(a.owner)}</td><td>${esc(a.deadline)}</td></tr>`)
          .join('')}
      </tbody></table>`
    : '<p class="muted">No action items.</p>';

  const versionsHtml = (versionsData.versions || [])
    .map(
      (v) => `
      <tr>
        <td><strong>v${v.version}</strong></td>
        <td>${esc(v.summary_note)}</td>
        <td>${esc(v.changed_by_name || '')}</td>
        <td>${esc(new Date(v.created_at).toLocaleString())}</td>
        <td>${
          perms.can_rollback && v.version !== view.minutes.version
            ? `<button class="btn small rollback-btn" data-v="${v.version}">Rollback</button>`
            : '<span class="muted">Current</span>'
        }</td>
      </tr>`
    )
    .join('');

  const itemIds = view.minutes?.item_ids || {};
  const snippet = (s) => esc(String(s || '').slice(0, 48));
  const fieldOptions = [
    `<option value="summary">Summary: ${snippet(m.summary)}</option>`,
    ...(m.discussions || []).map(
      (text, i) => `<option value="discussions:${esc(itemIds.discussions?.[i])}">Discussion ${i + 1}: ${snippet(text)}</option>`
    ),
    ...(m.decisions || []).map(
      (text, i) => `<option value="decisions:${esc(itemIds.decisions?.[i])}">Decision ${i + 1}: ${snippet(text)}</option>`
    ),
    ...(m.agenda_items || []).map(
      (text, i) => `<option value="agenda_items:${esc(itemIds.agenda_items?.[i])}">Agenda ${i + 1}: ${snippet(text)}</option>`
    ),
    ...(m.action_items || []).map(
      (a, i) => `<option value="action_items:${esc(itemIds.action_items?.[i])}.task">Action ${i + 1} task: ${snippet(a.task)}</option>`
    ),
  ].join('');

  const manualRedactionHtml = perms.can_redact_manually
    ? `<form id="manual-redaction-form" class="redaction-box stack">
        <strong>Manual Redaction (Admin)</strong>
        <div class="grid-2">
          <input id="mr-original" placeholder="Exact phrase to hide" required />
          <select id="mr-field" required>${fieldOptions}</select>
          <input id="mr-mask" value="[REDACTED - CONFIDENTIAL]" placeholder="Mask label" />
          <select id="mr-level">
            <option value="1">Sensitivity 1 (Admin/CEO only)</option>
            <option value="2">Sensitivity 2 (Manager+)</option>
            <option value="3">Sensitivity 3 (Staff+)</option>
          </select>
        </div>
        <button type="submit" class="btn small primary" style="align-self:start;">Add Manual Redaction</button>
      </form>`
    : '';

  const transcriptHtml = view.transcript
    ? `<h3>Raw Transcript (Level 1 Only)</h3>
       <ul>${view.transcript.map((t) => `<li><strong>${esc(t.speaker)} (${esc(t.start_time)}):</strong> ${esc(t.text)}</li>`).join('')}</ul>`
    : '<p class="muted"><em>Raw transcript and audio are restricted to Level 1 (Admin / CEO / Board).</em></p>';

  $('#meeting-detail').innerHTML = `
    <div class="detail-header">
      <div>
        <h2 style="margin:0;">${esc(m.title)}</h2>
        <small class="muted">Viewing as <strong>${esc(view.minutes?.access_tier)}</strong> &bull; Version <strong>v${view.minutes?.version}</strong></small>
      </div>
      <div class="actions-bar">
        <a class="btn small" target="_blank" href="/api/meetings/${meetingId}/export/html">Preview Print Layout</a>
        <a class="btn small primary" href="/api/meetings/${meetingId}/export/pdf">Download PDF</a>
      </div>
    </div>

    <div class="meta-grid">
      <div><strong>Date:</strong> ${esc(m.date)}</div>
      <div><strong>Venue:</strong> ${esc(m.venue)}</div>
      <div><strong>Attendees:</strong> ${esc((m.attendees || []).join(', ') || 'None')}</div>
      <div><strong>Apologies:</strong> ${esc((m.apologies || []).join(', ') || 'None')}</div>
      <div><strong>Next Meeting:</strong> ${esc(m.next_meeting_date || 'TBD')}</div>
      <div><strong>Audio:</strong> ${view.meeting.audio_path ? esc(view.meeting.audio_path) : 'Restricted'}</div>
    </div>

    ${redactionHtml}
    ${manualRedactionHtml}

    <h3>Summary</h3>
    <p>${esc(m.summary)}</p>

    ${(m.agenda_items || []).length ? `<h3>Agenda Items</h3><ul>${m.agenda_items.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>` : ''}
    ${(m.discussions || []).length ? `<h3>Discussions</h3><ul>${m.discussions.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>` : ''}

    <h3>Decisions Made</h3>
    ${(m.decisions || []).length ? `<ul>${m.decisions.map((i) => `<li>${esc(i)}</li>`).join('')}</ul>` : '<p class="muted">None recorded.</p>'}

    <h3>Action Items</h3>
    ${actionRows}

    ${transcriptHtml}

    <h3>Version History &amp; Rollback</h3>
    <table>
      <thead><tr><th>Version</th><th>Note</th><th>By</th><th>Timestamp</th><th>Action</th></tr></thead>
      <tbody>${versionsHtml}</tbody>
    </table>
    <p class="muted" style="font-size:12px;margin-top:12px;">PDF export currently uses a provisional layout placeholder until final layout reference pictures are supplied.</p>
  `;

  $$('.req-disclosure-btn').forEach((btn) =>
    btn.addEventListener('click', async () => {
      const reason = prompt('Enter justification for disclosure request (e.g., "Need for audit"):');
      if (!reason) return;
      try {
        await api('/api/disclosures', {
          method: 'POST',
          body: JSON.stringify({ redaction_id: btn.dataset.id, reason }),
        });
        toast('Disclosure request submitted to Admin.');
        loadDisclosures();
      } catch (err) {
        toast(err.message);
      }
    })
  );

  $$('.rollback-btn').forEach((btn) =>
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/meetings/${meetingId}/rollback`, {
          method: 'POST',
          body: JSON.stringify({ target_version: Number(btn.dataset.v) }),
        });
        toast(`Rolled back to v${btn.dataset.v}.`);
        loadMeetings();
      } catch (err) {
        toast(err.message);
      }
    })
  );

  const mrForm = $('#manual-redaction-form');
  if (mrForm) {
    mrForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api(`/api/meetings/${meetingId}/redactions`, {
          method: 'POST',
          body: JSON.stringify({
            original_text: $('#mr-original').value,
            field_path: $('#mr-field').value,
            masked_text: $('#mr-mask').value,
            sensitivity_level: Number($('#mr-level').value),
          }),
        });
        toast('Manual redaction added.');
        loadMeetings();
      } catch (err) {
        toast(err.message);
      }
    });
  }
}

async function loadDisclosures() {
  const data = await api('/api/disclosures');
  const rows = data.disclosures || [];
  const pendingCount = rows.filter((r) => r.status === 'pending').length;
  $('#disclosure-badge').textContent = String(pendingCount);

  if (rows.length === 0) {
    $('#disclosures-list').innerHTML = '<p class="muted">No disclosure requests yet.</p>';
    return;
  }

  const canApprove = state.user.role_level === 1;
  $('#disclosures-list').innerHTML = `
    <table>
      <thead><tr><th>Requester</th><th>Entity</th><th>Reason</th><th>Status</th><th>Expires</th><th>Actions</th></tr></thead>
      <tbody>
        ${rows
          .map(
            (r) => `
          <tr>
            <td>${esc(r.user_name)} (L${r.user_role_level})</td>
            <td><code>${esc(r.entity_type)}</code><br/><small>${esc(r.field_path)}</small></td>
            <td>${esc(r.reason)}</td>
            <td><span class="badge-${r.status === 'approved' ? 'ok' : r.status === 'pending' ? 'pending' : 'rejected'}">${esc(r.status)}</span></td>
            <td>${r.expires_at ? esc(new Date(r.expires_at).toLocaleString()) : '-'}</td>
            <td>${
              canApprove && r.status === 'pending'
                ? `<button class="btn small primary decide-btn" data-id="${r.id}" data-decision="approved">Approve 24h</button>
                   <button class="btn small danger decide-btn" data-id="${r.id}" data-decision="rejected">Reject</button>`
                : esc(r.approved_by_name || '-')
            }</td>
          </tr>`
          )
          .join('')}
      </tbody>
    </table>`;

  $$('.decide-btn').forEach((btn) =>
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/disclosures/${btn.dataset.id}/decide`, {
          method: 'POST',
          body: JSON.stringify({ decision: btn.dataset.decision, hours: 24 }),
        });
        toast(`Disclosure ${btn.dataset.decision}.`);
        loadDisclosures();
        if (state.selectedMeetingId) loadMeetingDetail(state.selectedMeetingId);
      } catch (err) {
        toast(err.message);
      }
    })
  );
}

async function loadAudit() {
  try {
    const data = await api('/api/audit-logs');
    const rows = data.audit_logs || [];
    $('#audit-list').innerHTML = `
      <table>
        <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Details</th></tr></thead>
        <tbody>
          ${rows
            .map(
              (a) => `
            <tr>
              <td>${esc(new Date(a.created_at).toLocaleString())}</td>
              <td>${esc(a.actor_name)}</td>
              <td><code>${esc(a.action)}</code></td>
              <td>${esc(a.resource_type)}</td>
              <td><small>${esc(JSON.stringify(a.metadata || {}))}</small></td>
            </tr>`
            )
            .join('')}
        </tbody>
      </table>`;
  } catch (err) {
    $('#audit-list').innerHTML = `<p class="error">${esc(err.message)}</p>`;
  }
}

// Event bindings
$$('.demo-btn').forEach((btn) =>
  btn.addEventListener('click', () => login(btn.dataset.email, 'password123'))
);

$('#login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  login($('#login-email').value, $('#login-password').value);
});

$$('.tab').forEach((tab) =>
  tab.addEventListener('click', () => {
    $$('.tab').forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    $$('.tab-panel').forEach((p) => p.classList.add('hidden'));
    $(`#tab-${tab.dataset.tab}`).classList.remove('hidden');
    if (tab.dataset.tab === 'disclosures') loadDisclosures();
    if (tab.dataset.tab === 'audit') loadAudit();
  })
);

$('#meeting-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const transcript = $('#m-transcript')
    .value.split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line, i) => {
      const parts = line.split('|').map((s) => s.trim());
      if (parts.length >= 3) return { speaker: parts[0], start_time: parts[1], text: parts.slice(2).join(' | ') };
      return { speaker: `Speaker ${i + 1}`, start_time: `00:${String(i * 15).padStart(2, '0')}`, text: line };
    });

  try {
    const res = await api('/api/meetings', {
      method: 'POST',
      body: JSON.stringify({
        title: $('#m-title').value,
        meeting_date: $('#m-date').value,
        venue: $('#m-venue').value,
        next_meeting: $('#m-next').value || null,
        attendees: $('#m-attendees').value.split(',').map((s) => s.trim()).filter(Boolean),
        apologies: $('#m-apologies').value.split(',').map((s) => s.trim()).filter(Boolean),
        transcript,
      }),
    });
    state.selectedMeetingId = res.meeting.id;
    toast('Meeting created and auto-redacted.');
    $$('.tab')[0].click();
    loadMeetings();
  } catch (err) {
    toast(err.message);
  }
});

// Boot
(async function init() {
  try {
    const data = await api('/api/me');
    state.user = data.user;
    showApp();
  } catch {
    showLogin();
  }
})();
