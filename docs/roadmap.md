# Implementation Roadmap

## Phase 1: Foundation (Fork TranscrIA)
- Fork **TranscrIA** as the core repository backbone.
- Verify Docker, Flask, and PostgreSQL local setup.
- Validate existing modules:
  - Audio ingestion & preflight (SNR, clipping, VAD)
  - Whisper / `faster-whisper` transcription & `pyannote` diarization
  - Structured Word minutes export
  - Existing RBAC and audit trail

## Phase 2: Redaction Layer
- Integrate **Microsoft Presidio** (or equivalent `pii-protect` pipeline) after transcription.
- Define entity recognizers and tags for:
  - `SALARY`
  - `CONTRACT_AMOUNT`
  - `PERSON_NAME`
  - `LEGAL_ISSUE`
  - Passwords and confidential secrets
- Implement dual-storage in `redactions` (AES-256 encrypted `original_text` + `masked_text`).
- Add manual redaction UI so admins can highlight and mask arbitrary text.

## Phase 3: Content-Aware Hierarchy (RBAC Levels 1–4)
- Extend TranscrIA's roles with `role_level` (1–4) and `sensitivity_level` checks:
  - **Level 1 (Admin / CEO / Board):** Full unredacted transcript, minutes, and audio.
  - **Level 2 (Manager / HOD):** Full minutes with financial/HR secrets redacted.
  - **Level 3 (Staff / Member):** Summary minutes only; sensitive details hidden.
  - **Level 4 (Guest / Intern):** Public decisions and action items only; no audio.

## Phase 4: Controlled Disclosure & Version Rollback
- Build the `disclosure_requests` table and API endpoints (submit, list, approve/reject).
- Issue time-bound access tokens (e.g., 24-hour expiry) on approval and revoke automatically on expiry.
- Build the `minutes_versions` table and one-click rollback endpoint to restore previous versions.
- Ensure every view, edit, rollback, and disclosure action writes to the audit trail.

## Phase 5: Report & Viva Framing
- Clearly distinguish upstream infrastructure from original work:
  > *"TranscrIA provides transcription and RBAC. The novel contribution is hierarchical redaction with audited, time-bound disclosure and version rollback."*
- Prepare demo scenarios comparing the same meeting view across Levels 1–4, plus a live disclosure approval and rollback.
