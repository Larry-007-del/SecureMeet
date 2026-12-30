# SecureMeet: Confidential Meeting Minutes Generator

SecureMeet is a speech-to-text, structured meeting minutes, and **role-based redaction** system designed for organizations that record sensitive meetings. It automatically transcribes meeting audio, fills a structured minutes template, masks confidential entities based on organizational hierarchy, supports version rollback with a full audit trail, and enforces an approval-based disclosure workflow.

## The Problem

Standard transcription tools (such as Otter.ai) treat every meeting participant equally. In practice, organizations record meetings where:

- Interns and guests should see decisions and action items, not salary negotiations or internal deliberations.
- Managers need operational context, not board-level secrets or sensitive HR/legal figures.
- Admins and executives need the full, unredacted record with accountability for every view, edit, and disclosure.

## Core Features

1. **Recording & Transcription**
   - Upload audio or record live in-app.
   - Transcribe with Whisper / `faster-whisper` or Google Speech-to-Text.
   - Speaker diarization (`Speaker 1`, `Speaker 2`, etc.) with line-level timestamps.
2. **Structured Minutes Generation**
   - Template-driven LLM/NLP summarization producing:
     - Meeting Title, Date, Venue, Attendees, Apologies
     - Agenda Items
     - Discussions (Summary)
     - Decisions Made
     - Action Items (`[Task, Owner, Deadline]`)
     - Next Meeting Date
3. **Automatic & Manual Redaction (Masking)**
   - Auto-detect sensitive entities such as salaries, contract amounts, passwords, personal names, company secrets, and legal issues.
   - Replace sensitive spans with `[REDACTED - CONFIDENTIAL]` or `[HIDDEN - LEVEL 3+]`.
   - Manual admin redaction: highlight and mask any sentence directly.
   - Example:
     > **Original:** "We will cut 20 staff in Finance in January, budget is 500k."  
     > **Staff view:** "We will [REDACTED] in Finance in January, budget is [REDACTED]."
4. **Hierarchy-Based Access Control (Levels 1–4)**
   | Role | Access Level | What They See |
   | --- | --- | --- |
   | Admin / CEO / Board | Level 1 | Full unredacted transcript + full minutes + audio |
   | Manager / HOD | Level 2 | Full minutes with financial / HR secrets redacted |
   | Staff / Member | Level 3 | Summary minutes only, all sensitive details hidden |
   | Guest / Intern | Level 4 | Public decisions + action items only, no audio |
5. **Rollback & Version Control**
   - Every edit creates a new version (`v1`, `v2`, `v3`, ...).
   - Tracks who changed what and when.
   - One-click rollback to any previous version if a disclosure was made in error.
   - Audit log covering views, edits, and disclosure requests.
6. **Controlled Disclosure Workflow**
   1. A user clicks **Request Disclosure** on a redacted item.
   2. The user supplies a justification (e.g., `"Need for audit"`).
   3. The request is routed to Admin / CEO.
   4. Admin approves or rejects the request.
   5. On approval, temporary access is granted (e.g., 24 hours) and logged in the audit trail.

## Quick Start (Working MVP)

The MVP runs on **Node.js >= 20** with zero external dependencies (using `node:crypto` AES-256-GCM encryption, HS256 JWT auth, and a JSON store mirroring [db/schema.sql](db/schema.sql)):

```bash
npm start
# Open http://localhost:3000
```

Run the automated test suite:

```bash
npm test
```

### Demo Accounts (password: `password123`)

| Role Level | Role | Email |
| --- | --- | --- |
| Level 1 | Admin / CEO / Board | `admin@securemeet.local` |
| Level 2 | Manager / HOD | `manager@securemeet.local` |
| Level 3 | Staff / Member | `staff@securemeet.local` |
| Level 4 | Guest / Intern | `guest@securemeet.local` |

### PDF Output Layout

PDF export (`/api/meetings/:id/export/pdf`) and print preview (`/api/meetings/:id/export/html`) are wired through the pluggable module [src/pdf-layout.js](src/pdf-layout.js). The current template is a provisional placeholder; final branding, headers, and visual styling will be updated once the layout reference pictures are provided.

## Documentation

- [Architecture & Backbone Strategy](docs/architecture.md) — System architecture, TranscrIA comparison, and reverse-engineering plan.
- [Database Schema](docs/database-schema.md) — Core entities, redaction, disclosure, and versioning tables.
- [Implementation Roadmap](docs/roadmap.md) — Recommended phases and when to consider MoM AI instead.

## Recommended Backbone

SecureMeet is designed to build on top of **TranscrIA** for audio ingestion, Whisper transcription, speaker diarization, structured Word minutes generation, Flask + PostgreSQL + Docker setup, and existing RBAC/audit logging.

The **novel contribution** of SecureMeet is adding:
- **Redaction Layer** (Presidio / `pii-protect` inspired entity masking)
- **Content-Aware Hierarchy Layer** (sensitivity levels on redactions)
- **Audited Disclosure & Rollback Layer** (time-bound approval tokens and `minutes_versions` restore)

> *TranscrIA provides transcription and RBAC. The novel contribution is hierarchical redaction with audited, time-bound disclosure and version rollback.*
