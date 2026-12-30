# Database Schema

This document sketches the relational PostgreSQL schema for **SecureMeet**, extending a standard transcription/RBAC schema with redaction, controlled disclosure, and version rollback tables.

## Entity Overview

```mermaid
erDiagram
    USERS ||--o{ MINUTES : creates
    USERS ||--o{ DISCLOSURE_REQUESTS : requests
    USERS ||--o{ DISCLOSURE_REQUESTS : approves
    MEETINGS ||--o{ TRANSCRIPTS : has
    MEETINGS ||--o{ MINUTES : produces
    MINUTES ||--o{ MINUTES_VERSIONS : tracks
    MINUTES ||--o{ REDACTIONS : contains
    REDACTIONS ||--o{ DISCLOSURE_REQUESTS : targets
```

## Core Tables

### `users`
Stores organizational identity and clearance level.
- `id` — Primary key
- `name` — Display name
- `role_level` — Access tier (`1`: Admin/CEO/Board, `2`: Manager/HOD, `3`: Staff/Member, `4`: Guest/Intern)
- `department` — Organizational unit

### `meetings`
Tracks each recorded or uploaded meeting.
- `id` — Primary key
- `title` — Meeting title
- `date` — Meeting timestamp/date
- `audio_path` — Path to encrypted audio file (AES-256)
- `status` — Processing state (e.g., `uploaded`, `transcribing`, `summarized`, `finalized`)

### `transcripts`
Stores diarized speech-to-text segments.
- `meeting_id` — Foreign key → `meetings.id`
- `speaker` — Diarized speaker label (e.g., `Speaker 1`)
- `text` — Utterance text
- `timestamp` — Time offset within the recording

### `minutes`
Stores the active structured minutes document for a meeting.
- `meeting_id` — Foreign key → `meetings.id`
- `version` — Current active version number
- `content` — Structured minutes payload (agenda, summary, decisions, action items, next meeting date)
- `created_by` — Foreign key → `users.id`

## Novel Contribution Tables

### `redactions`
Stores both the encrypted original text and the masked replacement, tagged by sensitivity level.
- `minute_id` — Foreign key → `minutes.id`
- `original_text` — Encrypted unredacted snippet (visible to Level 1 or active approved disclosure)
- `masked_text` — Safe replacement (e.g., `[REDACTED - CONFIDENTIAL]` or `[HIDDEN - LEVEL 3+]`)
- `sensitivity_level` — Minimum clearance level required to view `original_text`

### `disclosure_requests`
Manages the approval workflow for temporary access to redacted content.
- `user_id` — Foreign key → `users.id` (requester)
- `redaction_id` — Foreign key → `redactions.id`
- `reason` — Justification provided by the requester (e.g., `"Need for audit"`)
- `status` — Request state (`pending`, `approved`, `rejected`, `expired`)
- `approved_by` — Foreign key → `users.id` (Admin / CEO approver)
- `expiry` / `expires_at` — Timestamp when temporary access automatically ends (e.g., +24 hours)

### `minutes_versions`
Enables history inspection and one-click rollback.
- `minute_id` — Foreign key → `minutes.id`
- `version` — Sequential version label (`v1`, `v2`, `v3`, ...)
- `changed_by` — Foreign key → `users.id`
- `diff` — Snapshot or diff of changes for rollback restoration
- `created_at` — Timestamp of the edit

## Audit Logging

All sensitive events should be recorded in an append-only audit trail (reusing TranscrIA's GDPR/audit log where available):
- Who viewed which meeting/minutes version
- Who created or modified a redaction or minutes version
- Who rolled back a version and from/to which version number
- Who requested, approved, rejected, or accessed a time-bound disclosure
