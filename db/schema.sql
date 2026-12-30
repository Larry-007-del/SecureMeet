-- SecureMeet PostgreSQL Schema
-- Mirrors the in-app storage layer for production PostgreSQL deployment.

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY,
    name            TEXT NOT NULL,
    email           TEXT UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    role_level      SMALLINT NOT NULL CHECK (role_level BETWEEN 1 AND 4),
    role_name       TEXT NOT NULL, -- Admin/CEO, Manager/HOD, Staff/Member, Guest/Intern
    department      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS meetings (
    id              UUID PRIMARY KEY,
    title           TEXT NOT NULL,
    meeting_date    DATE NOT NULL,
    venue           TEXT NOT NULL,
    attendees       JSONB NOT NULL DEFAULT '[]'::jsonb,
    apologies       JSONB NOT NULL DEFAULT '[]'::jsonb,
    next_meeting    DATE,
    audio_path      TEXT,
    status          TEXT NOT NULL DEFAULT 'draft',
    created_by      UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transcripts (
    id              UUID PRIMARY KEY,
    meeting_id      UUID NOT NULL REFERENCES meetings(id) ON DELETE CASCADE,
    speaker         TEXT NOT NULL,
    text            TEXT NOT NULL,
    start_time      TEXT NOT NULL,
    seq             INTEGER NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS minutes (
    id              UUID PRIMARY KEY,
    meeting_id      UUID NOT NULL UNIQUE REFERENCES meetings(id) ON DELETE CASCADE,
    version         INTEGER NOT NULL DEFAULT 1,
    content         JSONB NOT NULL,
    created_by      UUID REFERENCES users(id),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS minutes_versions (
    id              UUID PRIMARY KEY,
    minute_id       UUID NOT NULL REFERENCES minutes(id) ON DELETE CASCADE,
    version         INTEGER NOT NULL,
    content         JSONB NOT NULL,
    summary_note    TEXT NOT NULL DEFAULT '',
    diff            JSONB NOT NULL DEFAULT '{}'::jsonb,
    changed_by      UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (minute_id, version)
);

CREATE TABLE IF NOT EXISTS redactions (
    id                  UUID PRIMARY KEY,
    minute_id           UUID NOT NULL REFERENCES minutes(id) ON DELETE CASCADE,
    entity_type         TEXT NOT NULL, -- SALARY, CONTRACT_AMOUNT, PASSWORD, LEGAL_ISSUE, etc.
    original_text_enc   TEXT NOT NULL, -- AES-256-GCM encrypted payload
    masked_text         TEXT NOT NULL, -- e.g. [REDACTED - CONFIDENTIAL]
    field_path          TEXT NOT NULL, -- e.g. discussions[0]
    sensitivity_level   SMALLINT NOT NULL CHECK (sensitivity_level BETWEEN 1 AND 3),
    source              TEXT NOT NULL DEFAULT 'auto', -- auto | manual
    created_by          UUID REFERENCES users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS disclosure_requests (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id),
    redaction_id    UUID NOT NULL REFERENCES redactions(id) ON DELETE CASCADE,
    reason          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    approved_by     UUID REFERENCES users(id),
    decision_note   TEXT,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id              UUID PRIMARY KEY,
    actor_id        UUID REFERENCES users(id),
    actor_name      TEXT,
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
