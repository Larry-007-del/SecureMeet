-- SecureMeet Production PostgreSQL Schema
-- Hardened with soft deletes, immutability triggers, hash-chained audit logs,
-- blind-index redaction dedupe, stable item UUID paths, and token revocation.

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY,
    name            TEXT NOT NULL,
    email           TEXT UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    role_level      SMALLINT NOT NULL CHECK (role_level BETWEEN 1 AND 4),
    role_name       TEXT NOT NULL,
    department      TEXT NOT NULL,
    archived_at     TIMESTAMPTZ,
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
    status          TEXT NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft', 'uploaded', 'transcribing', 'summarized', 'finalized')),
    created_by      UUID REFERENCES users(id) ON DELETE RESTRICT,
    archived_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS transcripts (
    id              UUID PRIMARY KEY,
    meeting_id      UUID NOT NULL REFERENCES meetings(id) ON DELETE RESTRICT,
    speaker         TEXT NOT NULL,
    text            TEXT NOT NULL,
    start_time      TEXT NOT NULL,
    seq             INTEGER NOT NULL CHECK (seq >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS minutes (
    id                      UUID PRIMARY KEY,
    meeting_id              UUID NOT NULL UNIQUE REFERENCES meetings(id) ON DELETE RESTRICT,
    version                 INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    content                 JSONB NOT NULL, -- array items contain stable { id, ... } UUIDs
    active_redaction_ids    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by              UUID REFERENCES users(id) ON DELETE RESTRICT,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS minutes_versions (
    id              UUID PRIMARY KEY,
    minute_id       UUID NOT NULL REFERENCES minutes(id) ON DELETE RESTRICT,
    version         INTEGER NOT NULL CHECK (version >= 1),
    content         JSONB NOT NULL,
    redaction_ids   JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary_note    TEXT NOT NULL DEFAULT '',
    diff            JSONB NOT NULL DEFAULT '{}'::jsonb,
    changed_by      UUID REFERENCES users(id) ON DELETE RESTRICT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (minute_id, version)
);

CREATE TABLE IF NOT EXISTS redactions (
    id                  UUID PRIMARY KEY,
    minute_id           UUID NOT NULL REFERENCES minutes(id) ON DELETE RESTRICT,
    entity_type         TEXT NOT NULL,
    original_text_enc   TEXT NOT NULL, -- AES-256-GCM JSON envelope (v, kid, iv, tag, data)
    original_text_hmac  TEXT NOT NULL, -- HKDF-derived HMAC-SHA256 blind index for dedupe
    key_id              TEXT NOT NULL DEFAULT 'env-v1',
    masked_text         TEXT NOT NULL,
    field_path          TEXT NOT NULL, -- e.g. discussions:<uuid> or action_items:<uuid>.task
    sensitivity_level   SMALLINT NOT NULL CHECK (sensitivity_level BETWEEN 1 AND 3),
    source              TEXT NOT NULL DEFAULT 'auto' CHECK (source IN ('auto', 'manual')),
    created_by          UUID REFERENCES users(id) ON DELETE RESTRICT,
    archived_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS disclosure_requests (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    redaction_id    UUID NOT NULL REFERENCES redactions(id) ON DELETE RESTRICT,
    reason          TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    approved_by     UUID REFERENCES users(id) ON DELETE RESTRICT,
    revoked_by      UUID REFERENCES users(id) ON DELETE RESTRICT,
    decision_note   TEXT,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id              UUID PRIMARY KEY,
    prev_hash       TEXT NOT NULL,
    entry_hash      TEXT NOT NULL,
    actor_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_name      TEXT,
    action          TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti             UUID PRIMARY KEY,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Hot-path indexes
CREATE INDEX IF NOT EXISTS idx_transcripts_meeting_seq
    ON transcripts (meeting_id, seq);

CREATE INDEX IF NOT EXISTS idx_redactions_minute
    ON redactions (minute_id) WHERE archived_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_redactions_minute_hmac
    ON redactions (minute_id, original_text_hmac);

CREATE INDEX IF NOT EXISTS idx_disclosures_user_status
    ON disclosure_requests (user_id, status);

CREATE INDEX IF NOT EXISTS idx_disclosures_redaction
    ON disclosure_requests (redaction_id);

CREATE INDEX IF NOT EXISTS idx_audit_created_at
    ON audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_resource
    ON audit_logs (resource_type, resource_id);

CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires
    ON revoked_tokens (expires_at);

-- Enforce append-only immutability on minutes_versions and audit_logs
CREATE OR REPLACE FUNCTION prevent_row_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Table % is append-only; % operations are forbidden.', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_minutes_versions_immutable ON minutes_versions;
CREATE TRIGGER trg_minutes_versions_immutable
    BEFORE UPDATE OR DELETE ON minutes_versions
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();
