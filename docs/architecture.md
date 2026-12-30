# Architecture & Backbone Strategy

## High-Level System Architecture

```mermaid
flowchart LR
    A[Audio Input<br/>Live Record / Upload] --> B[Audio Preflight<br/>SNR, Clipping, VAD]
    B --> C[STT & Diarization<br/>Whisper + pyannote]
    C --> D[Redaction Layer<br/>Presidio / pii-protect]
    C --> E[LLM Summarization<br/>Templated Minutes]
    D --> F[(PostgreSQL<br/>Encrypted Originals + Masked Text)]
    E --> F
    F --> G[Hierarchy Access Control<br/>Levels 1–4]
    G --> H[Client UI<br/>React / Next.js or Flutter]
    F --> I[Disclosure & Rollback<br/>Approvals, TTL Tokens, Versions]
    I --> G
```

### Target Technology Stack

| Layer | Planned Technologies |
| --- | --- |
| **Frontend** | React / Next.js (web) or Flutter (mobile recording) |
| **Backend** | Flask (via TranscrIA backbone), or Node.js / Python FastAPI |
| **Database** | PostgreSQL (users, minutes, redactions, versions, audit logs) |
| **STT & Diarization** | OpenAI Whisper / `faster-whisper` (offline) or AssemblyAI + `pyannote` |
| **Summarization** | LLM API or local model |
| **Storage** | Encrypted audio and transcripts (AES-256) |
| **Auth** | JWT + Role-Based Access Control (RBAC) |
| **Redaction** | Microsoft Presidio / `pii-protect` pattern |

## Backbone Evaluation

SecureMeet has three hard problem areas:
1. Transcription + structured minutes
2. Roles + audit trail
3. Redaction + disclosure + rollback (the novel contribution)

| Feature Needed | TranscrIA | MoM AI (`LLM-Minutes-of-Meeting`) | Backchannel |
| --- | :---: | :---: | :---: |
| Recording + Transcription | Yes | Yes | Yes |
| Speaker Diarization | Yes | Yes | Yes |
| Structured Minutes (Word) | Yes | Yes | Yes |
| Multi-user + Roles | **Yes** | No | No |
| Audit Trail / GDPR Log | **Yes** | No | No |
| Flask + PostgreSQL backend | **Yes** | Yes | No |
| Human-in-the-loop correction | **Yes** | No | No |
| Redaction / PII Shield | No | No | **Yes** |
| Disclosure Workflow | No | No | No |
| Rollback / Versions | No | No | No |

### Why TranscrIA Wins

Starting from MoM AI requires building users, roles, permissions, and audit logs from scratch. Starting from **TranscrIA** preserves 70% of the foundational work so development focuses on redaction, hierarchical visibility, disclosure approvals, and version rollback.

## How to Adapt TranscrIA

### 1. Keep As-Is
- Audio ingestion and preflight (SNR, clipping, VAD)
- STT engine (Whisper / `faster-whisper`)
- Diarization (`pyannote`)
- LLM summarization to structured Word minutes
- Flask + PostgreSQL + Docker setup
- Existing Role-Based Access Control and Audit Trail

### 2. Add Three New Layers

#### A. Redaction Layer (inspired by Backchannel + Presidio)
- Run Presidio / `pii-protect` after transcription.
- Auto-tag sensitive categories: `SALARY`, `CONTRACT_AMOUNT`, `PERSON_NAME`, `LEGAL_ISSUE`.
- Store two versions in the database: encrypted `original_text` and `masked_text`.

#### B. Hierarchy Layer (extend TranscrIA's roles)
- Make existing roles content-aware using `redactions.sensitivity_level`:
  - **Level 1 (Admin / CEO):** Sees `original_text`.
  - **Level 2 (Manager / HOD):** Sees `masked_text` with Level 3+ secrets hidden.
  - **Level 3 (Staff / Member):** Sees summary minutes only.
  - **Level 4 (Guest / Intern):** Sees public decisions and action items only.

#### C. Disclosure + Rollback Layer (original contribution)
- `disclosure_requests`: tracks requester, target redaction, reason, approval status, approver, and expiration (`expires_at`).
- On admin approval, issue a temporary token allowing the user to view `original_text` for a bounded window (e.g., 24 hours), logged to the audit trail.
- `minutes_versions`: stores `v1`, `v2`, `v3`, author, and diff. Rollback restores a previous `minutes_versions` row.

## When to Consider MoM AI Instead

Use **MoM AI** (`inboxpraveen/LLM-Minutes-of-Meeting`) as a lighter alternative if:
- Less than 4 weeks remain for delivery.
- You are not comfortable with Flask / Docker.
- The goal is a lightweight working demo rather than a production-grade system.
- You need to explain every line of code directly during a viva.

*Note:* TranscrIA is heavier (GPU queue, Demucs, multiple STT backends), which can make full-stack walkthroughs harder if you did not author the underlying pipeline.
