import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DB_PATH = path.resolve(__dirname, '..', 'data', 'securemeet.json');

export function emptyState() {
  return {
    users: [],
    meetings: [],
    transcripts: [],
    minutes: [],
    minutes_versions: [],
    redactions: [],
    disclosure_requests: [],
    audit_logs: [],
    revoked_tokens: [],
  };
}

/**
 * Atomic JSON store matching db/schema.sql.
 * Uses unique temp files and 0600 permissions to reduce write races and exposure.
 */
export class JsonStore {
  constructor(filePath = DEFAULT_DB_PATH) {
    this.filePath = filePath;
    this.state = emptyState();
    this.load();
  }

  load() {
    if (fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      this.state = { ...emptyState(), ...JSON.parse(raw) };
    } else {
      this.save();
    }
  }

  save() {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tempPath = `${this.filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(this.state, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.renameSync(tempPath, this.filePath);
  }

  reset() {
    this.state = emptyState();
    this.save();
  }
}
