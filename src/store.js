import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_DB_PATH = path.resolve(process.cwd(), 'data', 'securemeet.json');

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
  };
}

/**
 * Lightweight atomic JSON store matching the PostgreSQL schema in db/schema.sql.
 * Can be swapped for a pg client adapter without changing service logic.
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
    fs.mkdirSync(dir, { recursive: true });
    const tempPath = `${this.filePath}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tempPath, this.filePath);
  }

  reset() {
    this.state = emptyState();
    this.save();
  }
}
