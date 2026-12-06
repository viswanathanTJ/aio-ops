import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';

// The trigger exactly as `crates/db/migrations/0001_init.sql` creates it (F16): keep the two in step.
const NO_UPDATE_TRIGGER = `CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;`;

/**
 * Edits one audit row behind the server's back, the way someone with file access could: the
 * no-update trigger is dropped, the row's summary rewritten, and the trigger put back. The hash
 * chain then no longer matches the row. The log has a no-delete trigger as well, so tampering is
 * by UPDATE.
 */
export function tamperAuditRow(dataDir: string, seq: number): void {
  const db = new DatabaseSync(path.join(dataDir, 'aio-ops.db'));
  try {
    // The running server holds the database too: wait for its write lock rather than fail.
    db.exec('PRAGMA busy_timeout = 5000');
    db.exec('DROP TRIGGER IF EXISTS audit_no_update');
    let changed: number | bigint = 0;
    try {
      changed = db.prepare(`UPDATE audit_log SET summary = '{"tampered":true}' WHERE seq = ?`).run(seq).changes;
    } finally {
      // Whatever happened to the UPDATE, the log must not be left without its trigger.
      db.exec(NO_UPDATE_TRIGGER);
    }
    if (Number(changed) !== 1) throw new Error(`no audit row with seq ${seq}`);
  } finally {
    db.close();
  }
}
