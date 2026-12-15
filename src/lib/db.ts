import { createHmac, createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

export const dataDir = process.env.DATA_DIR ?? join(process.cwd(), "data");
mkdirSync(dataDir, { recursive: true });

/** Tests replace `now`; nothing in the app or API can. */
export const clock = { now: () => Date.now() };
export const MIN = 60_000;
export const HOUR = 60 * MIN;
export const DAY = 24 * HOUR;

const secretPath = join(dataDir, "secret");
if (!existsSync(secretPath)) {
  try {
    writeFileSync(secretPath, randomBytes(32).toString("hex"), { mode: 0o600, flag: "wx" });
  } catch {
    /* another process created it first */
  }
}
const secret = readFileSync(secretPath, "utf8");
/** Raw tokens and links are derived when needed, so only their hashes are ever stored. */
export const derive = (...parts: (string | number)[]) =>
  createHmac("sha256", secret).update(JSON.stringify(parts)).digest("base64url");
export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
export const newId = (prefix: string) => `${prefix}_${randomBytes(8).toString("hex")}`;

export const db = new DatabaseSync(join(dataDir, "app.db"));
db.exec("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;");
// Databases made before the two portals have sessions with no portal. Drop them: people just sign in again.
const sessionColumns = db.prepare("PRAGMA table_info(sessions)").all() as { name: string }[];
if (sessionColumns.length && !sessionColumns.some((c) => c.name === "portal")) db.exec("DROP TABLE sessions");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, title TEXT NOT NULL, roles TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY, portal TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id), device_id TEXT, device_kind TEXT, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, origin TEXT NOT NULL, device_state TEXT NOT NULL,
  agent_id TEXT, claim TEXT NOT NULL, contact_channel TEXT, action TEXT NOT NULL, action_detail TEXT,
  callback_offered TEXT, pressure TEXT NOT NULL, unavailable TEXT NOT NULL, notes TEXT NOT NULL,
  band TEXT NOT NULL, state TEXT NOT NULL, id_method TEXT, round INTEGER NOT NULL DEFAULT 1,
  round_started_at INTEGER NOT NULL, first_step_at INTEGER, refused_at INTEGER,
  account_cleared INTEGER NOT NULL DEFAULT 0, linked TEXT NOT NULL DEFAULT '[]', created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS requests_account ON requests(account_id, created_at);
CREATE INDEX IF NOT EXISTS requests_channel ON requests(contact_channel, created_at);
CREATE TABLE IF NOT EXISTS risk_assessments (
  id INTEGER PRIMARY KEY, request_id TEXT NOT NULL REFERENCES requests(id), score INTEGER NOT NULL, band TEXT NOT NULL,
  signals TEXT NOT NULL, tripwires TEXT NOT NULL, policy_version INTEGER NOT NULL, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS assessments_request ON risk_assessments(request_id);
CREATE TABLE IF NOT EXISTS verification_steps (
  id INTEGER PRIMARY KEY, request_id TEXT NOT NULL REFERENCES requests(id), round INTEGER NOT NULL, kind TEXT NOT NULL,
  channel_label TEXT, status TEXT NOT NULL, invited TEXT NOT NULL DEFAULT '[]', performed_by TEXT, document_type TEXT, started_at INTEGER NOT NULL, completed_at INTEGER
);
CREATE INDEX IF NOT EXISTS steps_request ON verification_steps(request_id, round);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES requests(id), round INTEGER NOT NULL, kind TEXT NOT NULL,
  account_id TEXT NOT NULL, action TEXT NOT NULL, assigned_to TEXT, backup_id TEXT, status TEXT NOT NULL,
  decided_by TEXT, created_at INTEGER NOT NULL, decided_at INTEGER
);
CREATE INDEX IF NOT EXISTS approvals_request ON approvals(request_id, round);
CREATE TABLE IF NOT EXISTS action_tokens (
  id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL REFERENCES requests(id), account_id TEXT NOT NULL,
  action TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, cancelled_at INTEGER
);
CREATE INDEX IF NOT EXISTS tokens_request ON action_tokens(request_id);
CREATE TABLE IF NOT EXISTS delivery_links (
  id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, request_id TEXT NOT NULL REFERENCES requests(id), token_id TEXT NOT NULL,
  account_id TEXT NOT NULL, action TEXT NOT NULL, channel TEXT NOT NULL, device_id TEXT,
  expires_at INTEGER NOT NULL, used_at INTEGER, cancelled_at INTEGER
);
CREATE INDEX IF NOT EXISTS links_request ON delivery_links(request_id);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, channel TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL,
  request_id TEXT, link_id TEXT, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS notifications_user ON notifications(user_id, at);
CREATE TABLE IF NOT EXISTS request_messages (
  id INTEGER PRIMARY KEY, request_id TEXT NOT NULL REFERENCES requests(id), body TEXT NOT NULL, at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS message_images (
  message_id INTEGER PRIMARY KEY REFERENCES request_messages(id), type TEXT NOT NULL, data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_request ON request_messages(request_id);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, account_id TEXT, request_id TEXT, channel TEXT, summary TEXT NOT NULL,
  freezes INTEGER NOT NULL, status TEXT NOT NULL, opened_at INTEGER NOT NULL,
  resolved_by TEXT, resolved_at INTEGER, confirm_method TEXT, findings TEXT
);
CREATE INDEX IF NOT EXISTS incidents_account ON incidents(account_id, status);
CREATE TABLE IF NOT EXISTS policies (
  version INTEGER PRIMARY KEY, settings TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL,
  proposed_by TEXT NOT NULL, proposed_at INTEGER NOT NULL, decided_by TEXT, decided_at INTEGER
);
CREATE TABLE IF NOT EXISTS cursors (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, type TEXT NOT NULL, account_id TEXT, request_id TEXT,
  simulated INTEGER NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_rate ON audit_events(type, actor, at);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
`);

type Params = SQLInputValue[];
export const all = <T>(sql: string, ...p: Params) => db.prepare(sql).all(...p) as T[];
export const get = <T>(sql: string, ...p: Params) => db.prepare(sql).get(...p) as T | undefined;
export const run = (sql: string, ...p: Params) => Number(db.prepare(sql).run(...p).changes);
export function insert(table: string, row: Record<string, SQLInputValue>) {
  const keys = Object.keys(row);
  db.prepare(`INSERT INTO ${table} (${keys.join(",")}) VALUES (${keys.map(() => "?").join(",")})`).run(...Object.values(row));
}

let depth = 0;
/** Synchronous only: an await inside would let another request join the transaction. */
export function tx<T>(fn: () => T): T {
  if (depth > 0) return fn();
  db.exec("BEGIN IMMEDIATE");
  depth++;
  try {
    const out = fn();
    db.exec("COMMIT");
    return out;
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  } finally {
    depth--;
  }
}
