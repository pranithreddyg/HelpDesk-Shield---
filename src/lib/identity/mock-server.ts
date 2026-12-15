// The mock identity server: its own database file, its own field names, its own change log.
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { clock, dataDir, newId } from "../db.ts";
import { ACTION_LABEL } from "../types.ts";
import { IdentityUnavailable, type Change } from "./types.ts";

export const identityPath = join(dataDir, "identity.db");

export const MOCK_SCHEMA = `
CREATE TABLE IF NOT EXISTS employees (
  emp_no TEXT PRIMARY KEY, display_name TEXT NOT NULL, dept TEXT, job_title TEXT, hired_on TEXT, emp_status TEXT,
  mgr_no TEXT, is_admin INTEGER, changed_at INTEGER, unlocked_at INTEGER, pwd_reset_at INTEGER, mfa_reset_at INTEGER, entitlements TEXT
);
CREATE TABLE IF NOT EXISTS contacts (
  id TEXT PRIMARY KEY, emp_no TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, value TEXT NOT NULL,
  verified INTEGER NOT NULL, changed_at INTEGER, device_id TEXT
);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, emp_no TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, enrolled_at INTEGER, last_seen INTEGER, lost INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth_events (
  emp_no TEXT PRIMARY KEY, last_login_location TEXT, usual_location TEXT, last_login_hour INTEGER, failed_24h INTEGER, denied_mfa_7d INTEGER
);
CREATE TABLE IF NOT EXISTS change_log (
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, emp_no TEXT NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL, token_ref TEXT
);
CREATE TABLE IF NOT EXISTS server (online INTEGER NOT NULL);
`;

const isOnline = (c: DatabaseSync) => (c.prepare("SELECT online FROM server").get() as { online: number } | undefined)?.online === 1;

const connections = new Map<boolean, DatabaseSync>();
function open(readOnly: boolean): DatabaseSync {
  let c = connections.get(readOnly);
  if (!c) {
    c = new DatabaseSync(identityPath, { readOnly });
    c.exec("PRAGMA busy_timeout = 5000");
    connections.set(readOnly, c);
  }
  return c;
}

/** Every call goes through here, so an outage or any connection fault looks the same to callers. */
export function connect(mode: "read" | "write"): DatabaseSync {
  try {
    const c = open(mode === "read");
    if (isOnline(c)) return c;
  } catch {
    /* treated as unreachable */
  }
  throw new IdentityUnavailable();
}

export function applyChange(c: DatabaseSync, change: Change, actor: string, tokenRef: string | null) {
  const now = clock.now();
  const { employeeId: emp, action, detail } = change;
  const set = (column: string, value: string | number) =>
    c.prepare(`UPDATE employees SET ${column} = ? WHERE emp_no = ?`).run(value, emp);
  c.exec("BEGIN IMMEDIATE");
  try {
    if (action === "account_unlock") set("unlocked_at", now);
    if (action === "password_reset") set("pwd_reset_at", now);
    if (action === "mfa_reset") set("mfa_reset_at", now);
    if (action === "permission_elevation") set("entitlements", detail ?? "");
    if (action === "recovery_contact_change") {
      c.prepare("DELETE FROM contacts WHERE emp_no = ? AND label = 'personal email'").run(emp);
      c.prepare("INSERT INTO contacts VALUES (?,?,?,?,?,?,?,?)").run(newId("con"), emp, "email", "personal email", detail, 1, now, null);
    }
    if (action === "device_enrollment") {
      for (const id of change.lostDeviceIds) c.prepare("UPDATE devices SET lost = 1 WHERE id = ? AND emp_no = ?").run(id, emp);
      c.prepare("INSERT INTO devices VALUES (?,?,?,?,?,?,0)").run(newId("dev"), emp, "app", detail ?? "New phone", now, now);
    }
    c.prepare("INSERT INTO change_log (at, emp_no, action, actor, token_ref) VALUES (?,?,?,?,?)").run(now, emp, action, actor, tokenRef);
    c.exec("COMMIT");
  } catch (e) {
    c.exec("ROLLBACK");
    throw e;
  }
}

/** Demo only: someone with admin rights using the identity system's own console, bypassing this app. */
export function directReset(employeeId: string) {
  applyChange(connect("write"), { employeeId, action: "password_reset", detail: null, lostDeviceIds: [] }, "identity-console", null);
  return ACTION_LABEL.password_reset;
}
export function setOnline(online: boolean) {
  open(false).prepare("UPDATE server SET online = ?").run(online ? 1 : 0);
}
export function onlineStatus(): boolean {
  try {
    return isOnline(open(true));
  } catch {
    return false;
  }
}
