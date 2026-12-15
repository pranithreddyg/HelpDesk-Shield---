import type { DatabaseSync } from "node:sqlite";
import type { Channel } from "../types.ts";
import { connect } from "./mock-server.ts";
import type { DirectoryClient, DirectoryRecord, EmploymentStatus } from "./types.ts";

/** Field mapper. An unmapped group is a setup error; a missing value on one person is a scored gap. */
export const FIELD_MAP: Record<string, { table: string; columns: string[] }> = {
  identity: { table: "employees", columns: ["emp_no", "display_name", "dept", "job_title", "hired_on"] },
  "employment status": { table: "employees", columns: ["emp_status"] },
  "contact of record": { table: "contacts", columns: ["kind", "label", "value", "verified", "changed_at", "device_id"] },
  "reporting line": { table: "employees", columns: ["mgr_no"] },
  "account privilege": { table: "employees", columns: ["is_admin"] },
  "registered devices": { table: "devices", columns: ["id", "kind", "name", "enrolled_at", "last_seen", "lost"] },
  "auth telemetry": {
    table: "auth_events",
    columns: ["last_login_location", "usual_location", "last_login_hour", "failed_24h", "denied_mfa_7d"],
  },
};

export class DirectoryConfigError extends Error {}
export function checkMapping(c: DatabaseSync, map = FIELD_MAP) {
  const groups = Object.keys(FIELD_MAP);
  for (const group of groups) {
    const m = map[group];
    if (!m) throw new DirectoryConfigError(`Identity field group not mapped: ${group}`);
    const have = new Set((c.prepare(`PRAGMA table_info(${m.table})`).all() as { name: string }[]).map((r) => r.name));
    const gap = m.columns.find((col) => !have.has(col));
    if (gap) throw new DirectoryConfigError(`Identity field group not mapped: ${group} (${m.table}.${gap})`);
  }
}

/** Phones compare by digits, emails by lower case. Withheld or empty means unknown. */
export function normalizeChannel(v: string | null | undefined): string | null {
  const s = (v ?? "").trim().toLowerCase();
  if (!s || ["withheld", "unknown", "anonymous", "private", "blocked", "no caller id"].includes(s)) return null;
  if (s.includes("@")) return s;
  const digits = s.replace(/\D/g, "");
  if (!digits) return s;
  return digits.length === 11 && digits.startsWith("1") ? digits.slice(1) : digits;
}

type Row = Record<string, string | number | null>;
const STATUSES = ["active", "on_leave", "serving_notice", "offboarded"];

function mapRecord(c: DatabaseSync, e: Row): DirectoryRecord {
  const id = e.emp_no as string;
  const contacts = (c.prepare("SELECT * FROM contacts WHERE emp_no = ?").all(id) as Row[]).map((r) => ({
    id: r.id as string,
    kind: r.kind as "phone" | "email",
    label: r.label as Channel,
    value: r.value as string,
    verified: r.verified === 1,
    changedAt: r.changed_at as number | null,
    deviceId: r.device_id as string | null,
  }));
  const devices = (c.prepare("SELECT * FROM devices WHERE emp_no = ?").all(id) as Row[]).map((r) => ({
    id: r.id as string,
    kind: r.kind as "app" | "laptop",
    name: r.name as string,
    lost: r.lost === 1,
  }));
  const t = c.prepare("SELECT * FROM auth_events WHERE emp_no = ?").get(id) as Row | undefined;
  const telemetryOk = t && FIELD_MAP["auth telemetry"].columns.every((col) => t[col] !== null);
  const status = STATUSES.includes(e.emp_status as string) ? (e.emp_status as EmploymentStatus) : "unknown";
  const missing = [
    e.dept === null && "department",
    e.job_title === null && "job title",
    e.hired_on === null && "start date",
    status === "unknown" && "employment status",
    e.mgr_no === null && "manager",
    e.is_admin === null && "account privilege",
    contacts.length === 0 && "contacts",
    contacts.some((x) => x.changedAt === null) && "contact change date",
    !telemetryOk && "auth telemetry",
  ].filter((x): x is string => typeof x === "string");
  return {
    employeeId: id,
    name: e.display_name as string,
    department: e.dept as string | null,
    title: e.job_title as string | null,
    status,
    managerId: e.mgr_no as string | null,
    privileged: e.is_admin === null ? null : e.is_admin === 1,
    recordChangedAt: e.changed_at as number | null,
    contacts,
    devices,
    telemetry: telemetryOk
      ? {
          lastLoginLocation: t.last_login_location as string,
          usualLocation: t.usual_location as string,
          lastLoginHour: t.last_login_hour as number,
          failedLogins24h: t.failed_24h as number,
          deniedMfa7d: t.denied_mfa_7d as number,
        }
      : null,
    missing,
  };
}

let mappingChecked = false;
function read(): DatabaseSync {
  const c = connect("read");
  if (!mappingChecked) {
    checkMapping(c);
    mappingChecked = true;
  }
  return c;
}

export const directory: DirectoryClient = {
  async findByClaim({ employeeId, name }) {
    const c = read();
    const rows = (
      employeeId
        ? c.prepare("SELECT * FROM employees WHERE emp_no = ?").all(employeeId.trim().toUpperCase())
        : c.prepare("SELECT * FROM employees WHERE lower(display_name) = lower(?)").all(name.trim())
    ) as Row[];
    return rows.length === 1 ? mapRecord(c, rows[0]) : null;
  },
  async getEmployee(employeeId) {
    const c = read();
    const row = c.prepare("SELECT * FROM employees WHERE emp_no = ?").get(employeeId) as Row | undefined;
    return row ? mapRecord(c, row) : null;
  },
  async ownersOfChannel(value) {
    const wanted = normalizeChannel(value);
    if (!wanted) return [];
    const rows = read().prepare("SELECT emp_no, value FROM contacts").all() as Row[];
    return [...new Set(rows.filter((r) => normalizeChannel(r.value as string) === wanted).map((r) => r.emp_no as string))];
  },
};

/** The identity system's own change log, read to spot resets made outside this app. */
export function changesSince(id: number) {
  return read().prepare("SELECT * FROM change_log WHERE id > ? ORDER BY id").all(id) as {
    id: number; at: number; emp_no: string; action: string; actor: string; token_ref: string | null;
  }[];
}
