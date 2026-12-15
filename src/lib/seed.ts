// Fictional people only. Phone numbers use the reserved 555-01xx range and emails use example.com.
import { DatabaseSync } from "node:sqlite";
import { audit } from "./audit.ts";
import { clock, DAY, db, get, HOUR, insert, tx } from "./db.ts";
import { identityPath, MOCK_SCHEMA } from "./identity/mock-server.ts";
import { DEFAULT_SETTINGS, type Settings } from "./policy.ts";
import type { Role } from "./types.ts";

export type Person = {
  id: string; name: string; title: string; dept: string; mgr: string | null; roles: Role[];
  status?: string | null; admin?: boolean; desk?: number; laptop?: boolean;
  mobileChangedDays?: number; noTelemetry?: boolean; noDevice?: boolean;
};
export type Cast = { people: Person[] } & Pick<Settings, "backups" | "approvers" | "securityApprovers">;

const employee = (n: number, title: string, dept: string, more: Partial<Person> = {}): Person => ({
  id: `E${1000 + n}`, name: `Employee ${n}`, title, dept, mgr: "S2024", roles: ["employee"], ...more,
});
const staff = (id: string, name: string, title: string, roles: Role[]): Person => ({
  id, name, title, dept: "Operations", mgr: id === "S2024" ? null : "S2024", roles,
});

/** Ten people who ask, five who act. */
export const DEMO: Cast = {
  people: [
    employee(1, "Marketing Specialist", "Marketing"),
    employee(2, "Chief Financial Officer", "Finance"),
    employee(3, "Sales Representative", "Sales"),
    employee(4, "Systems Administrator", "IT", { admin: true }),
    employee(5, "Product Designer", "Marketing", { status: "on_leave" }),
    employee(6, "Copywriter", "Marketing", { status: "serving_notice" }),
    employee(7, "Account Executive", "Sales", { mobileChangedDays: 2, desk: 7 }),
    employee(8, "Warehouse Associate", "Sales", { noDevice: true }),
    employee(9, "Contractor", "Sales", { status: null, noTelemetry: true }),
    employee(10, "Accountant", "Finance"),
    // In the directory only: someone who has left cannot sign in, but a caller can still claim to be them.
    { ...employee(11, "Left the company", "Finance"), name: "Former Employee", status: "offboarded" },
    staff("S2021", "Help Desk Agent 1", "Handles requests", ["agent"]),
    staff("S2022", "Help Desk Agent 2", "Handles requests", ["agent"]),
    staff("S2023", "Identity Checker", "Checks photo ID", ["identity_checker"]),
    staff("S2024", "Manager", "Approves High and Critical", ["manager"]),
    staff("S2025", "Security Admin", "Approves Critical, reviews incidents", ["security_admin"]),
  ],
  backups: {},
  approvers: {},
  securityApprovers: ["S2025"],
};
export const mobileOf = (id: string) => `+1 555 01${id.slice(-2)}`;

/** Builds both databases from scratch. Existing rows are dropped, including the audit log. */
export function seed({ people, ...approval }: Cast = DEMO) {
  const now = clock.now();
  const long = now - 400 * DAY;
  const idp = new DatabaseSync(identityPath);
  idp.exec("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;");
  idp.exec(MOCK_SCHEMA);
  for (const t of ["employees", "contacts", "devices", "auth_events", "change_log", "server"]) idp.exec(`DELETE FROM ${t}`);
  const put = (table: string, ...v: (string | number | null)[]) => idp.prepare(`INSERT INTO ${table} VALUES (${v.map(() => "?").join(",")})`).run(...v);
  idp.exec("BEGIN");
  put("server", 1);
  for (const p of people) {
    const mail = p.name.toLowerCase().replaceAll(" ", ".");
    const phone = p.noDevice ? null : `dev_${p.id}_phone`;
    put("employees", p.id, p.name, p.dept, p.title, "2021-03-01", p.status === undefined ? "active" : p.status, p.mgr, p.admin ? 1 : 0, long, null, null, null, null);
    if (phone) put("devices", phone, p.id, "app", "Work phone", long, now - HOUR, 0);
    if (p.laptop) put("devices", `dev_${p.id}_laptop`, p.id, "laptop", "Work laptop", long, now - HOUR, 0);
    put("contacts", `con_${p.id}_mobile`, p.id, "phone", p.noDevice ? "personal mobile" : "work mobile", mobileOf(p.id), 1, p.mobileChangedDays ? now - p.mobileChangedDays * DAY : long, phone);
    if (p.desk) put("contacts", `con_${p.id}_desk`, p.id, "phone", "desk phone", `+1 555 01${50 + p.desk}`, 1, long, null);
    put("contacts", `con_${p.id}_email`, p.id, "email", "personal email", `${mail}@example.com`, 1, long, null);
    if (!p.noTelemetry) put("auth_events", p.id, "Oslo", "Oslo", 9, 0, 0);
  }
  idp.exec("COMMIT");
  idp.close();

  tx(() => {
    db.exec("DROP TRIGGER IF EXISTS audit_no_delete");
    for (const t of ["notifications", "delivery_links", "action_tokens", "approvals", "verification_steps", "risk_assessments", "message_images", "request_messages", "requests", "incidents", "sessions", "policies", "cursors", "users", "audit_events"]) db.exec(`DELETE FROM ${t}`);
    db.exec("CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END");
    // People who have left have no sign-in account.
    for (const p of people.filter((x) => x.status !== "offboarded")) {
      insert("users", { id: p.id, name: p.name, title: p.title, roles: JSON.stringify(p.roles) });
    }
    insert("policies", { version: 1, settings: JSON.stringify({ ...DEFAULT_SETTINGS, ...approval }), status: "active", note: "Starting policy", proposed_by: "seed", proposed_at: now, decided_by: "seed", decided_at: now });
    audit("system.seeded", "seed", { simulated: true, detail: { people: people.length, policy: 1 } });
  });
}

export function seedIfEmpty() {
  if (!get("SELECT 1 FROM users LIMIT 1")) seed();
}

if (process.argv.includes("--reset") && import.meta.main) {
  seed();
  console.log(`Seeded ${DEMO.people.length} fictional people.`);
}
