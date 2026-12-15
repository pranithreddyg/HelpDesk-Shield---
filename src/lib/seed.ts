// Fictional people only. Phone numbers use the reserved 555-01xx range and emails use example.com.
import { DatabaseSync } from "node:sqlite";
import { audit } from "./audit.ts";
import { clock, DAY, db, get, HOUR, insert, tx } from "./db.ts";
import { identityPath, MOCK_SCHEMA } from "./identity/mock-server.ts";
import { DEFAULT_SETTINGS } from "./policy.ts";
import type { Role } from "./types.ts";

type Person = {
  id: string; name: string; title: string; dept: string; mgr: string | null; roles?: Role[];
  status?: string | null; admin?: boolean; phone?: number | null; desk?: number; laptop?: boolean;
  mobileChangedDays?: number; noTelemetry?: boolean; noDevice?: boolean;
};

export const PEOPLE: Person[] = [
  { id: "E1001", name: "Marguerite Solberg", title: "Chief Executive Officer", dept: "Executive", mgr: null, roles: ["manager"], desk: 1 },
  { id: "E1002", name: "Dorian Achterberg", title: "Chief Financial Officer", dept: "Finance", mgr: "E1001", roles: ["manager"], desk: 2 },
  { id: "E1003", name: "Ines Kowalczyk", title: "Chief Operating Officer", dept: "Executive", mgr: "E1001", roles: ["manager"], desk: 3 },
  { id: "E1004", name: "Tobias Renner", title: "Head of IT", dept: "IT", mgr: "E1003", roles: ["manager"], desk: 4 },
  { id: "E1005", name: "Priya Raghunathan", title: "Systems Administrator", dept: "IT", mgr: "E1004", admin: true, laptop: true },
  { id: "E1006", name: "Callum Whitford", title: "Help Desk Agent", dept: "IT", mgr: "E1004", roles: ["agent"] },
  { id: "E1007", name: "Noor Haddad", title: "Help Desk Agent", dept: "IT", mgr: "E1004", roles: ["agent", "identity_checker"] },
  { id: "E1008", name: "Samuel Oyelaran", title: "Facilities Lead", dept: "Facilities", mgr: "E1003", roles: ["identity_checker"] },
  { id: "E1009", name: "Greta Lindqvist", title: "HR Partner", dept: "People", mgr: "E1003", roles: ["identity_checker"] },
  { id: "E1010", name: "Helena Vasquez", title: "Security Lead", dept: "Security", mgr: "E1003", roles: ["security_admin"] },
  { id: "E1011", name: "Marcus Thiele", title: "Security Analyst", dept: "Security", mgr: "E1010", roles: ["security_admin"] },
  { id: "E1012", name: "Aiko Tanabe", title: "Security Engineer", dept: "Security", mgr: "E1010", roles: ["security_admin"] },
  { id: "E1013", name: "Lena Fischer", title: "Marketing Specialist", dept: "Marketing", mgr: "E1014" },
  { id: "E1014", name: "Rafael Monteiro", title: "Marketing Manager", dept: "Marketing", mgr: "E1003", roles: ["manager"] },
  { id: "E1015", name: "Bridget Okafor", title: "Sales Manager", dept: "Sales", mgr: "E1003", roles: ["manager"] },
  { id: "E1016", name: "Jonah Petrov", title: "Sales Representative", dept: "Sales", mgr: "E1015" },
  { id: "E1017", name: "Yuki Andersson", title: "Product Designer", dept: "Marketing", mgr: "E1014", status: "on_leave" },
  { id: "E1018", name: "Victor Lindgren", title: "Former Accountant", dept: "Finance", mgr: "E1002", status: "offboarded" },
  { id: "E1019", name: "Amara Diallo", title: "Warehouse Associate", dept: "Sales", mgr: "E1015", noDevice: true },
  { id: "E1020", name: "Felix Brandt", title: "Account Executive", dept: "Sales", mgr: "E1015", mobileChangedDays: 2, desk: 20 },
  { id: "E1021", name: "Sofia Marchetti", title: "Copywriter", dept: "Marketing", mgr: "E1014", status: "serving_notice" },
  { id: "E1022", name: "Omar Nasser", title: "Contractor", dept: "Sales", mgr: "E1015", status: null, noTelemetry: true },
];
const two = (id: string) => id.slice(-2);
export const mobileOf = (id: string) => `+1 555 01${two(id)}`;

/** Builds both databases from scratch. Existing rows are dropped, including the audit log. */
export function seed() {
  const now = clock.now();
  const long = now - 400 * DAY;
  const idp = new DatabaseSync(identityPath);
  idp.exec("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;");
  idp.exec(MOCK_SCHEMA);
  for (const t of ["employees", "contacts", "devices", "auth_events", "change_log", "server"]) idp.exec(`DELETE FROM ${t}`);
  const put = (table: string, ...v: (string | number | null)[]) => idp.prepare(`INSERT INTO ${table} VALUES (${v.map(() => "?").join(",")})`).run(...v);
  idp.exec("BEGIN");
  put("server", 1);
  for (const p of PEOPLE) {
    const mail = p.name.toLowerCase().replace(" ", ".");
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
    for (const t of ["notifications", "delivery_links", "action_tokens", "approvals", "verification_steps", "risk_assessments", "requests", "incidents", "sessions", "policies", "cursors", "users", "audit_events"]) db.exec(`DELETE FROM ${t}`);
    db.exec("CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END");
    // People who have left have no sign-in account.
    for (const p of PEOPLE.filter((x) => x.status !== "offboarded")) {
      insert("users", { id: p.id, name: p.name, title: p.title, roles: JSON.stringify(["employee", ...(p.roles ?? [])]) });
    }
    insert("policies", { version: 1, settings: JSON.stringify(DEFAULT_SETTINGS), status: "active", note: "Starting policy", proposed_by: "seed", proposed_at: now, decided_by: "seed", decided_at: now });
    audit("system.seeded", "seed", { simulated: true, detail: { people: PEOPLE.length, policy: 1 } });
  });
}

export function seedIfEmpty() {
  if (!get("SELECT 1 FROM users LIMIT 1")) seed();
}

if (process.argv.includes("--reset") && import.meta.main) {
  seed();
  console.log(`Seeded ${PEOPLE.length} fictional people.`);
}
