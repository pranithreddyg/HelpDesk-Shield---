// A larger cast than the demo, so every rule has someone to test it: second approvers, people with two roles, and so on.
import type { Cast, Person } from "../src/lib/seed.ts";
import type { Role } from "../src/lib/types.ts";

const people: (Omit<Person, "name" | "roles"> & { roles?: Role[] })[] = [
  { id: "E1001", title: "Chief Executive Officer", dept: "Executive", mgr: null, roles: ["manager"], desk: 1 },
  { id: "E1002", title: "Chief Financial Officer", dept: "Finance", mgr: "E1001", roles: ["manager"], desk: 2 },
  { id: "E1003", title: "Chief Operating Officer", dept: "Executive", mgr: "E1001", roles: ["manager"], desk: 3 },
  { id: "E1004", title: "Head of IT", dept: "IT", mgr: "E1003", roles: ["manager"], desk: 4 },
  { id: "E1005", title: "Systems Administrator", dept: "IT", mgr: "E1004", admin: true, laptop: true },
  { id: "E1006", title: "Help Desk Agent", dept: "IT", mgr: "E1004", roles: ["agent"] },
  { id: "E1007", title: "Help Desk Agent", dept: "IT", mgr: "E1004", roles: ["agent", "identity_checker"] },
  { id: "E1008", title: "Facilities Lead", dept: "Facilities", mgr: "E1003", roles: ["identity_checker"] },
  { id: "E1009", title: "HR Partner", dept: "People", mgr: "E1003", roles: ["identity_checker"] },
  { id: "E1010", title: "Security Lead", dept: "Security", mgr: "E1003", roles: ["security_admin"] },
  { id: "E1011", title: "Security Analyst", dept: "Security", mgr: "E1010", roles: ["security_admin"] },
  { id: "E1012", title: "Security Engineer", dept: "Security", mgr: "E1010", roles: ["security_admin"] },
  { id: "E1013", title: "Marketing Specialist", dept: "Marketing", mgr: "E1014" },
  { id: "E1014", title: "Marketing Manager", dept: "Marketing", mgr: "E1003", roles: ["manager"] },
  { id: "E1015", title: "Sales Manager", dept: "Sales", mgr: "E1003", roles: ["manager"] },
  { id: "E1016", title: "Sales Representative", dept: "Sales", mgr: "E1015" },
  { id: "E1017", title: "Product Designer", dept: "Marketing", mgr: "E1014", status: "on_leave" },
  { id: "E1018", title: "Former Accountant", dept: "Finance", mgr: "E1002", status: "offboarded" },
  { id: "E1019", title: "Warehouse Associate", dept: "Sales", mgr: "E1015", noDevice: true },
  { id: "E1020", title: "Account Executive", dept: "Sales", mgr: "E1015", mobileChangedDays: 2, desk: 20 },
  { id: "E1021", title: "Copywriter", dept: "Marketing", mgr: "E1014", status: "serving_notice" },
  { id: "E1022", title: "Contractor", dept: "Sales", mgr: "E1015", status: null, noTelemetry: true },
];

export const CAST: Cast = {
  people: people.map((p) => ({ ...p, name: `Person ${p.id.slice(-2)}`, roles: ["employee", ...(p.roles ?? [])] })),
  backups: { E1001: "E1003", E1003: "E1001", E1004: "E1003", E1014: "E1015", E1015: "E1014", E1010: "E1003" },
  approvers: { E1001: "E1003" },
  securityApprovers: ["E1010", "E1011", "E1012"],
};
