import { all, clock, get, insert, run, tx } from "./db.ts";
import { audit } from "./audit.ts";
import { ACTIONS, ApiError, BANDS, atLeast, must, type Action, type Band } from "./types.ts";

export const SIGNALS = {
  contact_not_on_file: [20, "Contact channel matches nothing on file"],
  contact_withheld: [10, "Contact channel withheld or not given"],
  portal_unregistered: [20, "Portal request from an unregistered device"],
  device_not_established: [5, "Device not established"],
  privileged_account: [20, "Privileged account"],
  unusual_login: [15, "Unusual recent login location or time"],
  denied_mfa: [20, "Recent denied or ignored MFA prompts"],
  failed_logins: [10, "Recent failed logins"],
  no_registered_device: [15, "No registered device"],
  recent_change: [15, "Contact details or record changed recently"],
  missing_data: [15, "Directory data missing (each field)"],
  claim_mismatch: [15, "Claimed details do not match"],
  prior_failures: [10, "Earlier verification failures"],
  repeat_after_refusal: [20, "Repeat contact after a refusal"],
  channel_other_account: [20, "Contact channel belongs to another employee"],
  urgency: [10, "Urgency or deadline pressure"],
  authority: [10, "Claimed authority"],
  secrecy: [15, "Asked for secrecy"],
  callback_offered: [10, "Offered a callback number"],
  verification_declined: [20, "Declined offered verification"],
  channels_unavailable: [10, "Channels claimed unavailable"],
} as const;
export type SignalId = keyof typeof SIGNALS;

export type Settings = {
  weights: Record<SignalId, number>;
  bands: { medium: number; high: number; critical: number };
  minimums: Record<Action, Band>;
  limits: {
    firstStepHours: number; allStepsMinutes: number; tokenMinutes: number; linkMinutes: number;
    recentChangeDays: number; refusedDays: number; excuseReasons: number; failedLogins: number;
  };
  rates: { lookupsPerAgentHour: number; promptsPerAccountHour: number; callbacksPerRequestHour: number };
  sharedLines: string[];
  /** manager employee ID -> named backup */
  backups: Record<string, string>;
  /** employee with no manager -> approver named in advance */
  approvers: Record<string, string>;
  /** security approvers in order of preference */
  securityApprovers: string[];
};

const FLOOR: Record<Action, Band> = {
  account_unlock: "Low",
  password_reset: "Medium",
  mfa_reset: "Medium",
  recovery_contact_change: "Medium",
  device_enrollment: "Medium",
  permission_elevation: "High",
};

export const DEFAULT_SETTINGS: Settings = {
  weights: Object.fromEntries(Object.entries(SIGNALS).map(([k, v]) => [k, v[0]])) as Settings["weights"],
  bands: { medium: 25, high: 50, critical: 80 },
  minimums: FLOOR,
  limits: {
    firstStepHours: 24, allStepsMinutes: 60, tokenMinutes: 10, linkMinutes: 10,
    recentChangeDays: 7, refusedDays: 7, excuseReasons: 3, failedLogins: 5,
  },
  rates: { lookupsPerAgentHour: 30, promptsPerAccountHour: 5, callbacksPerRequestHour: 5 },
  sharedLines: ["+1 555 0100"],
  backups: { E1001: "E1003", E1003: "E1001", E1004: "E1003", E1014: "E1015", E1015: "E1014", E1010: "E1003" },
  approvers: { E1001: "E1003" },
  securityApprovers: ["E1010", "E1011", "E1012"],
};

/** A policy can tighten the rules but not push them below what the spec guarantees. */
const LIMIT_RANGE: Record<keyof Settings["limits"], [number, number]> = {
  firstStepHours: [1, 24], allStepsMinutes: [5, 60], tokenMinutes: [1, 10], linkMinutes: [1, 10],
  recentChangeDays: [7, 90], refusedDays: [7, 90], excuseReasons: [1, 3], failedLogins: [1, 100],
};

export function validateSettings(input: unknown): Settings {
  const s = input as Settings;
  const bad = (m: string): never => {
    throw new ApiError(400, m);
  };
  const obj = (v: unknown, name: string) =>
    v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : bad(`${name} is missing`);
  const int = (v: unknown, lo: number, hi: number, name: string) =>
    Number.isInteger(v) && (v as number) >= lo && (v as number) <= hi ? (v as number) : bad(`${name} must be a whole number from ${lo} to ${hi}`);
  const userId = (v: unknown, name: string) =>
    typeof v === "string" && get("SELECT 1 FROM users WHERE id = ?", v) ? v : bad(`${name} must name a staff account`);
  const hasRole = (v: unknown, role: string, name: string) => {
    const id = userId(v, name);
    const roles = get<{ roles: string }>("SELECT roles FROM users WHERE id = ?", id)!.roles;
    return (JSON.parse(roles) as string[]).includes(role) ? id : bad(`${name} must hold the ${role} role`);
  };
  obj(s, "settings");
  const w = obj(s.weights, "weights");
  const b = obj(s.bands, "bands");
  const m = obj(s.minimums, "minimums");
  const l = obj(s.limits, "limits");
  const r = obj(s.rates, "rates");
  const bands = { medium: int(b.medium, 1, 1000, "Medium band"), high: int(b.high, 1, 1000, "High band"), critical: int(b.critical, 1, 1000, "Critical band") };
  if (!(bands.medium < bands.high && bands.high < bands.critical)) bad("Bands must rise: Medium, High, Critical");
  if (!Array.isArray(s.sharedLines) || s.sharedLines.some((x) => typeof x !== "string" || !x.trim())) bad("Shared lines must be a list of numbers");
  if (!Array.isArray(s.securityApprovers) || s.securityApprovers.length < 2) bad("Name at least two security approvers");
  return {
    weights: Object.fromEntries(Object.keys(SIGNALS).map((k) => [k, int(w[k], 0, 100, `Weight ${k}`)])) as Settings["weights"],
    bands,
    minimums: Object.fromEntries(
      ACTIONS.map((a) => {
        const band = m[a] as Band;
        if (!BANDS.includes(band) || !atLeast(band, FLOOR[a])) bad(`Minimum band for ${a} cannot be below ${FLOOR[a]}`);
        return [a, band];
      }),
    ) as Settings["minimums"],
    limits: Object.fromEntries(
      Object.entries(LIMIT_RANGE).map(([k, [lo, hi]]) => [k, int(l[k], lo, hi, k)]),
    ) as Settings["limits"],
    rates: {
      lookupsPerAgentHour: int(r.lookupsPerAgentHour, 1, 1000, "Lookups per agent"),
      promptsPerAccountHour: int(r.promptsPerAccountHour, 1, 20, "Prompts per account"),
      callbacksPerRequestHour: int(r.callbacksPerRequestHour, 1, 20, "Callbacks per request"),
    },
    sharedLines: s.sharedLines.map((x) => x.trim()),
    backups: Object.fromEntries(Object.entries(obj(s.backups, "backups")).map(([k, v]) => [userId(k, "Backup for"), hasRole(v, "manager", "Backup")])),
    approvers: Object.fromEntries(Object.entries(obj(s.approvers, "approvers")).map(([k, v]) => [userId(k, "Approver for"), hasRole(v, "manager", "Approver")])),
    securityApprovers: [...new Set(s.securityApprovers.map((v) => hasRole(v, "security_admin", "Security approver")))],
  };
}

export type PolicyRow = {
  version: number; settings: string; status: "active" | "proposed" | "rejected" | "retired"; note: string;
  proposed_by: string; proposed_at: number; decided_by: string | null; decided_at: number | null;
};

export function activePolicy(): { version: number; settings: Settings } {
  const row = get<PolicyRow>("SELECT * FROM policies WHERE status = 'active'");
  must(row, 503, "No active policy. All actions stay locked.");
  return { version: row.version, settings: JSON.parse(row.settings) };
}

export const listPolicies = () =>
  all<PolicyRow>("SELECT * FROM policies ORDER BY version DESC").map((p) => ({ ...p, settings: JSON.parse(p.settings) as Settings }));

export function proposePolicy(actor: string, settings: unknown, note: string) {
  const clean = validateSettings(settings);
  must(note.trim(), 400, "Say what changes and why");
  return tx(() => {
    const version = get<{ v: number }>("SELECT max(version) v FROM policies")!.v + 1;
    insert("policies", { version, settings: JSON.stringify(clean), status: "proposed", note: note.trim(), proposed_by: actor, proposed_at: clock.now() });
    audit("policy.proposed", actor, { detail: { version, note: note.trim() } });
    return { version };
  });
}

export function decidePolicy(actor: string, version: number, approve: boolean) {
  return tx(() => {
    const p = get<PolicyRow>("SELECT * FROM policies WHERE version = ?", version);
    must(p && p.status === "proposed", 409, "This change is not waiting for a decision");
    must(p.proposed_by !== actor, 403, "A different security admin must decide on this change");
    if (approve) {
      must(version > activePolicy().version, 409, "A newer policy is already active");
      run("UPDATE policies SET status = 'retired' WHERE status = 'active'");
    }
    run("UPDATE policies SET status = ?, decided_by = ?, decided_at = ? WHERE version = ?", approve ? "active" : "rejected", actor, clock.now(), version);
    audit(approve ? "policy.approved" : "policy.rejected", actor, { detail: { version } });
    return { version, status: approve ? "active" : "rejected" };
  });
}
