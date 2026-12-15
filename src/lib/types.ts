export const ACTIONS = [
  "account_unlock",
  "password_reset",
  "mfa_reset",
  "recovery_contact_change",
  "device_enrollment",
  "permission_elevation",
] as const;
export type Action = (typeof ACTIONS)[number];

export const ACTION_LABEL: Record<Action, string> = {
  account_unlock: "Account unlock",
  password_reset: "Password reset",
  mfa_reset: "MFA reset",
  recovery_contact_change: "Recovery contact change",
  device_enrollment: "Device enrollment",
  permission_elevation: "Permission elevation",
};

/** Actions the employee finishes themselves through a one-time link or on site. */
export const LINK_ACTIONS: readonly Action[] = [
  "password_reset",
  "mfa_reset",
  "recovery_contact_change",
  "device_enrollment",
];

export const BANDS = ["Low", "Medium", "High", "Critical"] as const;
export type Band = (typeof BANDS)[number];
export const atLeast = (a: Band, b: Band) => BANDS.indexOf(a) >= BANDS.indexOf(b);
export const maxBand = (a: Band, b: Band) => (atLeast(a, b) ? a : b);

export const CHANNELS = [
  "registered app",
  "work mobile",
  "personal mobile",
  "desk phone",
  "work email",
  "personal email",
] as const;
export type Channel = (typeof CHANNELS)[number];
export const REASONS = ["lost", "broken", "no signal", "travelling", "locked out", "other"] as const;
export type Reason = (typeof REASONS)[number];
export type Unavailable = { channel: Channel; reason: Reason };

export const PRESSURE = ["urgency", "authority", "secrecy", "verification_declined"] as const;
export type Pressure = (typeof PRESSURE)[number];

export const ORIGINS = ["portal", "phone", "chat", "email", "walk_up"] as const;
export type Origin = (typeof ORIGINS)[number];

export type Role = "employee" | "agent" | "manager" | "security_admin" | "identity_checker";

/** Employees ask and confirm in one portal; staff verify and act in the other. Each has its own session. */
export const PORTALS = ["request", "action"] as const;
export type Portal = (typeof PORTALS)[number];

export type Verdict = "Verified" | "Not verified" | "Suspected impersonation" | "Denied";
export type State =
  | "open"
  | "unlocked"
  | "link_sent"
  | "completed"
  | "refused"
  | "frozen"
  | "denied"
  | "expired";

export const VERDICT: Record<State, Verdict> = {
  open: "Not verified",
  unlocked: "Verified",
  link_sent: "Verified",
  completed: "Verified",
  refused: "Not verified",
  expired: "Not verified",
  frozen: "Suspected impersonation",
  denied: "Denied",
};

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}
export function must(cond: unknown, status: number, message: string): asserts cond {
  if (!cond) throw new ApiError(status, message);
}
