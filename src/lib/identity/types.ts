import type { Action, Channel } from "../types.ts";

export type EmploymentStatus = "active" | "on_leave" | "serving_notice" | "offboarded" | "unknown";

export type Contact = {
  id: string;
  kind: "phone" | "email";
  label: Channel;
  value: string;
  verified: boolean;
  /** null when the identity server does not say. */
  changedAt: number | null;
  deviceId: string | null;
};
export type Device = { id: string; kind: "app" | "laptop"; name: string; lost: boolean };

/** The app's own shape. `missing` lists gaps, which are scored and never treated as clean. */
export type DirectoryRecord = {
  employeeId: string;
  name: string;
  department: string | null;
  title: string | null;
  status: EmploymentStatus;
  managerId: string | null;
  privileged: boolean | null;
  recordChangedAt: number | null;
  contacts: Contact[];
  devices: Device[];
  telemetry: null | {
    lastLoginLocation: string;
    usualLocation: string;
    lastLoginHour: number;
    failedLogins24h: number;
    deniedMfa7d: number;
  };
  missing: string[];
};

/** Read-only. Replace `directory.ts` to connect a real identity server. */
export interface DirectoryClient {
  findByClaim(claim: { employeeId?: string; name: string }): Promise<DirectoryRecord | null>;
  getEmployee(employeeId: string): Promise<DirectoryRecord | null>;
  /** Employees who have this phone or email on file. */
  ownersOfChannel(value: string): Promise<string[]>;
}

export type Change = { employeeId: string; action: Action; detail: string | null; lostDeviceIds: string[] };

/** Write access. Only the action service may hold one. */
export interface IdentityWriter {
  apply(change: Change, tokenRef: string): Promise<void>;
}

export class IdentityUnavailable extends Error {
  constructor() {
    super("identity server unreachable");
  }
}
