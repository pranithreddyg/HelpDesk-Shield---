import { all, clock, DAY } from "./db.ts";
import { normalizeChannel } from "./identity/directory.ts";
import type { DirectoryRecord } from "./identity/types.ts";
import { SIGNALS, type Settings, type SignalId } from "./policy.ts";
import { LINK_ACTIONS, atLeast, maxBand, type Action, type Band, type Origin, type Pressure, type State, type Unavailable } from "./types.ts";

export type Claim = { name: string; employeeId?: string; department?: string; manager?: string };
export type RequestRow = {
  id: string; account_id: string; origin: Origin; device_state: "registered" | "unregistered" | "not established";
  agent_id: string | null; claim: string; contact_channel: string | null; action: Action; action_detail: string | null;
  callback_offered: string | null; pressure: string; unavailable: string; notes: string; band: Band; state: State;
  id_method: "in_person" | "video" | null; round: number; round_started_at: number; first_step_at: number | null;
  refused_at: number | null; account_cleared: number; linked: string; created_at: number;
};

export const TRIPWIRES = {
  T1: "Privileged account: MFA reset or device enrollment not started in the portal from a registered device",
  T2: "Offered a callback number that is not on file",
  T3: "Employment status is on leave, serving notice or unknown",
  T4: "Unresolved \"This wasn't me\" report on the account",
  T5: "Same contact channel used for different employees",
  T6: "Matches a request refused recently",
  T7: "Three or more separate reasons for unavailable channels",
} as const;
export type TripwireId = keyof typeof TRIPWIRES;

/** Unknown privilege is treated as privileged: a gap is never read as clean. */
export const isPrivileged = (rec: DirectoryRecord) => rec.privileged !== false;

/** Devices behind the channels the requester says are lost or broken. */
export function claimedLostDevices(rec: DirectoryRecord, claims: Unavailable[]): Set<string> {
  const out = new Set<string>();
  for (const c of claims) {
    if (c.reason !== "lost" && c.reason !== "broken") continue;
    if (c.channel === "registered app") rec.devices.filter((d) => d.kind === "app").forEach((d) => out.add(d.id));
    rec.contacts.filter((x) => x.label === c.channel && x.deviceId).forEach((x) => out.add(x.deviceId!));
  }
  return out;
}

/** One lost device is one reason, however many channels it took with it. */
export function separateReasons(rec: DirectoryRecord, claims: Unavailable[]): number {
  const keys = new Set<string>();
  for (const c of claims) {
    if (c.reason === "lost" || c.reason === "broken") {
      const devices = claimedLostDevices(rec, [c]);
      if (devices.size) devices.forEach((d) => keys.add(`device:${d}`));
      else keys.add(`channel:${c.channel}`);
    } else keys.add(c.reason === "other" ? `other:${c.channel}` : c.reason);
  }
  return keys.size;
}

/** What the identity server says is usable, less what the requester says is not. */
export function usableChannels(rec: DirectoryRecord, claims: Unavailable[], s: Settings) {
  const lost = claimedLostDevices(rec, claims);
  const claimed = new Set(claims.map((c) => c.channel));
  const cutoff = clock.now() - s.limits.recentChangeDays * DAY;
  const deviceGone = (id: string | null) => id !== null && (lost.has(id) || rec.devices.find((d) => d.id === id)?.lost === true);
  const contacts = rec.contacts.filter(
    (c) => c.verified && c.changedAt !== null && c.changedAt < cutoff && !claimed.has(c.label) && !deviceGone(c.deviceId),
  );
  const order = ["work mobile", "personal mobile", "desk phone"];
  return {
    app: claimed.has("registered app") ? null : (rec.devices.find((d) => d.kind === "app" && !deviceGone(d.id)) ?? null),
    laptop: rec.devices.find((d) => d.kind === "laptop" && !deviceGone(d.id)) ?? null,
    numbers: contacts.filter((c) => c.kind === "phone").sort((a, b) => order.indexOf(a.label) - order.indexOf(b.label)),
    email: contacts.find((c) => c.kind === "email") ?? null,
    lostDeviceIds: [...lost],
  };
}

export type Plan = {
  route: "standard" | "no_app";
  steps: ("app" | "callback" | "id_check" | "manager" | "security")[];
  videoAllowed: boolean;
};

export function planFor(band: Band, action: Action, rec: DirectoryRecord, claims: Unavailable[], s: Settings): Plan {
  const ch = usableChannels(rec, claims, s);
  const noApp = !ch.app || (atLeast(band, "Medium") && ch.numbers.length === 0);
  const steps: Plan["steps"] = [];
  if (ch.app) steps.push("app");
  if (ch.numbers.length && atLeast(band, "Medium")) steps.push("callback");
  if (noApp) steps.push("id_check");
  if (noApp || atLeast(band, "High")) steps.push("manager");
  if (band === "Critical") steps.push("security");
  const deliverable = !LINK_ACTIONS.includes(action) || Boolean(ch.app ?? ch.laptop ?? ch.email);
  return { route: noApp ? "no_app" : "standard", steps, videoAllowed: band !== "Critical" && !isPrivileged(rec) && deliverable };
}

export type ClaimMatch = Record<"name" | "employeeId" | "department" | "manager", "match" | "mismatch" | "not given">;
export function matchClaim(claim: Claim, rec: DirectoryRecord, managerName: string | null): ClaimMatch {
  const cmp = (given: string | undefined, stored: string | null) =>
    !given?.trim() ? "not given" : given.trim().toLowerCase() === stored?.toLowerCase() ? "match" : "mismatch";
  return {
    name: cmp(claim.name, rec.name),
    employeeId: cmp(claim.employeeId, rec.employeeId),
    department: cmp(claim.department, rec.department),
    manager: cmp(claim.manager, managerName),
  };
}

export type Assessment = {
  score: number;
  band: Band;
  signals: { id: SignalId; label: string; weight: number; note?: string }[];
  tripwires: TripwireId[];
};

export function assess(input: {
  req: RequestRow; rec: DirectoryRecord; channelOwners: string[]; managerName: string | null; frozen: boolean; settings: Settings;
}): Assessment {
  const { req, rec, settings: s } = input;
  const claims = JSON.parse(req.unavailable) as Unavailable[];
  const pressure = JSON.parse(req.pressure) as Pressure[];
  const channel = req.contact_channel;
  const shared = new Set(s.sharedLines.map(normalizeChannel));
  const trackable = channel !== null && !shared.has(channel);
  const now = clock.now();
  const refusedSince = now - s.limits.refusedDays * DAY;
  const changedSince = now - s.limits.recentChangeDays * DAY;
  const onFile = (v: string | null) => v !== null && rec.contacts.some((c) => normalizeChannel(c.value) === v);

  const signals: Assessment["signals"] = [];
  const add = (id: SignalId, on: unknown, note?: string, times = 1) => {
    if (on) signals.push({ id, label: SIGNALS[id][1], weight: s.weights[id] * times, ...(note ? { note } : {}) });
  };

  // T6 and repeat contact: refused requests, less any cleared for the real employee when an incident was resolved.
  const refused = all<RequestRow>(
    "SELECT * FROM requests WHERE id <> ? AND refused_at > ? AND (account_id = ? OR contact_channel = ?)",
    req.id, refusedSince, req.account_id, channel,
  );
  const refusedAccount = refused.filter((r) => r.account_id === req.account_id && !r.account_cleared);
  const refusedChannel = trackable ? refused.filter((r) => r.contact_channel === channel) : [];
  const otherAccounts = trackable
    ? all<{ account_id: string }>("SELECT DISTINCT account_id FROM requests WHERE contact_channel = ? AND account_id <> ?", channel, req.account_id)
    : [];
  const failures = all(
    `SELECT v.id FROM verification_steps v JOIN requests r ON r.id = v.request_id
     WHERE r.account_id = ? AND r.id <> ? AND r.account_cleared = 0 AND v.status = 'failed' AND v.started_at > ?`,
    req.account_id, req.id, refusedSince,
  );

  if (req.origin !== "portal") {
    add("contact_withheld", channel === null);
    add("contact_not_on_file", channel !== null && !onFile(channel));
    add("channel_other_account", trackable && input.channelOwners.some((o) => o !== req.account_id));
    add("device_not_established", true);
    const match = matchClaim(JSON.parse(req.claim), rec, input.managerName);
    const wrong = Object.entries(match).filter(([, v]) => v === "mismatch").map(([k]) => k);
    add("claim_mismatch", wrong.length, wrong.join(", "));
  }
  add("portal_unregistered", req.origin === "portal" && req.device_state !== "registered");
  add("privileged_account", rec.privileged === true);
  const t = rec.telemetry;
  // shortcut: fixed 06:00-22:00 working window, use per-person baselines when real telemetry is connected
  add("unusual_login", t && (t.lastLoginLocation !== t.usualLocation || t.lastLoginHour < 6 || t.lastLoginHour >= 22));
  add("denied_mfa", t && t.deniedMfa7d > 0);
  add("failed_logins", t && t.failedLogins24h >= s.limits.failedLogins);
  add("no_registered_device", !rec.devices.some((d) => !d.lost));
  add("recent_change", (rec.recordChangedAt ?? 0) > changedSince || rec.contacts.some((c) => (c.changedAt ?? 0) > changedSince));
  const gaps = rec.missing.filter((m) => m !== "manager" || !s.approvers[rec.employeeId]);
  add("missing_data", gaps.length, gaps.join(", "), gaps.length);
  add("prior_failures", failures.length);
  add("repeat_after_refusal", refusedAccount.length || refusedChannel.length);
  add("urgency", pressure.includes("urgency"));
  add("authority", pressure.includes("authority"));
  add("secrecy", pressure.includes("secrecy"));
  add("verification_declined", pressure.includes("verification_declined"));
  add("callback_offered", req.callback_offered !== null);
  const reasons = separateReasons(rec, claims);
  add("channels_unavailable", claims.length, `${reasons} separate reason${reasons === 1 ? "" : "s"}`);

  const hit: Record<TripwireId, boolean> = {
    T1: isPrivileged(rec) && (req.action === "mfa_reset" || req.action === "device_enrollment")
      && !(req.origin === "portal" && req.device_state === "registered"),
    T2: req.callback_offered !== null && !onFile(req.callback_offered),
    T3: ["on_leave", "serving_notice", "unknown"].includes(rec.status),
    T4: input.frozen,
    T5: otherAccounts.length > 0,
    T6: refusedAccount.some((r) => r.action === req.action) || refusedChannel.length > 0,
    T7: reasons >= s.limits.excuseReasons,
  };
  const tripwires = (Object.keys(hit) as TripwireId[]).filter((k) => hit[k]);

  const score = signals.reduce((n, x) => n + x.weight, 0);
  let band: Band = score >= s.bands.critical ? "Critical" : score >= s.bands.high ? "High" : score >= s.bands.medium ? "Medium" : "Low";
  band = maxBand(band, s.minimums[req.action]);
  if (!usableChannels(rec, claims, s).app) band = maxBand(band, "High");
  // No eligible number also means the no-app route, which starts at High.
  if (planFor(band, req.action, rec, claims, s).route === "no_app") band = maxBand(band, "High");
  if (tripwires.length) band = "Critical";
  return { score, band, signals, tripwires };
}

/** Neutral wording for agents. Never the internal signal, weight or stored value. */
export function neutralReasons(a: Pick<Assessment, "signals" | "tripwires">, route: Plan["route"] | null): string[] {
  const has = (...ids: SignalId[]) => a.signals.some((s) => ids.includes(s.id));
  const trip = (...ids: TripwireId[]) => a.tripwires.some((t) => ids.includes(t));
  return [
    trip("T3", "T4") && "Account needs security review",
    (has("privileged_account") || trip("T1")) && "Extra approval required",
    has("denied_mfa", "failed_logins", "unusual_login") && "Recent account activity needs review",
    has("contact_not_on_file", "contact_withheld", "channel_other_account") && "Contact channel: not matched",
    trip("T2") && "Offered number: not matched",
    (trip("T5", "T6") || has("repeat_after_refusal", "prior_failures")) && "Related earlier request",
    has("missing_data", "recent_change") && "Account details need review",
    has("claim_mismatch") && "Claimed details: not all matched",
    has("portal_unregistered") && "Device: not recognized",
    has("device_not_established") && "Device: not established",
    has("urgency", "authority", "secrecy", "verification_declined", "callback_offered", "channels_unavailable") && "Contact behavior noted",
    route === "no_app" && "Identity check required",
  ].filter((x): x is string => typeof x === "string");
}
