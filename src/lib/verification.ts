// Request state, required steps and time limits. Everything that decides "is this verified?" is here.
import { all, clock, derive, get, HOUR, insert, MIN, newId, run, sha256, tx } from "./db.ts";
import { audit } from "./audit.ts";
import { directory } from "./identity/directory.ts";
import type { DirectoryRecord } from "./identity/types.ts";
import { isFrozen } from "./incidents.ts";
import { activePolicy, type Settings } from "./policy.ts";
import { assess, planFor, type Assessment, type Plan, type RequestRow } from "./risk.ts";
import { maxBand, must, type Action, type Unavailable } from "./types.ts";

export type StepKind = "app" | "callback" | "in_person" | "video_checker" | "video_manager";
export type StepRow = {
  id: number; request_id: string; round: number; kind: StepKind; channel_label: string | null;
  status: "pending" | "passed" | "failed" | "no_answer" | "lapsed" | "cancelled"; invited: string;
  performed_by: string | null; document_type: string | null; started_at: number; completed_at: number | null;
};
export type ApprovalKind = "manager" | "security";
export type ApprovalRow = {
  id: string; request_id: string; round: number; kind: ApprovalKind; account_id: string; action: Action;
  assigned_to: string | null; backup_id: string | null; status: "pending" | "approved" | "rejected" | "lapsed" | "cancelled";
  decided_by: string | null; created_at: number; decided_at: number | null;
};
export type TokenRow = {
  id: string; hash: string; request_id: string; account_id: string; action: Action; expires_at: number; used_at: number | null; cancelled_at: number | null;
};

export function load(id: string): RequestRow {
  const r = get<RequestRow>("SELECT * FROM requests WHERE id = ?", id);
  must(r, 404, "Request not found");
  return r;
}
export const unavailableOf = (r: RequestRow) => JSON.parse(r.unavailable) as Unavailable[];
export const steps = (r: RequestRow) =>
  all<StepRow>("SELECT * FROM verification_steps WHERE request_id = ? AND round = ? ORDER BY id", r.id, r.round);
export const approvals = (r: RequestRow) =>
  all<ApprovalRow>("SELECT * FROM approvals WHERE request_id = ? AND round = ? ORDER BY rowid", r.id, r.round);
const latestToken = (r: RequestRow) =>
  get<TokenRow>("SELECT * FROM action_tokens WHERE request_id = ? ORDER BY rowid DESC LIMIT 1", r.id);
const latestLink = (r: RequestRow) =>
  get<{ id: string; expires_at: number; used_at: number | null; cancelled_at: number | null }>(
    "SELECT * FROM delivery_links WHERE request_id = ? ORDER BY rowid DESC LIMIT 1", r.id);

// ---- Facts from the identity server -------------------------------------------------------------

export type Context = {
  rec: DirectoryRecord;
  channelOwners: string[];
  managerName: string | null;
  /** The manager, then the named backup, leaving out anyone not active. */
  managers: string[];
  policy: { version: number; settings: Settings };
};

/** Throws when the identity server is unreachable, which blocks whatever was being attempted. */
export async function prepare(actorId: string, accountId: string, channel: string | null, requestId: string | null): Promise<Context> {
  const policy = activePolicy();
  audit("directory.lookup", actorId, { account: accountId, request: requestId, simulated: true });
  const rec = await directory.getEmployee(accountId);
  must(rec, 409, "The account is no longer in the directory");
  const channelOwners = channel ? await directory.ownersOfChannel(channel) : [];
  const manager = rec.managerId ? await directory.getEmployee(rec.managerId) : null;
  const first = rec.managerId ?? policy.settings.approvers[rec.employeeId];
  const managers: string[] = [];
  for (const id of first ? [first, policy.settings.backups[first]] : []) {
    if (!id || id === accountId || managers.includes(id)) continue;
    const m = id === rec.managerId ? manager : await directory.getEmployee(id);
    const user = get<{ roles: string }>("SELECT roles FROM users WHERE id = ?", id);
    if (m?.status === "active" && user && (JSON.parse(user.roles) as string[]).includes("manager")) managers.push(id);
  }
  return { rec, channelOwners, managerName: manager?.name ?? null, managers, policy };
}

// ---- Required steps -----------------------------------------------------------------------------

export function planOf(r: RequestRow, ctx: Context): Plan {
  const plan = planFor(r.band, r.action, ctx.rec, unavailableOf(r), ctx.policy.settings);
  // If anyone was unsure on video, only an in-person check will do.
  const unsure = get("SELECT 1 FROM verification_steps WHERE request_id = ? AND kind LIKE 'video%' AND status = 'failed'", r.id);
  return { ...plan, videoAllowed: plan.videoAllowed && !unsure };
}

export function isDone(r: RequestRow, plan: Plan, step: Plan["steps"][number]): boolean {
  if (step === "manager" || step === "security") return approvals(r).some((a) => a.kind === step && a.status === "approved");
  const passed = (k: StepKind) => steps(r).some((s) => s.kind === k && s.status === "passed");
  if (step === "id_check") return passed("in_person") || (plan.videoAllowed && passed("video_checker") && passed("video_manager"));
  return passed(step);
}
export const allDone = (r: RequestRow, plan: Plan) => plan.steps.length > 0 && plan.steps.every((s) => isDone(r, plan, s));

/** One person holds one control per request. The manager on a video check may also approve as manager. */
export function conflict(r: RequestRow, userId: string, as: StepKind | ApprovalKind): string | null {
  if (userId === r.account_id) return "You cannot approve, check or release anything on your own account";
  if (userId === r.agent_id) return "You are handling this request, so someone else must do this";
  const stepKinds = steps(r).filter((s) => s.status === "passed" && s.performed_by === userId).map((s) => s.kind as string);
  const approvalKinds = approvals(r).filter((a) => a.status === "approved" && a.decided_by === userId).map((a) => a.kind as string);
  const allowed = as === "manager" || as === "video_manager" ? ["manager", "video_manager"] : [as];
  return [...stepKinds, ...approvalKinds].every((k) => allowed.includes(k)) ? null : "You already completed another check on this request";
}

// ---- State changes (synchronous, inside a transaction) ------------------------------------------

export function cancelGrants(requestId: string, withApprovals: boolean) {
  const now = clock.now();
  const tokens = run("UPDATE action_tokens SET cancelled_at = ? WHERE request_id = ? AND used_at IS NULL AND cancelled_at IS NULL", now, requestId);
  run("UPDATE delivery_links SET cancelled_at = ? WHERE request_id = ? AND used_at IS NULL AND cancelled_at IS NULL", now, requestId);
  if (tokens) audit("token.cancelled", "system", { request: requestId });
  if (withApprovals) {
    run("UPDATE approvals SET status = 'cancelled' WHERE request_id = ? AND status IN ('pending','approved')", requestId);
    run("UPDATE verification_steps SET status = 'cancelled' WHERE request_id = ? AND status = 'pending'", requestId);
  }
}

export function setState(r: RequestRow, state: RequestRow["state"], actor: string, detail: unknown = {}) {
  run("UPDATE requests SET state = ? WHERE id = ?", state, r.id);
  r.state = state;
  audit(`request.${state}`, actor, { account: r.account_id, request: r.id, detail });
}

export function refuse(r: RequestRow, actor: string, why: string) {
  tx(() => {
    cancelGrants(r.id, true);
    run("UPDATE requests SET refused_at = ? WHERE id = ?", clock.now(), r.id);
    setState(r, "refused", actor, { why });
  });
}

/** Token or link ran out: repeat the last step, or everything if the 60 minutes are over. */
export function lapse(r: RequestRow) {
  const { limits } = activePolicy().settings;
  cancelGrants(r.id, false);
  if (r.first_step_at !== null && clock.now() >= r.first_step_at + limits.allStepsMinutes * MIN) return newRound(r);
  const s = steps(r).filter((x) => x.status === "passed").sort((a, b) => b.completed_at! - a.completed_at! || b.id - a.id)[0];
  const a = approvals(r).filter((x) => x.status === "approved").sort((x, y) => y.decided_at! - x.decided_at!)[0];
  if (a && (!s || a.decided_at! >= s.completed_at!)) {
    run("UPDATE approvals SET status = 'lapsed' WHERE id = ?", a.id);
    insert("approvals", { ...a, id: newId("apr"), status: "pending", decided_by: null, decided_at: null, created_at: clock.now() });
  } else if (s) run("UPDATE verification_steps SET status = 'lapsed' WHERE id = ?", s.id);
  setState(r, "open", "system", { why: "last step must be repeated" });
}

function newRound(r: RequestRow) {
  cancelGrants(r.id, true);
  run("UPDATE requests SET round = round + 1, round_started_at = ?, first_step_at = NULL, id_method = NULL WHERE id = ?", clock.now(), r.id);
  setState(r, "open", "system", { why: "time limit passed, all steps must be repeated" });
}

/** Applies time limits. Called before every read or change, so no background job is needed. */
export function refresh(id: string): RequestRow {
  return tx(() => {
    const r = load(id);
    const { limits } = activePolicy().settings;
    const now = clock.now();
    if (r.state === "open" && r.first_step_at === null && now >= r.round_started_at + limits.firstStepHours * HOUR) {
      cancelGrants(r.id, true);
      setState(r, "expired", "system");
    } else if (r.state === "open" && r.first_step_at !== null && now >= r.first_step_at + limits.allStepsMinutes * MIN) {
      newRound(r);
    } else if (r.state === "unlocked" || r.state === "link_sent") {
      const grant = r.state === "unlocked" ? latestToken(r) : latestLink(r);
      if (!grant || grant.used_at !== null || grant.cancelled_at !== null || now >= grant.expires_at) lapse(r);
    }
    return load(id);
  });
}

/** Scores again with current facts. The band only ever rises. */
export function reassess(id: string, ctx: Context): { r: RequestRow; assessment: Assessment } {
  return tx(() => {
    const r = load(id);
    const a = assess({ req: r, rec: ctx.rec, channelOwners: ctx.channelOwners, managerName: ctx.managerName, frozen: isFrozen(r.account_id), settings: ctx.policy.settings });
    const band = maxBand(r.band, a.band);
    const last = get<{ signals: string; tripwires: string; policy_version: number }>(
      "SELECT * FROM risk_assessments WHERE request_id = ? ORDER BY id DESC LIMIT 1", id);
    const signals = JSON.stringify(a.signals);
    const tripwires = JSON.stringify(a.tripwires);
    if (!last || last.signals !== signals || last.tripwires !== tripwires || last.policy_version !== ctx.policy.version) {
      insert("risk_assessments", { request_id: id, score: a.score, band, signals, tripwires, policy_version: ctx.policy.version, at: clock.now() });
      audit("risk.assessed", "system", { account: r.account_id, request: id, detail: { score: a.score, band, signals: a.signals, tripwires: a.tripwires, policy: ctx.policy.version } });
    }
    if (band !== r.band) {
      run("UPDATE requests SET band = ? WHERE id = ?", band, id);
      r.band = band;
    }
    const live = r.state === "open" || r.state === "unlocked" || r.state === "link_sent";
    if (live && ctx.rec.status === "offboarded") {
      cancelGrants(id, true);
      setState(r, "denied", "system");
    } else if ((r.state === "unlocked" || r.state === "link_sent") && !allDone(r, planOf(r, ctx))) {
      cancelGrants(id, false);
      setState(r, "open", "system", { why: "more verification is now required" });
    }
    return { r: load(id), assessment: a };
  });
}

export const tokenFor = (t: Pick<TokenRow, "id" | "request_id" | "account_id" | "action">) =>
  derive("token", t.id, t.request_id, t.account_id, t.action);
export const currentToken = (r: RequestRow) => {
  const t = latestToken(r);
  return t ? tokenFor(t) : undefined;
};

/** After a step passes: start the clock, ask approvers once identity is proven, issue the token when all is done. */
export function advance(id: string, ctx: Context) {
  const r = load(id);
  if (r.state !== "open") return;
  const plan = planOf(r, ctx);
  const s = ctx.policy.settings;
  if (r.first_step_at === null && steps(r).some((x) => x.status === "passed")) {
    run("UPDATE requests SET first_step_at = ? WHERE id = ?", clock.now(), id);
  }
  if (!plan.steps.filter((x) => x !== "manager" && x !== "security").every((x) => isDone(r, plan, x))) return;
  for (const kind of ["manager", "security"] as const) {
    if (!plan.steps.includes(kind) || isDone(r, plan, kind)) continue;
    const people = (kind === "manager" ? ctx.managers : s.securityApprovers).filter((p) => !conflict(r, p, kind));
    const existing = approvals(r).find((a) => a.kind === kind && a.status === "pending");
    if (existing && (existing.assigned_to || !people.length)) continue;
    if (existing) run("UPDATE approvals SET status = 'cancelled' WHERE id = ?", existing.id);
    insert("approvals", {
      id: newId("apr"), request_id: id, round: r.round, kind, account_id: r.account_id, action: r.action,
      assigned_to: people[0] ?? null, backup_id: people[1] ?? null, status: "pending", created_at: clock.now(),
    });
    audit("approval.requested", "system", { account: r.account_id, request: id, detail: { kind, assigned: people[0] ?? "nobody available", backup: people[1] ?? null } });
  }
  if (!allDone(r, plan)) return;
  const t = { id: newId("tok"), request_id: id, account_id: r.account_id, action: r.action };
  insert("action_tokens", { ...t, hash: sha256(tokenFor(t)), expires_at: clock.now() + s.limits.tokenMinutes * MIN });
  audit("token.issued", "system", { account: r.account_id, request: id, detail: { token: t.id } });
  setState(r, "unlocked", "system");
}

/** Runs one change on a request with fresh facts, a fresh score and every lock re-checked. */
export async function act<T>(
  id: string,
  actorId: string,
  fn: (x: { r: RequestRow; ctx: Context; plan: Plan }) => T,
  state: "open" | "unlocked" = "open",
): Promise<T> {
  const before = refresh(id);
  const ctx = await prepare(actorId, before.account_id, before.contact_channel, id);
  // No await from here on, so nothing can change between the checks and the write.
  refresh(id);
  const { r } = reassess(id, ctx);
  must(r.state !== "denied", 409, "This account cannot be helped through this route");
  must(!isFrozen(r.account_id), 423, "Account needs security review. Nothing can proceed until security releases it.");
  must(r.state === state, 409, state === "unlocked" ? "Locked: verification is not complete" : "This request is no longer waiting for verification");
  return tx(() => {
    const out = fn({ r, ctx, plan: planOf(r, ctx) });
    advance(id, ctx);
    return out;
  });
}

