// What each role can do to a request. Role checks happen in api.ts; ownership and conflicts are checked here.
import { actionService } from "./actions.ts";
import { audit, countRecent } from "./audit.ts";
import type { Actor } from "./auth.ts";
import { all, clock, DAY, get, HOUR, insert, newId, run, tx } from "./db.ts";
import { directory, normalizeChannel } from "./identity/directory.ts";
import { isFrozen, notify, openIncident } from "./incidents.ts";
import { activePolicy } from "./policy.ts";
import { claimedLostDevices, usableChannels, type Claim, type RequestRow } from "./risk.ts";
import { ACTION_LABEL, ApiError, must, type Action, type Origin, type Pressure, type Unavailable } from "./types.ts";
import {
  act, advance, cancelGrants, conflict, currentToken, isDone, lapse, load, planOf, prepare, reassess, refresh, refuse, setState, steps,
  unavailableOf, type ApprovalRow, type StepKind, type StepRow,
} from "./verification.ts";

const LIVE = ["open", "unlocked", "link_sent"];
const MESSAGES_PER_HOUR = 10;

function limited(what: string, actor: string, account: string | null, request: string | null): never {
  audit("rate.limited", actor, { account, request, detail: { what } });
  throw new ApiError(429, "Limit reached. Please wait before trying again.");
}

const promptBody = (r: RequestRow) =>
  `Someone contacted the help desk asking for: ${ACTION_LABEL[r.action]}${r.action_detail ? ` (${r.action_detail})` : ""}. If you did not ask for this, deny it or press "This wasn't me".`;

/** Returns false when the account has had too many prompts, so an attacker cannot flood the employee. */
function sendPrompt(r: RequestRow, canConfirm: boolean): boolean {
  const { rates } = activePolicy().settings;
  const recent = get<{ n: number }>("SELECT count(*) n FROM notifications WHERE user_id = ? AND kind = 'prompt' AND at > ?", r.account_id, clock.now() - HOUR)!.n;
  if (recent >= rates.promptsPerAccountHour) {
    audit("rate.limited", "system", { account: r.account_id, request: r.id, detail: { what: "app prompts" } });
    return false;
  }
  if (canConfirm) {
    run("UPDATE verification_steps SET status = 'cancelled' WHERE request_id = ? AND kind = 'app' AND status = 'pending'", r.id);
    insert("verification_steps", { request_id: r.id, round: r.round, kind: "app", channel_label: "registered app", status: "pending", started_at: clock.now() });
  }
  notify(r.account_id, "registered app", "prompt", promptBody(r), r.id);
  return true;
}

// ---- Opening requests ---------------------------------------------------------------------------

type NewRequest = {
  accountId: string; origin: Origin; deviceState: RequestRow["device_state"]; agentId: string | null; claim: Claim; contactChannel: string | null;
  action: Action; actionDetail: string | null; callbackOffered: string | null; pressure: Pressure[]; unavailable: Unavailable[]; notes: string;
};

async function open(actor: Actor, n: NewRequest): Promise<string> {
  const ctx = await prepare(actor.id, n.accountId, n.contactChannel, null);
  const id = newId("req");
  const now = clock.now();
  tx(() => {
    const { settings } = ctx.policy;
    const shared = settings.sharedLines.map(normalizeChannel).includes(n.contactChannel);
    const linked = all<{ id: string }>(
      "SELECT id FROM requests WHERE created_at > ? AND (account_id = ? OR contact_channel = ?) ORDER BY created_at DESC LIMIT 20",
      now - settings.limits.refusedDays * DAY, n.accountId, shared ? null : n.contactChannel);
    insert("requests", {
      id, account_id: n.accountId, origin: n.origin, device_state: n.deviceState, agent_id: n.agentId, claim: JSON.stringify(n.claim),
      contact_channel: n.contactChannel, action: n.action, action_detail: n.actionDetail, callback_offered: n.callbackOffered,
      pressure: JSON.stringify(n.pressure), unavailable: JSON.stringify(n.unavailable), notes: n.notes, band: settings.minimums[n.action], state: "open",
      round_started_at: now, linked: JSON.stringify(linked.map((l) => l.id)), created_at: now,
    });
    audit("request.opened", actor.id, {
      account: n.accountId, request: id,
      detail: { origin: n.origin, action: n.action, channel: n.contactChannel, claim: n.claim, pressure: n.pressure, unavailable: n.unavailable, callbackOffered: n.callbackOffered, linked: linked.map((l) => l.id) },
    });
    const { r, assessment } = reassess(id, ctx);
    const repeat = assessment.tripwires.filter((t) => t === "T4" || t === "T5" || t === "T6");
    if (repeat.length) {
      openIncident("repeat_attempt", `${ACTION_LABEL[r.action]} requested again after an earlier refusal or report, or from a channel used for other employees (${repeat.join(", ")})`, {
        account: n.accountId, request: id, channel: n.contactChannel,
      });
    }
    if (r.state !== "open" || isFrozen(r.account_id)) return;
    if (planOf(r, ctx).steps.includes("app")) sendPrompt(r, true);
    // The app is claimed lost. Tell it anyway: if that claim is false, the real employee can still stop this.
    else if (ctx.rec.devices.some((d) => d.kind === "app")) sendPrompt(r, false);
  });
  return id;
}

export async function openByAgent(
  actor: Actor,
  input: { claim: Claim; origin: Origin; contactChannel?: string; action: Action; actionDetail: string | null; callbackOffered?: string; pressure: Pressure[]; unavailable: Unavailable[]; notes: string },
): Promise<string> {
  if (countRecent("directory.intake_lookup", "actor", actor.id, HOUR) >= activePolicy().settings.rates.lookupsPerAgentHour) limited("lookups", actor.id, null, null);
  const rec = await directory.findByClaim(input.claim);
  audit("directory.intake_lookup", actor.id, { account: rec?.employeeId, simulated: true, detail: { claim: input.claim, found: Boolean(rec) } });
  must(rec, 404, "This claim could not be matched to an account. Nothing has been unlocked.");
  must(rec.employeeId !== actor.id, 403, "You cannot open a request on your own account. Use the employee portal.");
  return open(actor, {
    ...input, accountId: rec.employeeId, deviceState: "not established", agentId: actor.id,
    contactChannel: normalizeChannel(input.contactChannel), callbackOffered: normalizeChannel(input.callbackOffered),
  });
}

export async function openInPortal(actor: Actor, input: { action: Action; actionDetail: string | null; unavailable: Unavailable[] }, message: Message | null): Promise<string> {
  const rec = await directory.getEmployee(actor.id);
  const registered = Boolean(actor.deviceId && rec?.devices.some((d) => d.id === actor.deviceId && !d.lost));
  const id = await open(actor, {
    ...input, accountId: actor.id, origin: "portal", deviceState: registered ? "registered" : "unregistered", agentId: null,
    claim: { name: actor.name }, contactChannel: null, callbackOffered: null, pressure: [], notes: "",
  });
  if (message) saveMessage(actor, load(id), message);
  return id;
}

export type Message = { body: string; image: { type: string; data: Buffer } | null };

/** A message or image never counts as proof and never changes the score or a step. */
function saveMessage(actor: Actor, r: RequestRow, { body, image }: Message) {
  tx(() => {
    insert("request_messages", { request_id: r.id, body, at: clock.now() });
    const id = get<{ id: number }>("SELECT last_insert_rowid() id")!.id;
    if (image) insert("message_images", { message_id: id, ...image });
    audit("message.sent", actor.id, { account: r.account_id, request: r.id, detail: { length: body.length, imageBytes: image?.data.length ?? 0 } });
  });
}

export function sendMessage(actor: Actor, id: string, message: Message) {
  const r = refresh(id);
  must(r.account_id === actor.id, 404, "Request not found");
  must(LIVE.includes(r.state), 409, "This request is already closed");
  if (countRecent("message.sent", "request_id", id, HOUR) >= MESSAGES_PER_HOUR) limited("messages", actor.id, r.account_id, id);
  saveMessage(actor, r, message);
}

// ---- Employee -----------------------------------------------------------------------------------


export async function respond(actor: Actor, id: string, decision: "confirm" | "deny" | "not_me") {
  const r = refresh(id);
  must(r.account_id === actor.id, 404, "Request not found");
  must(actor.deviceKind === "app", 403, "Use your registered app to answer this");
  if (decision === "not_me") return freeze(actor, r);
  if (decision === "deny") {
    must(LIVE.includes(r.state), 409, "This request is already closed");
    return refuse(r, actor.id, "employee denied the request");
  }
  await act(id, actor.id, ({ r, ctx, plan }) => {
    const device = ctx.rec.devices.find((d) => d.id === actor.deviceId && d.kind === "app");
    const ok = device && !device.lost && !claimedLostDevices(ctx.rec, unavailableOf(r)).has(device.id) && plan.steps.includes("app");
    must(ok, 403, "This device cannot confirm this request. You can still deny or report it.");
    const step = pending(r, "app");
    pass(step, actor.id);
    audit("step.passed", actor.id, { account: r.account_id, request: id, detail: { kind: "app" } });
  });
}

/** "This wasn't me". Works during an identity server outage, because stopping an attack must never wait. */
async function freeze(actor: Actor, r: RequestRow) {
  tx(() => {
    must(r.state !== "frozen" && r.state !== "denied", 409, "This request is already closed");
    const now = clock.now();
    cancelGrants(r.id, true);
    run("UPDATE requests SET refused_at = ?, account_cleared = 0 WHERE id = ?", now, r.id);
    setState(r, "frozen", actor.id);
    openIncident("impersonation", `"This wasn't me": ${ACTION_LABEL[r.action]} reported by the employee`, { account: r.account_id, request: r.id, channel: r.contact_channel, freezes: true });
    for (const other of all<RequestRow>("SELECT * FROM requests WHERE account_id = ? AND id <> ? AND state IN ('unlocked','link_sent')", r.account_id, r.id)) lapse(other);
  });
  try {
    const rec = await directory.getEmployee(r.account_id);
    const manager = rec?.managerId ?? activePolicy().settings.approvers[r.account_id];
    if (manager) notify(manager, "registered app", "alert", `${actor.name} reported a help desk request they did not make. Security has been alerted.`, r.id);
  } catch {
    audit("notification.failed", "system", { account: r.account_id, request: r.id, detail: { to: "manager", why: "identity server unreachable" } });
  }
}

// ---- Agent --------------------------------------------------------------------------------------

function pending(r: RequestRow, kind: StepKind): StepRow {
  const s = steps(r).findLast((x) => x.kind === kind);
  must(s?.status === "pending", 409, "This step is not waiting for a result");
  return s;
}
const finish = (s: StepRow, status: StepRow["status"], by: string, doc: string | null = null) =>
  run("UPDATE verification_steps SET status = ?, performed_by = ?, document_type = ?, completed_at = ? WHERE id = ?", status, by, doc, clock.now(), s.id);
const pass = (s: StepRow, by: string, doc: string | null = null) => finish(s, "passed", by, doc);

export function mine(actor: Actor, id: string): RequestRow {
  const r = load(id);
  must(r.agent_id === actor.id, 404, "Request not found");
  return r;
}

export function claimPortalRequest(actor: Actor, id: string) {
  tx(() => {
    const r = load(id);
    must(r.account_id !== actor.id, 403, "You cannot handle your own request");
    const took = run("UPDATE requests SET agent_id = ? WHERE id = ? AND agent_id IS NULL AND origin = 'portal'", actor.id, id);
    must(took === 1, 409, "Someone is already handling this request");
    audit("request.claimed", actor.id, { account: r.account_id, request: id });
  });
}

export async function observe(actor: Actor, id: string, o: { pressure: Pressure[]; unavailable: Unavailable[]; callbackOffered?: string; notes?: string }) {
  mine(actor, id);
  const before = refresh(id);
  must(LIVE.includes(before.state), 409, "This request is closed");
  tx(() => {
    const r = load(id);
    const pressure = [...new Set([...(JSON.parse(r.pressure) as Pressure[]), ...o.pressure])];
    const un = new Map([...unavailableOf(r), ...o.unavailable].map((u) => [`${u.channel}|${u.reason}`, u]));
    const offered = normalizeChannel(o.callbackOffered) ?? r.callback_offered;
    run("UPDATE requests SET pressure = ?, unavailable = ?, callback_offered = ?, notes = ? WHERE id = ?",
      JSON.stringify(pressure), JSON.stringify([...un.values()]), offered, [r.notes, o.notes].filter(Boolean).join("\n"), id);
    audit("request.observed", actor.id, { account: r.account_id, request: id, detail: o });
  });
  const r = load(id);
  const ctx = await prepare(actor.id, r.account_id, r.contact_channel, id);
  reassess(id, ctx);
  if (!isFrozen(r.account_id)) tx(() => advance(id, ctx));
}

export async function resendPrompt(actor: Actor, id: string) {
  mine(actor, id);
  const sent = await act(id, actor.id, ({ r, plan }) => {
    must(plan.steps.includes("app") && !isDone(r, plan, "app"), 409, "App confirmation is not needed now");
    return sendPrompt(r, true);
  });
  must(sent, 429, "Limit reached. Please wait before sending another prompt.");
}

export async function placeCallback(actor: Actor, id: string): Promise<{ label: string }> {
  const r = mine(actor, id);
  const { rates } = activePolicy().settings;
  if (countRecent("call.placed", "request_id", id, HOUR) >= rates.callbacksPerRequestHour) limited("callbacks", actor.id, r.account_id, id);
  return act(id, actor.id, ({ r, ctx, plan }) => {
    must(plan.steps.includes("callback") && !isDone(r, plan, "callback"), 409, "A callback is not needed now");
    const number = usableChannels(ctx.rec, unavailableOf(r), ctx.policy.settings).numbers[0];
    run("UPDATE verification_steps SET status = 'cancelled' WHERE request_id = ? AND kind = 'callback' AND status = 'pending'", id);
    insert("verification_steps", { request_id: id, round: r.round, kind: "callback", channel_label: number.label, status: "pending", started_at: clock.now() });
    audit("call.placed", actor.id, { account: r.account_id, request: id, simulated: true, detail: { contact: number.id, label: number.label } });
    return { label: number.label };
  });
}

export async function callbackResult(actor: Actor, id: string, outcome: "confirmed" | "denied" | "no_answer", statedAction?: Action) {
  mine(actor, id);
  await act(id, actor.id, ({ r, plan }) => {
    const s = pending(r, "callback");
    must(plan.steps.includes("callback"), 409, "A callback is not needed now");
    const ok = outcome === "confirmed" && statedAction === r.action;
    const status = ok ? "passed" : outcome === "no_answer" ? "no_answer" : "failed";
    finish(s, status, actor.id);
    audit(`step.${status}`, actor.id, { account: r.account_id, request: id, simulated: true, detail: { kind: "callback", outcome, statedAction } });
    if (outcome === "denied") refuse(r, actor.id, "employee denied the request on the callback");
  });
}

export async function arrangeIdCheck(actor: Actor, id: string, method: "in_person" | "video") {
  mine(actor, id);
  await act(id, actor.id, ({ r, ctx, plan }) => {
    must(plan.steps.includes("id_check") && !isDone(r, plan, "id_check"), 409, "An identity check is not needed now");
    const checkers = all<{ id: string; roles: string }>("SELECT id, roles FROM users")
      .filter((u) => (JSON.parse(u.roles) as string[]).includes("identity_checker") && !conflict(r, u.id, method === "video" ? "video_checker" : "in_person"))
      .map((u) => u.id);
    must(checkers.length, 409, "No identity checker is available. The request stays locked.");
    const kinds: [StepKind, string[]][] = [[method === "video" ? "video_checker" : "in_person", checkers]];
    if (method === "video") {
      must(plan.videoAllowed, 409, "A video check cannot be used for this request. Arrange an in-person check.");
      must(ctx.managers.length, 409, "No manager is available to join. Arrange an in-person check.");
      kinds.push(["video_manager", ctx.managers]);
    }
    run("UPDATE verification_steps SET status = 'cancelled' WHERE request_id = ? AND status = 'pending' AND kind IN ('in_person','video_checker','video_manager')", id);
    run("UPDATE requests SET id_method = ? WHERE id = ?", method, id);
    for (const [kind, invited] of kinds) {
      insert("verification_steps", { request_id: id, round: r.round, kind, status: "pending", invited: JSON.stringify(invited), started_at: clock.now() });
      for (const p of invited) notify(p, "work email", "notice", `Identity check needed (${method === "video" ? "supervised video" : "in person"}).`, id);
    }
    const reach = usableChannels(ctx.rec, unavailableOf(r), ctx.policy.settings);
    const label = reach.email?.label ?? reach.numbers[0]?.label;
    if (label) notify(r.account_id, label, "notice", method === "video" ? "You are invited to a supervised video identity check." : "Please bring an approved photo ID to a company site for an identity check.", id);
    audit("id_check.arranged", actor.id, { account: r.account_id, request: id, simulated: true, detail: { method } });
  });
}

export async function execute(actor: Actor, id: string) {
  mine(actor, id);
  const { r, token } = await act(id, actor.id, ({ r }) => ({ r, token: currentToken(r) }), "unlocked");
  return actionService.perform({ token, requestId: id, accountId: r.account_id, action: r.action });
}

// ---- Identity checks and approvals --------------------------------------------------------------

type CheckResult = "confirmed" | "not_match" | "unsure";

export async function recordCheck(actor: Actor, id: string, kind: "in_person" | "video_checker" | "video_manager", result: CheckResult, documentType: string | null) {
  const r0 = load(id);
  const no = conflict(r0, actor.id, kind);
  must(!no, 403, no ?? "");
  await act(id, actor.id, ({ r, plan }) => {
    const s = pending(r, kind);
    must((JSON.parse(s.invited) as string[]).includes(actor.id), 403, "You were not asked to do this check");
    must(plan.steps.includes("id_check"), 409, "An identity check is not needed now");
    must(kind === "in_person" || plan.videoAllowed, 409, "A video check is no longer accepted for this request. An in-person check is required.");
    finish(s, result === "confirmed" ? "passed" : "failed", actor.id, documentType);
    audit(result === "confirmed" ? "step.passed" : "step.failed", actor.id, { account: r.account_id, request: id, simulated: true, detail: { kind, result, documentType } });
    if (result === "not_match") refuse(r, actor.id, "identity check failed");
    if (result === "unsure" && kind !== "in_person") {
      run("UPDATE verification_steps SET status = 'cancelled' WHERE request_id = ? AND kind LIKE 'video%' AND status = 'pending'", id);
    }
  });
}

export async function decideApproval(actor: Actor, approvalId: string, approve: boolean) {
  const a = get<ApprovalRow>("SELECT * FROM approvals WHERE id = ?", approvalId);
  must(a, 404, "Approval not found");
  must(a.account_id !== actor.id, 403, "You cannot approve, check or release anything on your own account");
  must(a.assigned_to === actor.id || a.backup_id === actor.id, 403, "This approval is assigned to someone else");
  must(actor.roles.includes(a.kind === "manager" ? "manager" : "security_admin"), 403, "Your role cannot decide this approval");
  await act(a.request_id, actor.id, ({ r, ctx }) => {
    const now = get<ApprovalRow>("SELECT * FROM approvals WHERE id = ?", approvalId)!;
    must(now.status === "pending" && now.round === r.round, 409, "This approval is no longer waiting");
    const no = conflict(r, actor.id, a.kind);
    must(!no, 403, no ?? "");
    must(a.kind === "security" || ctx.managers.includes(actor.id), 403, "The directory no longer lists you as an approver");
    run("UPDATE approvals SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?", approve ? "approved" : "rejected", actor.id, clock.now(), approvalId);
    audit(approve ? "approval.approved" : "approval.rejected", actor.id, { account: r.account_id, request: r.id, detail: { kind: a.kind, asBackup: a.backup_id === actor.id } });
    if (!approve) refuse(r, actor.id, `${a.kind} approval rejected`);
  });
}

