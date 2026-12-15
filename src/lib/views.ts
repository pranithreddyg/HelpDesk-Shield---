// One view per audience. Agents, employees and approvers never receive raw directory values, weights or tripwires.
import { linkFor } from "./actions.ts";
import type { Actor } from "./auth.ts";
import { verifyChain } from "./audit.ts";
import { all, clock, DAY, get, HOUR, MIN } from "./db.ts";
import { normalizeChannel } from "./identity/directory.ts";
import { isFrozen, type IncidentRow } from "./incidents.ts";
import { activePolicy } from "./policy.ts";
import { matchClaim, neutralReasons, TRIPWIRES, type Assessment, type Claim, type Plan, type RequestRow, type TripwireId } from "./risk.ts";
import { ACTION_LABEL, atLeast, must, VERDICT, type Action } from "./types.ts";
import { approvals, isDone, load, planOf, prepare, refresh, steps, type ApprovalRow, type StepRow } from "./verification.ts";

const LIVE = ["open", "unlocked", "link_sent"];
const messagesOn = (id: string) =>
  all<{ body: string; at: number; image: number | null }>(
    "SELECT m.body, m.at, i.message_id image FROM request_messages m LEFT JOIN message_images i ON i.message_id = m.id WHERE m.request_id = ? ORDER BY m.id", id);
/** Only the account owner, the agent handling the request, and security can open an image. */
export function messageImage(id: string, who: { account?: string; agent?: string }) {
  const i = get<{ type: string; data: Uint8Array<ArrayBuffer>; account_id: string; agent_id: string | null }>(
    "SELECT i.type, i.data, r.account_id, r.agent_id FROM message_images i JOIN request_messages m ON m.id = i.message_id JOIN requests r ON r.id = m.request_id WHERE i.message_id = ?", id);
  must(i && (!who.account || i.account_id === who.account) && (!who.agent || i.agent_id === who.agent), 404, "Image not found");
  return i;
}
const nameOf = (id: string | null) => (id ? (get<{ name: string }>("SELECT name FROM users WHERE id = ?", id)?.name ?? id) : null);
const latestAssessment = (id: string) => {
  const a = get<{ score: number; signals: string; tripwires: string; policy_version: number; at: number }>(
    "SELECT * FROM risk_assessments WHERE request_id = ? ORDER BY id DESC LIMIT 1", id)!;
  return { ...a, signals: JSON.parse(a.signals) as Assessment["signals"], tripwires: JSON.parse(a.tripwires) as TripwireId[] };
};

export function agentList(actor: Actor) {
  const rows = all<RequestRow>(
    "SELECT * FROM requests WHERE agent_id = ? OR (agent_id IS NULL AND state = 'open' AND account_id <> ?) ORDER BY created_at DESC LIMIT 100", actor.id, actor.id);
  return rows.map((row) => {
    const r = refresh(row.id);
    return {
      id: r.id, name: (JSON.parse(r.claim) as Claim).name, action: ACTION_LABEL[r.action], band: r.band, state: r.state,
      verdict: VERDICT[r.state], origin: r.origin, unclaimed: r.agent_id === null, createdAt: r.created_at,
    };
  });
}

const STEP_LABEL: Record<Plan["steps"][number], string> = {
  app: "App confirmation",
  callback: "Callback to a number on file",
  id_check: "Identity check",
  manager: "Manager approval",
  security: "Security approval",
};

export async function agentDetail(actor: Actor, id: string) {
  const r = refresh(id);
  const { settings } = activePolicy();
  const ctx = await prepare(actor.id, r.account_id, r.contact_channel, id);
  const frozen = isFrozen(r.account_id);
  const live = LIVE.includes(r.state);
  const plan = live ? planOf(r, ctx) : null;
  const rows = steps(r);
  const last = (kind: StepRow["kind"]) => rows.findLast((s) => s.kind === kind);
  const approval = (kind: ApprovalRow["kind"]) => approvals(r).findLast((a) => a.kind === kind);
  const statusOf = (s: Plan["steps"][number]): string => {
    if (isDone(r, plan!, s)) return "done";
    if (s === "manager" || s === "security") {
      const a = approval(s);
      return !a ? "waiting for earlier steps" : a.assigned_to ? "requested" : "no approver available";
    }
    if (s === "id_check") {
      const pending = rows.some((x) => ["in_person", "video_checker", "video_manager"].includes(x.kind) && x.status === "pending");
      return pending ? `${r.id_method === "video" ? "supervised video" : "in-person"} check arranged` : "not arranged";
    }
    const x = last(s);
    if (!x) return s === "app" ? "not sent" : "not started";
    if (x.status === "pending") return s === "app" ? "waiting for the employee" : `on the call: ${x.channel_label}`;
    return { no_answer: "no answer, try again", failed: "not confirmed, try again", lapsed: "timed out, repeat this step", cancelled: "cancelled, repeat this step", passed: "done" }[x.status];
  };
  const match = matchClaim(JSON.parse(r.claim), ctx.rec, ctx.managerName);
  const onFile = (v: string | null) => v !== null && ctx.rec.contacts.some((c) => normalizeChannel(c.value) === v);
  return {
    id: r.id,
    claim: JSON.parse(r.claim) as Claim,
    match: r.origin === "portal" ? null : match,
    contactChannel: r.origin === "portal" ? "signed in to the portal" : r.contact_channel === null ? "not given" : onFile(r.contact_channel) ? "matched" : "not matched",
    device: r.device_state,
    origin: r.origin,
    action: r.action,
    actionLabel: ACTION_LABEL[r.action],
    actionDetail: r.action_detail,
    notes: r.notes,
    messages: messagesOn(id),
    band: r.band,
    state: r.state,
    verdict: VERDICT[r.state],
    underReview: frozen,
    reasons: r.state === "denied" ? ["This account cannot be helped through this route"] : neutralReasons(latestAssessment(id), plan?.route ?? null),
    steps: plan ? plan.steps.map((s) => ({ kind: s, label: STEP_LABEL[s], status: statusOf(s), done: isDone(r, plan, s) })) : [],
    videoAllowed: plan?.videoAllowed ?? false,
    callbackOpen: last("callback")?.status === "pending",
    showScript: atLeast(r.band, "High"),
    deadline: !live ? null : r.first_step_at === null ? r.round_started_at + settings.limits.firstStepHours * HOUR : r.first_step_at + settings.limits.allStepsMinutes * MIN,
    firstStepDone: r.first_step_at !== null,
    delivery: r.state === "link_sent" ? "Sent through an approved channel. Only the employee can open it." : null,
    createdAt: r.created_at,
  };
}

const EMPLOYEE_STATUS: Record<RequestRow["state"], string> = {
  open: "Waiting for checks",
  unlocked: "Approved, finishing up",
  link_sent: "Ready for you to finish",
  completed: "Completed",
  refused: "Closed",
  expired: "Closed",
  denied: "Closed",
  frozen: "Reported. Security is reviewing it.",
};

/** No band, reason or step list here: the person reading this may be the one being checked. */
export function employeeHome(actor: Actor) {
  const inApp = actor.deviceKind === "app";
  const requests = all<RequestRow>("SELECT * FROM requests WHERE account_id = ? ORDER BY created_at DESC LIMIT 20", actor.id).map((row) => {
    const r = refresh(row.id);
    return {
      id: r.id, action: ACTION_LABEL[r.action], actionDetail: r.action_detail, createdAt: r.created_at, startedIn: r.origin === "portal" ? "the employee portal" : "the help desk",
      status: EMPLOYEE_STATUS[r.state],
      messages: messagesOn(r.id),
      canMessage: LIVE.includes(r.state),
      canConfirm: inApp && r.state === "open" && !isFrozen(actor.id) && steps(r).findLast((s) => s.kind === "app")?.status === "pending",
      canDeny: inApp && LIVE.includes(r.state),
      canReport: inApp && r.state !== "frozen" && r.state !== "denied",
    };
  });
  const messages = all<{ id: number; channel: string; kind: string; body: string; link_id: string | null; at: number }>(
    "SELECT * FROM notifications WHERE user_id = ? AND channel <> 'security console' ORDER BY id DESC LIMIT 40", actor.id)
    .filter((m) => m.channel === "registered app" ? inApp : m.channel === "registered laptop" ? actor.deviceKind === "laptop" : true)
    .slice(0, 15)
    .map((m) => {
      const l = m.link_id
        ? get<{ id: string; request_id: string; account_id: string; action: Action; device_id: string | null }>(
            "SELECT * FROM delivery_links WHERE id = ? AND used_at IS NULL AND cancelled_at IS NULL AND expires_at > ?", m.link_id, clock.now())
        : undefined;
      const usable = l && (l.device_id === null || l.device_id === actor.deviceId);
      return { id: m.id, channel: m.channel, kind: m.kind, body: m.body, at: m.at, link: usable ? { token: linkFor(l), action: l.action } : null };
    });
  return { device: actor.deviceKind, requests, messages };
}

const brief = (r: RequestRow) => ({ requestId: r.id, employee: nameOf(r.account_id), action: ACTION_LABEL[r.action], actionDetail: r.action_detail, band: r.band, origin: r.origin, createdAt: r.created_at });

/** Checks waiting for this person, as identity checker or as the manager on a video check. */
export function checksFor(actor: Actor, as: "checker" | "manager") {
  const kinds = as === "checker" ? "'in_person','video_checker'" : "'video_manager'";
  const waiting = all<StepRow>(`SELECT * FROM verification_steps WHERE status = 'pending' AND kind IN (${kinds}) ORDER BY id`)
    .filter((s) => (JSON.parse(s.invited) as string[]).includes(actor.id))
    .map((s) => ({ s, r: refresh(s.request_id) }))
    .filter(({ s, r }) => r.state === "open" && r.round === s.round && !isFrozen(r.account_id))
    .map(({ s, r }) => ({ ...brief(r), kind: s.kind }));
  const onSite = as === "manager" ? [] : all<{ request_id: string; action: Action }>(
    `SELECT l.request_id, l.action FROM delivery_links l JOIN verification_steps v ON v.request_id = l.request_id AND v.kind = 'in_person' AND v.status = 'passed' AND v.performed_by = ?
     WHERE l.channel = 'on site' AND l.used_at IS NULL AND l.cancelled_at IS NULL AND l.expires_at > ?`, actor.id, clock.now())
    .map((l) => ({ ...brief(load(l.request_id)), actionId: l.action }));
  return { waiting, onSite };
}

export function approvalsFor(actor: Actor) {
  return all<ApprovalRow>("SELECT * FROM approvals WHERE assigned_to = ? OR backup_id = ? ORDER BY created_at DESC LIMIT 50", actor.id, actor.id).map((row) => {
    const r = refresh(row.request_id);
    const a = get<ApprovalRow>("SELECT * FROM approvals WHERE id = ?", row.id)!;
    return {
      ...brief(r), id: a.id, kind: a.kind, asBackup: a.backup_id === actor.id, status: a.status, requestedAt: a.created_at,
      canDecide: a.status === "pending" && r.state === "open" && a.round === r.round && !isFrozen(r.account_id),
    };
  });
}

// ---- Security -----------------------------------------------------------------------------------

export function dashboard() {
  const since = clock.now() - 7 * DAY;
  for (const r of all<{ id: string }>("SELECT id FROM requests WHERE state IN ('open','unlocked','link_sent')")) refresh(r.id);
  const requests = all<RequestRow>("SELECT * FROM requests ORDER BY created_at DESC LIMIT 100");
  const count = (sql: string, ...p: (string | number)[]) => get<{ n: number }>(sql, ...p)!.n;
  const bands = all<{ band: string; n: number }>("SELECT band, count(*) n FROM requests WHERE created_at > ? GROUP BY band", since);
  return {
    counts: {
      blocked: count("SELECT count(*) n FROM requests WHERE created_at > ? AND state IN ('refused','frozen','denied')", since),
      frozen: count("SELECT count(DISTINCT account_id) n FROM incidents WHERE freezes = 1 AND status = 'open'"),
      open: count("SELECT count(*) n FROM incidents WHERE status = 'open'"),
      completed: count("SELECT count(*) n FROM requests WHERE created_at > ? AND state = 'completed'", since),
    },
    bands: Object.fromEntries(bands.map((b) => [b.band, b.n])),
    targeted: all<{ account_id: string; n: number; stopped: number }>(
      `SELECT account_id, count(*) n, sum(state IN ('refused','frozen','denied')) stopped FROM requests WHERE created_at > ? AND (band = 'Critical' OR state IN ('refused','frozen','denied'))
       GROUP BY account_id ORDER BY n DESC LIMIT 5`, since).map((t) => ({ name: nameOf(t.account_id), employeeId: t.account_id, attempts: t.n, stopped: t.stopped })),
    incidents: all<IncidentRow>("SELECT * FROM incidents ORDER BY status = 'open' DESC, freezes DESC, opened_at DESC LIMIT 50").map((i) => ({
      ...i, accountName: nameOf(i.account_id), resolvedBy: nameOf(i.resolved_by),
    })),
    requests: requests.map((r) => ({ ...brief(r), employeeId: r.account_id, state: r.state, verdict: VERDICT[r.state], agent: nameOf(r.agent_id), channel: r.contact_channel, linked: JSON.parse(r.linked) as string[] })),
  };
}

export function securityDetail(id: string) {
  const r = refresh(id);
  return {
    ...brief(r), employeeId: r.account_id, state: r.state, verdict: VERDICT[r.state], agent: nameOf(r.agent_id), channel: r.contact_channel, claim: JSON.parse(r.claim) as Claim,
    device: r.device_state, callbackOffered: r.callback_offered, pressure: JSON.parse(r.pressure) as string[], unavailable: JSON.parse(r.unavailable) as unknown[], notes: r.notes, messages: messagesOn(id),
    linked: (JSON.parse(r.linked) as string[]).map((x) => ({ ...brief(load(x)), state: load(x).state, agent: nameOf(load(x).agent_id) })),
    assessments: all<{ score: number; band: string; signals: string; tripwires: string; policy_version: number; at: number }>("SELECT * FROM risk_assessments WHERE request_id = ? ORDER BY id DESC", id)
      .map((a) => ({ score: a.score, band: a.band, at: a.at, policyVersion: a.policy_version, signals: JSON.parse(a.signals) as Assessment["signals"], tripwires: (JSON.parse(a.tripwires) as TripwireId[]).map((t) => ({ id: t, label: TRIPWIRES[t] })) })),
    steps: all<StepRow>("SELECT * FROM verification_steps WHERE request_id = ? ORDER BY id", id).map((s) => ({ kind: s.kind, status: s.status, channel: s.channel_label, by: nameOf(s.performed_by), document: s.document_type, at: s.completed_at ?? s.started_at })),
    approvals: all<ApprovalRow>("SELECT * FROM approvals WHERE request_id = ? ORDER BY rowid", id).map((a) => ({ kind: a.kind, status: a.status, assigned: nameOf(a.assigned_to), backup: nameOf(a.backup_id), by: nameOf(a.decided_by), at: a.decided_at ?? a.created_at })),
  };
}

type AuditOut = { seq: number; at: number; actor: string; type: string; account_id: string | null; request_id: string | null; simulated: number; detail: string; prev_hash: string; hash: string };
export function auditSearch(q: string) {
  const like = `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
  return {
    chain: verifyChain(),
    rows: all<AuditOut>(
      `SELECT * FROM audit_events WHERE type || ' ' || actor || ' ' || ifnull(account_id,'') || ' ' || ifnull(request_id,'') || ' ' || detail LIKE ? ESCAPE '\\' ORDER BY seq DESC LIMIT 200`, like)
      .map((r) => ({ ...r, actorName: nameOf(r.actor) })),
  };
}
export const auditExport = () => JSON.stringify({ exportedAt: new Date(clock.now()).toISOString(), chain: verifyChain(), events: all<AuditOut>("SELECT * FROM audit_events ORDER BY seq") }, null, 1);
