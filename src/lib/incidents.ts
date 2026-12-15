import { all, clock, get, insert, newId, run, tx } from "./db.ts";
import { audit } from "./audit.ts";
import { changesSince } from "./identity/directory.ts";
import type { Actor } from "./auth.ts";
import { must } from "./types.ts";

export type IncidentType = "impersonation" | "repeat_attempt" | "side_door" | "token_anomaly";
export type IncidentRow = {
  id: string; type: IncidentType; account_id: string | null; request_id: string | null; channel: string | null; summary: string;
  freezes: number; status: "open" | "resolved"; opened_at: number; resolved_by: string | null; resolved_at: number | null;
  confirm_method: string | null; findings: string | null;
};

export function notify(userId: string, channel: string, kind: "prompt" | "notice" | "link" | "alert", body: string, requestId?: string, linkId?: string) {
  insert("notifications", { user_id: userId, channel, kind, body, request_id: requestId ?? null, link_id: linkId ?? null, at: clock.now() });
  audit("notification.sent", "system", { account: userId, request: requestId, simulated: true, detail: { channel, kind } });
}

export function openIncident(
  type: IncidentType,
  summary: string,
  opts: { account?: string | null; request?: string | null; channel?: string | null; freezes?: boolean } = {},
) {
  tx(() => {
    const id = newId("inc");
    insert("incidents", {
      id, type, account_id: opts.account ?? null, request_id: opts.request ?? null, channel: opts.channel ?? null, summary,
      freezes: opts.freezes ? 1 : 0, status: "open", opened_at: clock.now(),
    });
    audit("incident.opened", "system", { account: opts.account, request: opts.request, detail: { id, type, summary } });
    for (const u of all<{ id: string; roles: string }>("SELECT id, roles FROM users")) {
      if ((JSON.parse(u.roles) as string[]).includes("security_admin")) notify(u.id, "security console", "alert", summary, opts.request ?? undefined);
    }
  });
}

export const isFrozen = (accountId: string) =>
  Boolean(get("SELECT 1 FROM incidents WHERE account_id = ? AND freezes = 1 AND status = 'open'", accountId));

export function resolveIncident(actor: Actor, id: string, method: string | undefined, findings: string) {
  return tx(() => {
    const inc = get<IncidentRow>("SELECT * FROM incidents WHERE id = ?", id);
    must(inc, 404, "Incident not found");
    must(inc.account_id !== actor.id, 403, "You cannot release or resolve anything on your own account");
    must(inc.status === "open", 409, "This incident is already resolved");
    must(findings.trim(), 400, "Record what you found");
    if (inc.freezes) must(method === "in_person" || method === "callback", 400, "Confirm with the employee in person or by callback first");
    run(
      "UPDATE incidents SET status = 'resolved', resolved_by = ?, resolved_at = ?, confirm_method = ?, findings = ? WHERE id = ?",
      actor.id, clock.now(), method ?? null, findings.trim(), id,
    );
    // Clears the account for the real employee. The contact channel on those requests stays flagged.
    if (inc.freezes) run("UPDATE requests SET account_cleared = 1 WHERE account_id = ? AND refused_at IS NOT NULL", inc.account_id);
    audit(inc.freezes ? "freeze.released" : "incident.resolved", actor.id, {
      account: inc.account_id, request: inc.request_id, simulated: Boolean(inc.freezes), detail: { id, method, findings: findings.trim() },
    });
  });
}

/** Any change in the identity system without a matching used token was made outside this app. */
export function reconcileSideDoor() {
  const cursor = get<{ value: number }>("SELECT value FROM cursors WHERE name = 'change_log'")?.value ?? 0;
  const changes = changesSince(cursor);
  if (!changes.length) return;
  tx(() => {
    const now = get<{ value: number }>("SELECT value FROM cursors WHERE name = 'change_log'")?.value ?? 0;
    for (const c of changes) {
      if (c.id <= now) continue;
      const ok = get(
        "SELECT 1 FROM action_tokens WHERE id = ? AND account_id = ? AND action = ? AND used_at IS NOT NULL",
        c.token_ref, c.emp_no, c.action,
      );
      if (!ok) {
        openIncident("side_door", `Change made directly in the identity system with no HelpDesk Shield token: ${c.action} on ${c.emp_no} by ${c.actor}`, { account: c.emp_no });
      }
    }
    run("INSERT INTO cursors VALUES ('change_log', ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value", changes.at(-1)!.id);
  });
}
