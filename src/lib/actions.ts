// The action service: the only component that changes accounts. It trusts no caller and re-checks everything.
import { audit } from "./audit.ts";
import { clock, derive, get, insert, MIN, newId, run, sha256, tx } from "./db.ts";
import type { DirectoryRecord } from "./identity/types.ts";
import { identityWriter } from "./identity/writer.ts";
import { isFrozen, notify, openIncident } from "./incidents.ts";
import { activePolicy } from "./policy.ts";
import { claimedLostDevices, usableChannels, type RequestRow } from "./risk.ts";
import { ACTION_LABEL, ApiError, LINK_ACTIONS, must, type Action } from "./types.ts";
import { allDone, lapse, load, planOf, prepare, reassess, setState, steps, unavailableOf, type TokenRow } from "./verification.ts";

export interface ActionService {
  perform(input: { token?: string; requestId: string; accountId: string; action: Action }): Promise<{ delivery: string }>;
  completeLink(input: { link?: string; accountId: string; deviceId: string | null; value?: string }): Promise<void>;
  completeOnSite(input: { requestId: string; checkerId: string; value?: string }): Promise<void>;
}

type LinkRow = {
  id: string; request_id: string; token_id: string; account_id: string; action: Action; channel: string; device_id: string | null;
  expires_at: number; used_at: number | null; cancelled_at: number | null;
};
export const linkFor = (l: { id: string; request_id: string; account_id: string }) => derive("link", l.id, l.request_id, l.account_id);

function anomaly(why: string, ref: { requestId?: string; accountId?: string }): never {
  const request = ref.requestId && get("SELECT 1 FROM requests WHERE id = ?", ref.requestId) ? ref.requestId : null;
  openIncident("token_anomaly", `Action service refused a call: ${why}`, { account: ref.accountId, request });
  throw new ApiError(403, "Refused: no valid authorization for this action");
}

function checkValue(action: Action, value: string | undefined): string | null {
  if (action === "recovery_contact_change") {
    must(value && value.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value), 400, "Enter a valid email address");
    return value;
  }
  if (action === "device_enrollment") {
    must(value?.trim() && value.length <= 60, 400, "Enter a name for the new device");
    return value.trim();
  }
  return null;
}

function notifyAll(r: RequestRow, rec: DirectoryRecord) {
  const lost = claimedLostDevices(rec, unavailableOf(r));
  const gone = (id: string | null) => id !== null && (lost.has(id) || rec.devices.some((d) => d.id === id && d.lost));
  const channels = [
    ...(rec.devices.some((d) => d.kind === "app" && !gone(d.id)) ? ["registered app"] : []),
    ...rec.contacts.filter((c) => !gone(c.deviceId)).map((c) => c.label),
  ];
  for (const c of new Set(channels)) {
    notify(r.account_id, c, "notice", `${ACTION_LABEL[r.action]} was completed on your account. If this wasn't you, report it in your registered app.`, r.id);
  }
}

async function apply(r: RequestRow, rec: DirectoryRecord, tokenId: string, detail: string | null) {
  await identityWriter.apply(
    { employeeId: r.account_id, action: r.action, detail, lostDeviceIds: usableChannels(rec, unavailableOf(r), activePolicy().settings).lostDeviceIds },
    tokenId,
  );
  audit("action.performed", "action-service", { account: r.account_id, request: r.id, simulated: true, detail: { action: r.action, token: tokenId } });
  notifyAll(r, rec);
}

async function finishLink(l: LinkRow, value: string | undefined, actor: string) {
  const detail = checkValue(l.action, value);
  const ctx = await prepare("action-service", l.account_id, null, l.request_id);
  const r = tx(() => {
    const r = load(l.request_id);
    must(!isFrozen(l.account_id), 423, "Account needs security review");
    must(r.state === "link_sent" && ctx.rec.status !== "offboarded", 409, "This request can no longer be completed");
    const used = run(
      "UPDATE delivery_links SET used_at = ? WHERE id = ? AND used_at IS NULL AND cancelled_at IS NULL AND expires_at > ?",
      clock.now(), l.id, clock.now());
    must(used === 1, 410, "This link has expired or was already used");
    setState(r, "completed", actor, { delivery: l.channel });
    return r;
  });
  try {
    await apply(r, ctx.rec, l.token_id, detail);
  } catch (e) {
    tx(() => lapse(r)); // The change did not happen, so the last step must be repeated.
    throw e;
  }
}

export const actionService: ActionService = {
  async perform({ token, requestId, accountId, action }) {
    const ref = { requestId, accountId };
    if (!token) anomaly("no action token", ref);
    const t = get<TokenRow>("SELECT * FROM action_tokens WHERE hash = ?", sha256(token));
    if (!t) anomaly("unknown action token", ref);
    if (t.request_id !== requestId || t.account_id !== accountId || t.action !== action) anomaly("token does not match this request, account and action", ref);
    if (t.used_at !== null) anomaly("token already used", ref);
    if (t.cancelled_at !== null) anomaly("token was cancelled", ref);
    if (clock.now() >= t.expires_at) anomaly("token expired", ref);

    const row = load(requestId);
    const ctx = await prepare("action-service", accountId, row.contact_channel, requestId);
    reassess(requestId, ctx);
    const { settings } = ctx.policy;
    const done = tx(() => {
      const r = load(requestId);
      must(!isFrozen(accountId), 423, "Account needs security review");
      const plan = planOf(r, ctx);
      must(r.state === "unlocked" && ctx.rec.status !== "offboarded" && allDone(r, plan), 409, "Locked: verification is not complete");
      const isLink = LINK_ACTIONS.includes(action);
      const usable = usableChannels(ctx.rec, unavailableOf(r), settings);
      const inPerson = steps(r).some((s) => s.kind === "in_person" && s.status === "passed");
      const to = inPerson ? { channel: "on site", device: null }
        : usable.app ? { channel: "registered app", device: usable.app.id }
        : usable.laptop ? { channel: "registered laptop", device: usable.laptop.id }
        : usable.email ? { channel: usable.email.label, device: null }
        : null;
      must(!isLink || to, 409, "No safe way to deliver this. An in-person check is required.");
      const used = run(
        "UPDATE action_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND cancelled_at IS NULL AND expires_at > ?",
        clock.now(), t.id, clock.now());
      must(used === 1, 403, "Refused: no valid authorization for this action");
      audit("token.used", "action-service", { account: accountId, request: requestId, detail: { token: t.id } });
      if (!isLink) {
        setState(r, "completed", "action-service");
        return { r, delivery: "done" };
      }
      const l = { id: newId("lnk"), request_id: requestId, account_id: accountId };
      insert("delivery_links", {
        ...l, hash: sha256(linkFor(l)), token_id: t.id, action, channel: to!.channel, device_id: to!.device,
        expires_at: clock.now() + settings.limits.linkMinutes * MIN,
      });
      setState(r, "link_sent", "action-service", { channel: to!.channel });
      if (to!.channel !== "on site") {
        notify(accountId, to!.channel, "link", `Your one-time link for: ${ACTION_LABEL[action]}. It works once and expires in ${settings.limits.linkMinutes} minutes.`, requestId, l.id);
      }
      return { r, delivery: to!.channel };
    });
    if (done.delivery === "done") {
      try {
        await apply(done.r, ctx.rec, t.id, done.r.action_detail);
      } catch (e) {
        tx(() => lapse(done.r));
        throw e;
      }
    }
    return { delivery: done.delivery };
  },

  async completeLink({ link, accountId, deviceId, value }) {
    const l = link ? get<LinkRow>("SELECT * FROM delivery_links WHERE hash = ?", sha256(link)) : undefined;
    if (!l || l.channel === "on site") anomaly("unknown delivery link", { accountId });
    if (l.account_id !== accountId) anomaly("delivery link used by a different person", { requestId: l.request_id, accountId: l.account_id });
    if (l.used_at !== null) anomaly("delivery link reused", { requestId: l.request_id, accountId });
    must(l.cancelled_at === null && clock.now() < l.expires_at, 410, "This link has expired or was cancelled");
    must(l.device_id === null || l.device_id === deviceId, 403, "Open this link on the registered device it was sent to");
    await finishLink(l, value, accountId);
  },

  async completeOnSite({ requestId, checkerId, value }) {
    const l = get<LinkRow>("SELECT * FROM delivery_links WHERE request_id = ? AND channel = 'on site' ORDER BY rowid DESC LIMIT 1", requestId);
    must(l, 404, "Nothing is waiting to be completed on site");
    must(l.account_id !== checkerId, 403, "You cannot do this on your own account");
    const mine = steps(load(requestId)).some((s) => s.kind === "in_person" && s.status === "passed" && s.performed_by === checkerId);
    must(mine, 403, "Only the checker who saw the employee in person can do this");
    must(l.used_at === null && l.cancelled_at === null && clock.now() < l.expires_at, 410, "The time to complete this has passed");
    await finishLink(l, value, checkerId);
  },
};
