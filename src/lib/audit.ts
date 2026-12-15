import { all, clock, get, insert, sha256, tx } from "./db.ts";

export type AuditRow = {
  seq: number; at: number; actor: string; type: string; account_id: string | null; request_id: string | null;
  simulated: number; detail: string; prev_hash: string; hash: string;
};
const GENESIS = "0".repeat(64);
const hashRow = (r: Omit<AuditRow, "hash">) =>
  sha256(JSON.stringify([r.seq, r.at, r.actor, r.type, r.account_id, r.request_id, r.simulated, r.detail, r.prev_hash]));

export function audit(
  type: string,
  actor: string,
  opts: { account?: string | null; request?: string | null; simulated?: boolean; detail?: unknown } = {},
) {
  tx(() => {
    const last = get<{ seq: number; hash: string }>("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1");
    const row = {
      seq: (last?.seq ?? 0) + 1,
      at: clock.now(),
      actor,
      type,
      account_id: opts.account ?? null,
      request_id: opts.request ?? null,
      simulated: opts.simulated ? 1 : 0,
      detail: JSON.stringify(opts.detail ?? {}),
      prev_hash: last?.hash ?? GENESIS,
    };
    insert("audit_events", { ...row, hash: hashRow(row) });
  });
}

export function verifyChain(): { ok: boolean; rows: number; brokenAt: number | null; lastHash: string } {
  let prev = GENESIS;
  let seq = 0;
  const rows = all<AuditRow>("SELECT * FROM audit_events ORDER BY seq");
  for (const r of rows) {
    if (r.seq !== seq + 1 || r.prev_hash !== prev || r.hash !== hashRow(r)) {
      return { ok: false, rows: rows.length, brokenAt: r.seq, lastHash: prev };
    }
    prev = r.hash;
    seq = r.seq;
  }
  return { ok: true, rows: rows.length, brokenAt: null, lastHash: prev };
}

export const countRecent = (type: string, column: "actor" | "account_id" | "request_id", value: string, windowMs: number) =>
  get<{ n: number }>(
    `SELECT count(*) n FROM audit_events WHERE type = ? AND ${column} = ? AND at > ?`,
    type, value, clock.now() - windowMs,
  )!.n;
