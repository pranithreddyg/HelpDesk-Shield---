import { randomBytes } from "node:crypto";
import { clock, get, HOUR, insert, run, sha256 } from "./db.ts";
import { audit } from "./audit.ts";
import { directory } from "./identity/directory.ts";
import { must, type Portal, type Role } from "./types.ts";

export type Actor = { id: string; name: string; title: string; roles: Role[]; deviceId: string | null; deviceKind: "app" | "laptop" | null };

const readCookie = (req: Request, portal: Portal) => {
  const name = `hds_${portal}=`;
  return req.headers.get("cookie")?.split(/;\s*/).find((c) => c.startsWith(name))?.slice(name.length);
};
export const canEnter = (portal: Portal, roles: Role[]) => (portal === "request" ? roles.includes("employee") : roles.some((r) => r !== "employee"));

export function currentActor(req: Request, portal: Portal): Actor | null {
  const raw = readCookie(req, portal);
  if (!raw) return null;
  const row = get<{ id: string; name: string; title: string; roles: string; device_id: string | null; device_kind: Actor["deviceKind"] }>(
    `SELECT u.*, s.device_id, s.device_kind FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ? AND s.portal = ? AND s.expires_at > ?`,
    sha256(raw), portal, clock.now(),
  );
  return row ? { id: row.id, name: row.name, title: row.title, roles: JSON.parse(row.roles), deviceId: row.device_id, deviceKind: row.device_kind } : null;
}

const cookie = (portal: Portal, value: string, maxAge: number) => `hds_${portal}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

/** Test sign-in for seeded accounts. Real use needs company single sign-on. */
export async function signIn(portal: Portal, userId: string, device: "app" | "laptop" | "none") {
  const user = get<{ roles: string }>("SELECT roles FROM users WHERE id = ?", userId);
  must(user, 401, "Unknown test account");
  must(canEnter(portal, JSON.parse(user.roles)), 403, portal === "request" ? "The request portal is for employees who need help" : "The action portal is for staff who handle requests");
  let deviceId: string | null = null;
  if (device !== "none") {
    const rec = await directory.getEmployee(userId);
    deviceId = rec?.devices.find((d) => d.kind === device && !d.lost)?.id ?? null;
    must(deviceId, 400, device === "app" ? "This person has no registered phone. Choose an unregistered device." : "This person has no registered laptop.");
  }
  const raw = randomBytes(32).toString("base64url");
  run("DELETE FROM sessions WHERE expires_at <= ?", clock.now());
  insert("sessions", { id_hash: sha256(raw), portal, user_id: userId, device_id: deviceId, device_kind: deviceId ? device : null, expires_at: clock.now() + 8 * HOUR });
  audit("session.started", userId, { detail: { portal, device } });
  return cookie(portal, raw, 8 * 3600);
}

export function signOut(req: Request, portal: Portal) {
  const raw = readCookie(req, portal);
  if (raw) run("DELETE FROM sessions WHERE id_hash = ?", sha256(raw));
  return cookie(portal, "", 0);
}
