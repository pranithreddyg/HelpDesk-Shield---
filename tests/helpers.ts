import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), "hds-test-"));
process.env.DEMO_CONTROLS = "1";
const lib = "../src/lib";
export const D = (await import(`${lib}/db.ts`)) as typeof import("../src/lib/db.ts");
export const { seed, mobileOf, DEMO } = (await import(`${lib}/seed.ts`)) as typeof import("../src/lib/seed.ts");
export const api = (await import(`${lib}/api.ts`)) as typeof import("../src/lib/api.ts");
export const { actionService } = (await import(`${lib}/actions.ts`)) as typeof import("../src/lib/actions.ts");
export const mock = (await import(`${lib}/identity/mock-server.ts`)) as typeof import("../src/lib/identity/mock-server.ts");

const { CAST } = (await import("./cast.ts")) as typeof import("./cast.ts");
export const PEOPLE = CAST.people;

let offset = 0;
D.clock.now = () => Date.now() + offset;
export const wait = (ms: number) => void (offset += ms);
export function reset() {
  offset = 0;
  mock.onlineStatus();
  seed(CAST);
}
export function idp(sql: string, ...p: (string | number | null)[]) {
  const c = new DatabaseSync(mock.identityPath);
  c.prepare(sql).run(...p);
  c.close();
}

export const WHO = {
  ceo: "E1001", cfo: "E1002", coo: "E1003", admin: "E1005", agent: "E1006", agent2: "E1007", checker: "E1008", checker2: "E1009",
  sec: "E1010", sec2: "E1011", sec3: "E1012", emp1: "E1013", emp1Mgr: "E1014", emp2: "E1016", emp2Mgr: "E1015",
};

type Res = { status: number; body: any; text: string };
export async function raw(method: string, path: string, body?: unknown, cookie = ""): Promise<Res & { cookie: string }> {
  const res = await api.handle(new Request(`http://test/api/${path}`, {
    method, headers: { cookie, "content-type": "application/json" }, body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
  }));
  const text = await res.text();
  return { status: res.status, body: JSON.parse(text), text, cookie: (res.headers.get("set-cookie") ?? "").split(";")[0] };
}

export class Client {
  cookie: string;
  constructor(cookie: string) {
    this.cookie = cookie;
  }
  get = (path: string) => raw("GET", path, undefined, this.cookie);
  post = (path: string, body?: unknown) => raw("POST", path, body, this.cookie);
  async ok(path: string, body?: unknown) {
    const r = await this.post(path, body);
    if (r.status !== 200) throw new Error(`${path}: ${r.status} ${r.text}`);
    return r.body;
  }
}
export async function as(id: string, device: "app" | "laptop" | "none" = "none") {
  // One person with both portals open. Employees without a staff role only get the request portal.
  const r = await raw("POST", "session/request", { userId: id, device });
  if (r.status !== 200) throw new Error(r.text);
  const staff = await raw("POST", "session/action", { userId: id });
  return new Client(`${r.cookie}; ${staff.cookie}`);
}

export const nameOf = (id: string) => PEOPLE.find((p) => p.id === id)!.name;
/** Opens a phone request. `from` defaults to the number on file. */
export async function call(agent: Client, account: string, action: string, extra: Record<string, unknown> = {}): Promise<string> {
  return (await agent.ok("agent/requests", { name: nameOf(account), employeeId: account, origin: "phone", action, contactChannel: mobileOf(account), ...extra })).id;
}
export const detail = async (c: Client, id: string) => (await c.get(`agent/requests/${id}`)).body;
export const assessment = async (id: string) => (await (await as(WHO.sec2)).get(`security/requests/${id}`)).body;
export const trips = async (id: string) => (await assessment(id)).assessments[0].tripwires.map((t: any) => t.id) as string[];

export async function confirm(account: string, id: string) {
  await (await as(account, "app")).ok(`me/requests/${id}/respond`, { decision: "confirm" });
}
export async function callback(agent: Client, id: string, action: string) {
  const { label } = await agent.ok(`agent/requests/${id}/callback`);
  await agent.ok(`agent/requests/${id}/callback-result`, { outcome: "confirmed", statedAction: action });
  return label as string;
}
export async function approve(approver: string, requestId: string, decision = "approve") {
  const c = await as(approver);
  const a = (await c.get("approvals")).body.find((x: any) => x.requestId === requestId && x.status === "pending");
  if (!a) throw new Error(`no approval for ${approver}`);
  return c.post(`approvals/${a.id}`, { decision });
}
export const linkOf = async (c: Client) => (await c.get("me")).body.messages.find((m: any) => m.link)?.link?.token as string | undefined;
export const tokenRow = (id: string) => D.get<any>("SELECT * FROM action_tokens WHERE request_id = ? ORDER BY rowid DESC LIMIT 1", id);
export const changes = () => mock.connect("read").prepare("SELECT * FROM change_log").all().length;
