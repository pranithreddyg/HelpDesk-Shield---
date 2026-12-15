// Every endpoint is a row in ROUTES and must name its roles, so nothing can be added without a role check.
import { actionService } from "./actions.ts";
import { audit } from "./audit.ts";
import { canEnter, currentActor, signIn, signOut, type Actor } from "./auth.ts";
import { all } from "./db.ts";
import { DirectoryConfigError } from "./identity/directory.ts";
import { directReset, onlineStatus, setOnline } from "./identity/mock-server.ts";
import { IdentityUnavailable } from "./identity/types.ts";
import { reconcileSideDoor, resolveIncident } from "./incidents.ts";
import { activePolicy, decidePolicy, listPolicies, proposePolicy, SIGNALS } from "./policy.ts";
import { ACTIONS, ApiError, CHANNELS, must, ORIGINS, PORTALS, PRESSURE, REASONS, type Action, type Portal, type Role, type Unavailable } from "./types.ts";
import * as views from "./views.ts";
import * as flow from "./workflow.ts";

type Body = Record<string, unknown>;
type Ctx = { actor: Actor; id: string; body: Body; url: URL; req: Request };
type Route = [method: "GET" | "POST" | "DELETE", path: string, roles: Role[] | "public", run: (c: Ctx) => unknown];

// ---- Input checks -------------------------------------------------------------------------------

const str = (v: unknown, name: string, max = 200): string => {
  must(typeof v === "string" && v.trim() && v.length <= max, 400, `${name} is required`);
  return v.trim();
};
const opt = (v: unknown, name: string, max = 200) => (v === undefined || v === null || v === "" ? undefined : str(v, name, max));
const oneOf = <T extends string>(v: unknown, list: readonly T[], name: string): T => {
  must(list.includes(v as T), 400, `${name} is not valid`);
  return v as T;
};
const listOf = <T>(v: unknown, name: string, each: (x: unknown) => T): T[] => {
  if (v === undefined) return [];
  must(Array.isArray(v) && v.length <= 20, 400, `${name} is not valid`);
  return v.map(each);
};
const unavailable = (v: unknown): Unavailable[] =>
  listOf(v, "Unavailable channels", (x) => {
    const o = (x ?? {}) as Body;
    return { channel: oneOf(o.channel, CHANNELS, "Channel"), reason: oneOf(o.reason, REASONS, "Reason") };
  });
const pressure = (v: unknown) => listOf(v, "Observations", (x) => oneOf(x, PRESSURE, "Observation"));
export const PERMISSIONS = ["Finance reports (read)", "Customer records (read)", "Production support"] as const;
const actionDetail = (action: Action, v: unknown) => (action === "permission_elevation" ? oneOf(v, PERMISSIONS, "Permission") : null);

/** shortcut: spots common forms of passwords and codes, use a secrets scanner before real employees type here. */
const SECRET = /\b\d{6,8}\b|\b(password|passcode|pin|code)\b\s*(is|:|=)/i;
const message = (v: unknown) => {
  const text = opt(v, "Message", 500);
  must(!text || !SECRET.test(text), 400, "Never send a password or code. Remove it and try again.");
  return text;
};
/** The bytes decide the type, never the sender. SVG is left out because it can carry scripts. */
const image = (v: unknown): { type: string; data: Buffer } | null => {
  if (v === undefined || v === null) return null;
  must(typeof v === "string" && v.length <= 2_700_000, 413, "The image is too large. The limit is 2 MB.");
  const data = Buffer.from(v, "base64");
  const type = data.subarray(0, 3).toString("hex") === "ffd8ff" ? "image/jpeg" : data.subarray(0, 8).toString("hex") === "89504e470d0a1a0a" ? "image/png" : null;
  must(type, 400, "Attach a JPEG or PNG image");
  return { type, data };
};
const messageFrom = (b: Body): flow.Message | null => {
  const m = { body: message(b.message) ?? "", image: image(b.image) };
  return m.body || m.image ? m : null;
};
const sendImage = (i: { type: string; data: Uint8Array<ArrayBuffer> }) =>
  new Response(i.data, { headers: { "content-type": i.type, "content-disposition": "inline" } });

const demoControls = () => process.env.DEMO_CONTROLS === "1";
const ok = { ok: true };
const portalOf = (id: string): Portal => oneOf(id, PORTALS, "Portal");
/** The path decides which portal's session counts, so one portal's sign-in is worth nothing in the other. */
const portalFor = (path: string): Portal => (path === "me" || path.startsWith("me/") ? "request" : "action");

// ---- Routes -------------------------------------------------------------------------------------

const ANYONE: Role[] = ["employee"];
const AGENT: Role[] = ["agent"];
const CHECKER: Role[] = ["identity_checker"];
const MANAGER: Role[] = ["manager"];
const SECURITY: Role[] = ["security_admin"];

export const ROUTES: Route[] = [
  ["GET", "session/:id", "public", ({ req, id }) => ({
    user: currentActor(req, portalOf(id)),
    demoControls: demoControls(),
    accounts: all<{ id: string; name: string; title: string; roles: string }>("SELECT * FROM users ORDER BY id").map((u) => ({ ...u, roles: JSON.parse(u.roles) as Role[] }))
      .filter((u) => canEnter(portalOf(id), u.roles)),
  })],
  ["POST", "session/:id", "public", async ({ id, body }) => {
    const cookie = await signIn(portalOf(id), str(body.userId, "Account"), oneOf(body.device ?? "none", ["app", "laptop", "none"], "Device"));
    return Response.json(ok, { headers: { "set-cookie": cookie } });
  }],
  ["DELETE", "session/:id", "public", ({ req, id }) => Response.json(ok, { headers: { "set-cookie": signOut(req, portalOf(id)) } })],

  ["GET", "me", ANYONE, ({ actor }) => views.employeeHome(actor)],
  ["POST", "me/requests", ANYONE, async ({ actor, body }) => {
    const action = oneOf(body.action, ACTIONS, "Action");
    return { id: await flow.openInPortal(actor, { action, actionDetail: actionDetail(action, body.actionDetail), unavailable: unavailable(body.unavailable) }, messageFrom(body)) };
  }],
  ["POST", "me/requests/:id/messages", ANYONE, ({ actor, id, body }) => {
    const m = messageFrom(body);
    must(m, 400, "Write a message or attach an image");
    flow.sendMessage(actor, id, m);
    return ok;
  }],
  ["GET", "me/images/:id", ANYONE, ({ actor, id }) => sendImage(views.messageImage(id, { account: actor.id }))],
  ["POST", "me/requests/:id/respond", ANYONE, async ({ actor, id, body }) => {
    await flow.respond(actor, id, oneOf(body.decision, ["confirm", "deny", "not_me"], "Answer"));
    return ok;
  }],
  ["POST", "me/links", ANYONE, async ({ actor, body }) => {
    await actionService.completeLink({ link: opt(body.token, "Link"), accountId: actor.id, deviceId: actor.deviceId, value: opt(body.value, "Value") });
    return ok;
  }],

  ["GET", "agent/requests", AGENT, ({ actor }) => views.agentList(actor)],
  ["POST", "agent/requests", AGENT, async ({ actor, body }) => {
    const action = oneOf(body.action, ACTIONS, "Action");
    const claim = {
      name: str(body.name, "Claimed name", 100), employeeId: opt(body.employeeId, "Employee ID", 20),
      department: opt(body.department, "Department", 100), manager: opt(body.manager, "Manager", 100),
    };
    const id = await flow.openByAgent(actor, {
      claim, action, actionDetail: actionDetail(action, body.actionDetail), origin: oneOf(body.origin, ORIGINS.filter((o) => o !== "portal"), "Origin"),
      contactChannel: opt(body.contactChannel, "Contact channel", 100), callbackOffered: opt(body.callbackOffered, "Offered number", 100),
      pressure: pressure(body.pressure), unavailable: unavailable(body.unavailable), notes: opt(body.notes, "Notes", 2000) ?? "",
    });
    return { id };
  }],
  ["GET", "agent/requests/:id", AGENT, ({ actor, id }) => (flow.mine(actor, id), views.agentDetail(actor, id))],
  ["GET", "agent/images/:id", AGENT, ({ actor, id }) => sendImage(views.messageImage(id, { agent: actor.id }))],
  ["POST", "agent/requests/:id/claim", AGENT, ({ actor, id }) => (flow.claimPortalRequest(actor, id), ok)],
  ["POST", "agent/requests/:id/observations", AGENT, async ({ actor, id, body }) => {
    await flow.observe(actor, id, {
      pressure: pressure(body.pressure), unavailable: unavailable(body.unavailable),
      callbackOffered: opt(body.callbackOffered, "Offered number", 100), notes: opt(body.notes, "Notes", 2000),
    });
    return ok;
  }],
  ["POST", "agent/requests/:id/prompt", AGENT, async ({ actor, id }) => (await flow.resendPrompt(actor, id), ok)],
  ["POST", "agent/requests/:id/callback", AGENT, ({ actor, id }) => flow.placeCallback(actor, id)],
  ["POST", "agent/requests/:id/callback-result", AGENT, async ({ actor, id, body }) => {
    const outcome = oneOf(body.outcome, ["confirmed", "denied", "no_answer"], "Outcome");
    await flow.callbackResult(actor, id, outcome, outcome === "confirmed" ? oneOf(body.statedAction, ACTIONS, "Action stated on the call") : undefined);
    return ok;
  }],
  ["POST", "agent/requests/:id/id-check", AGENT, async ({ actor, id, body }) => {
    await flow.arrangeIdCheck(actor, id, oneOf(body.method, ["in_person", "video"], "Method"));
    return ok;
  }],
  ["POST", "agent/requests/:id/execute", AGENT, async ({ actor, id }) => {
    await flow.execute(actor, id);
    return ok;
  }],

  ["GET", "checker/checks", CHECKER, ({ actor }) => views.checksFor(actor, "checker")],
  ["POST", "checker/checks/:id", CHECKER, async ({ actor, id, body }) => {
    const document = oneOf(body.documentType, ["Employee badge", "Passport", "Driving licence", "National ID card"], "Document type");
    await flow.recordCheck(actor, id, oneOf(body.kind, ["in_person", "video_checker"], "Check"), oneOf(body.result, ["confirmed", "not_match", "unsure"], "Result"), document);
    return ok;
  }],
  ["POST", "checker/checks/:id/complete", CHECKER, async ({ actor, id, body }) => {
    await actionService.completeOnSite({ requestId: id, checkerId: actor.id, value: opt(body.value, "Value") });
    return ok;
  }],

  ["GET", "manager/checks", MANAGER, ({ actor }) => views.checksFor(actor, "manager")],
  ["POST", "manager/checks/:id", MANAGER, async ({ actor, id, body }) => {
    must(body.knowsPerson === true, 400, "Only confirm someone you know personally");
    await flow.recordCheck(actor, id, "video_manager", oneOf(body.result, ["confirmed", "not_match", "unsure"], "Result"), null);
    return ok;
  }],
  ["GET", "approvals", ["manager", "security_admin"], ({ actor }) => views.approvalsFor(actor)],
  ["POST", "approvals/:id", ["manager", "security_admin"], async ({ actor, id, body }) => {
    await flow.decideApproval(actor, id, oneOf(body.decision, ["approve", "reject"], "Decision") === "approve");
    return ok;
  }],

  ["GET", "security/dashboard", SECURITY, () => {
    let identityOnline = true;
    try {
      reconcileSideDoor();
    } catch (e) {
      if (!(e instanceof IdentityUnavailable)) throw e;
      identityOnline = false;
    }
    return { ...views.dashboard(), identityOnline };
  }],
  ["GET", "security/requests/:id", SECURITY, ({ id }) => views.securityDetail(id)],
  ["GET", "security/images/:id", SECURITY, ({ id }) => sendImage(views.messageImage(id, {}))],
  ["POST", "security/incidents/:id/resolve", SECURITY, ({ actor, id, body }) => {
    resolveIncident(actor, id, opt(body.method, "Method"), str(body.findings, "Findings", 2000));
    return ok;
  }],
  ["GET", "policy", SECURITY, () => ({ active: activePolicy().version, versions: listPolicies(), signals: Object.fromEntries(Object.entries(SIGNALS).map(([k, v]) => [k, v[1]])) })],
  ["POST", "policy", SECURITY, ({ actor, body }) => proposePolicy(actor.id, body.settings, str(body.note, "Reason for the change", 500))],
  ["POST", "policy/:id", SECURITY, ({ actor, id, body }) => decidePolicy(actor.id, Number(id), oneOf(body.decision, ["approve", "reject"], "Decision") === "approve")],
  ["GET", "audit", SECURITY, ({ url }) => views.auditSearch((url.searchParams.get("q") ?? "").slice(0, 100))],
  ["GET", "audit/export", SECURITY, ({ actor }) => {
    audit("audit.exported", actor.id);
    return new Response(views.auditExport(), { headers: { "content-type": "application/json", "content-disposition": 'attachment; filename="helpdesk-shield-audit.json"' } });
  }],

  ["GET", "demo", SECURITY, () => (must(demoControls(), 404, "Not found"), { online: onlineStatus() })],
  ["POST", "demo", SECURITY, ({ actor, body }) => {
    must(demoControls(), 404, "Not found");
    if (typeof body.online === "boolean") setOnline(body.online);
    if (body.directReset !== undefined) directReset(str(body.directReset, "Employee ID"));
    audit("demo.control", actor.id, { simulated: true, detail: body });
    return ok;
  }],
];

function find(method: string, path: string): { route: Route; id: string } | null {
  const parts = path.split("/");
  for (const route of ROUTES) {
    const want = route[1].split("/");
    if (route[0] !== method || want.length !== parts.length) continue;
    if (want.every((w, i) => w === ":id" || w === parts[i])) return { route, id: parts[want.indexOf(":id")] ?? "" };
  }
  return null;
}

export async function handle(req: Request): Promise<Response> {
  const url = new URL(req.url);
  let actor: Actor | null = null;
  const path = url.pathname.replace(/^\/api\//, "");
  try {
    const hit = find(req.method, path);
    must(hit, 404, "Not found");
    const { route, id } = hit;
    if (route[2] !== "public") {
      const portal = portalFor(route[1]);
      actor = currentActor(req, portal);
      must(actor, 401, `Sign in to the ${portal} portal first`);
      if (!route[2].some((r) => actor!.roles.includes(r))) {
        audit("access.refused", actor.id, { detail: { method: req.method, path: route[1] } });
        throw new ApiError(403, "Your role cannot do this");
      }
    }
    let body: Body = {};
    if (req.method === "POST") {
      must(req.headers.get("content-type")?.startsWith("application/json"), 415, "Send JSON");
      const parsed: unknown = await req.json().catch(() => null);
      must(parsed && typeof parsed === "object" && !Array.isArray(parsed), 400, "Send a JSON object");
      body = parsed as Body;
    }
    const out = await route[3]({ actor: actor!, id, body, url, req });
    const res = out instanceof Response ? out : Response.json(out);
    res.headers.set("cache-control", "no-store");
    return res;
  } catch (e) {
    if (e instanceof ApiError) return Response.json({ error: e.message }, { status: e.status });
    if (e instanceof IdentityUnavailable) {
      audit("identity.unreachable", actor?.id ?? "anonymous", { detail: { method: req.method, path } });
      return Response.json({ error: "The identity service is unavailable. All sensitive actions stay locked." }, { status: 503 });
    }
    if (e instanceof DirectoryConfigError) return Response.json({ error: `Configuration error. ${e.message}` }, { status: 500 });
    console.error(e);
    return Response.json({ error: "Something went wrong. Nothing was unlocked." }, { status: 500 });
  }
}
