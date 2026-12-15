import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { beforeEach, test } from "node:test";
import {
  actionService, api, approve, as, call, callback, changes, confirm, D, DEMO, detail, idp, linkOf, mobileOf, mock, nameOf, PEOPLE, raw, reset, seed, tokenRow, trips, wait, WHO,
} from "./helpers.ts";
import { tokenFor } from "../src/lib/verification.ts";

beforeEach(reset);
const ATTACKER = "+1 555 0199";
const LOST = [{ channel: "registered app", reason: "lost" }, { channel: "work mobile", reason: "lost" }];
const DOC = "Employee badge";

test("demo 1: password reset from the portal clears at Medium with app and callback", async () => {
  const emp1 = await as(WHO.emp1, "app");
  const agent = await as(WHO.agent);
  const { id } = await emp1.ok("me/requests", { action: "password_reset" });
  await agent.ok(`agent/requests/${id}/claim`);
  assert.equal((await detail(agent, id)).band, "Medium");
  await emp1.ok(`me/requests/${id}/respond`, { decision: "confirm" });
  assert.equal((await agent.post(`agent/requests/${id}/execute`)).status, 409, "still locked after one step");
  assert.equal(await callback(agent, id, "password_reset"), "work mobile");
  assert.equal((await detail(agent, id)).verdict, "Verified");
  await agent.ok(`agent/requests/${id}/execute`);
  const link = await linkOf(emp1);
  assert.ok(link);
  assert.equal(await linkOf(await as(WHO.emp1, "none")), undefined, "the link shows only in the registered app");
  await emp1.ok("me/links", { token: link });
  assert.equal((await emp1.post("me/links", { token: link })).status, 403, "single use");
  assert.equal((await detail(agent, id)).state, "completed");
  assert.equal(changes(), 1);
});

test("demos 2 and 4: fake CFO is frozen, then linked and forced Critical with another agent", async () => {
  const a1 = await as(WHO.agent);
  const id = await call(a1, WHO.cfo, "mfa_reset", { contactChannel: ATTACKER, callbackOffered: ATTACKER, pressure: ["urgency", "authority"] });
  assert.equal((await detail(a1, id)).band, "Critical");
  assert.deepEqual(await trips(id), ["T2"]);
  const cfo = await as(WHO.cfo, "app");
  await cfo.ok(`me/requests/${id}/respond`, { decision: "not_me" });
  assert.equal((await detail(a1, id)).verdict, "Suspected impersonation");

  const a2 = await as(WHO.agent2);
  const again = await call(a2, WHO.cfo, "mfa_reset", { contactChannel: ATTACKER });
  const d = await detail(a2, again);
  assert.equal(d.band, "Critical");
  assert.ok(d.reasons.includes("Related earlier request"));
  assert.deepEqual(await trips(again), ["T4", "T6"]);
  assert.equal((await a2.post(`agent/requests/${again}/callback`)).status, 423);
  const sec = await as(WHO.sec);
  const dash = (await sec.get("security/dashboard")).body;
  assert.deepEqual(dash.incidents.map((i: any) => i.type).sort(), ["impersonation", "repeat_attempt"]);
  assert.deepEqual(dash.requests.find((r: any) => r.requestId === again).linked, [id]);

  // Release: clears the account, keeps the attacker's channel flagged.
  const inc = dash.incidents.find((i: any) => i.freezes);
  assert.equal((await sec.post(`security/incidents/${inc.id}/resolve`, { findings: "x" })).status, 400);
  await sec.ok(`security/incidents/${inc.id}/resolve`, { method: "callback", findings: "Confirmed with the CFO" });
  assert.deepEqual(await trips(await call(a1, WHO.cfo, "mfa_reset")), []);
  assert.ok((await trips(await call(a1, WHO.emp2, "mfa_reset", { contactChannel: ATTACKER }))).includes("T6"));
});

test("demo 3: lost phone passes a supervised video check and manager approval, link goes to email", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp2, "device_enrollment", { contactChannel: "+1 555 0177", unavailable: LOST });
  assert.equal((await detail(a, id)).band, "High");
  assert.equal((await (await as(WHO.emp2, "app")).post(`me/requests/${id}/respond`, { decision: "confirm" })).status, 403, "a phone claimed lost can deny but not confirm");
  await a.ok(`agent/requests/${id}/id-check`, { method: "video" });
  await (await as(WHO.checker)).ok(`checker/checks/${id}`, { kind: "video_checker", result: "confirmed", documentType: DOC });
  assert.equal((await detail(a, id)).verdict, "Not verified");
  await (await as(WHO.emp2Mgr)).ok(`manager/checks/${id}`, { knowsPerson: true, result: "confirmed" });
  assert.equal((await approve(WHO.emp2Mgr, id)).status, 200);
  await a.ok(`agent/requests/${id}/execute`);
  const emp2 = await as(WHO.emp2, "none");
  await emp2.ok("me/links", { token: await linkOf(emp2), value: "Replacement phone" });
  assert.equal((await detail(a, id)).state, "completed");
});

test("direct API calls cannot bypass verification", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "password_reset");
  assert.equal((await a.post(`agent/requests/${id}/execute`)).status, 409);
  assert.equal((await a.post(`agent/requests/${id}/execute`, { state: "unlocked", role: "security_admin", token: "x" })).status, 409);
  assert.equal((await a.post(`agent/requests/${id}/callback-result`, { outcome: "confirmed", statedAction: "password_reset" })).status, 409, "no call was placed");
  await a.ok(`agent/requests/${id}/callback`);
  await a.ok(`agent/requests/${id}/callback-result`, { outcome: "confirmed", statedAction: "mfa_reset" });
  assert.ok(!(await detail(a, id)).steps.find((s: any) => s.kind === "callback").done, "wrong action named on the call");
  assert.equal((await (await as(WHO.agent2)).get(`agent/requests/${id}`)).status, 404);
  assert.equal((await (await as(WHO.emp2, "app")).post(`me/requests/${id}/respond`, { decision: "confirm" })).status, 404);
  assert.equal((await (await as(WHO.emp1, "none")).post(`me/requests/${id}/respond`, { decision: "confirm" })).status, 403);
  assert.equal(changes(), 0);
});

test("missing, unknown, expired, reused, cancelled and mismatched tokens are refused and logged", async () => {
  const a = await as(WHO.agent);
  const unlock = async (who: string) => {
    const id = await call(a, who, "account_unlock");
    await confirm(who, id);
    return { id, t: tokenRow(id) };
  };
  const { id, t } = await unlock(WHO.emp1);
  const token = tokenFor(t);
  const good = { token, requestId: id, accountId: WHO.emp1, action: "account_unlock" as const };
  const other = await call(a, WHO.emp2, "account_unlock");
  const refused = (x: object) => assert.rejects(actionService.perform({ ...good, ...x }), /no valid authorization/);
  await refused({ token: undefined });
  await refused({ token: "made-up" });
  await refused({ action: "password_reset" });
  await refused({ accountId: WHO.emp2 });
  await refused({ requestId: other, accountId: WHO.emp2 });
  assert.equal(changes(), 0);
  await actionService.perform(good);
  await refused({});
  assert.equal(changes(), 1);
  const second = await unlock(WHO.emp2);
  wait(10 * D.MIN);
  await refused({ token: tokenFor(second.t), requestId: second.id, accountId: WHO.emp2 });
  assert.equal(D.get<any>("SELECT count(*) n FROM incidents WHERE type = 'token_anomaly'").n, 7);
  assert.equal(D.get("SELECT 1 FROM action_tokens WHERE hash = ?", token), undefined, "only hashes are stored");
});

test("time limits: token expiry repeats the last step, 60 minutes repeats everything", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "password_reset");
  await confirm(WHO.emp1, id);
  await callback(a, id, "password_reset");
  wait(10 * D.MIN);
  let d = await detail(a, id);
  assert.deepEqual([d.state, ...d.steps.map((s: any) => s.done)], ["open", true, false]);
  wait(50 * D.MIN);
  d = await detail(a, id);
  assert.deepEqual([d.state, ...d.steps.map((s: any) => s.done)], ["open", false, false]);
});

test("a rise in band cancels an issued token", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "account_unlock");
  await confirm(WHO.emp1, id);
  await a.ok(`agent/requests/${id}/observations`, { callbackOffered: ATTACKER });
  assert.equal((await a.post(`agent/requests/${id}/execute`)).status, 409);
  assert.ok(tokenRow(id).cancelled_at);
});

test("self-approval, self-checking and self-release are refused", async () => {
  const a = await as(WHO.agent);
  const own = await as(WHO.agent);
  assert.equal((await own.post("agent/requests", { name: nameOf(WHO.agent), origin: "phone", action: "account_unlock" })).status, 403);

  // This person is an agent and an identity checker, and opened this request.
  const both = await as(WHO.agent2);
  const id = await call(both, WHO.emp2, "device_enrollment", { unavailable: LOST });
  await both.ok(`agent/requests/${id}/id-check`, { method: "in_person" });
  assert.equal((await both.post(`checker/checks/${id}`, { kind: "in_person", result: "confirmed", documentType: DOC })).status, 403);

  // A checker cannot check their own account.
  const self = await call(a, WHO.checker, "device_enrollment", { unavailable: LOST });
  await a.ok(`agent/requests/${self}/id-check`, { method: "in_person" });
  assert.equal((await (await as(WHO.checker)).post(`checker/checks/${self}`, { kind: "in_person", result: "confirmed", documentType: DOC })).status, 403);

  // A manager's own request goes to someone else, even if the row names them.
  const mgr = await call(a, WHO.emp1Mgr, "permission_elevation", { actionDetail: "Production support" });
  await confirm(WHO.emp1Mgr, mgr);
  await callback(a, mgr, "permission_elevation");
  const row = D.get<any>("SELECT * FROM approvals WHERE request_id = ?", mgr);
  assert.notEqual(row.assigned_to, WHO.emp1Mgr);
  D.run("UPDATE approvals SET assigned_to = ? WHERE id = ?", WHO.emp1Mgr, row.id);
  assert.equal((await (await as(WHO.emp1Mgr)).post(`approvals/${row.id}`, { decision: "approve" })).status, 403);

  // A security admin cannot release their own account.
  const s = await call(a, WHO.sec, "password_reset");
  await (await as(WHO.sec, "app")).ok(`me/requests/${s}/respond`, { decision: "not_me" });
  const inc = D.get<any>("SELECT id FROM incidents WHERE freezes = 1").id;
  const release = { method: "callback", findings: "ok" };
  assert.equal((await (await as(WHO.sec)).post(`security/incidents/${inc}/resolve`, release)).status, 403);
  assert.equal((await (await as(WHO.sec2)).post(`security/incidents/${inc}/resolve`, release)).status, 200);
});

test("manager and security approvals must come from different people", async () => {
  D.run("UPDATE users SET roles = ? WHERE id = ?", '["employee","manager","security_admin"]', WHO.emp1Mgr);
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "password_reset", { callbackOffered: ATTACKER });
  await confirm(WHO.emp1, id);
  await callback(a, id, "password_reset");
  assert.equal((await approve(WHO.emp1Mgr, id)).status, 200);
  const row = D.get<any>("SELECT id FROM approvals WHERE request_id = ? AND kind = 'security'", id);
  D.run("UPDATE approvals SET assigned_to = ? WHERE id = ?", WHO.emp1Mgr, row.id);
  assert.equal((await (await as(WHO.emp1Mgr)).post(`approvals/${row.id}`, { decision: "approve" })).status, 403);
  assert.equal((await detail(a, id)).verdict, "Not verified");
  assert.equal((await approve(WHO.sec2, id)).status, 200);
  assert.equal((await detail(a, id)).verdict, "Verified");
});

test("video checks cannot pass Critical or privileged requests; in-person can", async () => {
  const a = await as(WHO.agent);
  const priv = await call(a, WHO.admin, "device_enrollment", { unavailable: LOST });
  assert.equal((await detail(a, priv)).band, "Critical");
  assert.equal((await a.post(`agent/requests/${priv}/id-check`, { method: "video" })).status, 409);
  await a.ok(`agent/requests/${priv}/id-check`, { method: "in_person" });
  const checker = await as(WHO.checker);
  await checker.ok(`checker/checks/${priv}`, { kind: "in_person", result: "confirmed", documentType: DOC });
  assert.equal((await approve("E1004", priv)).status, 200);
  assert.equal((await approve(WHO.sec, priv)).status, 200);
  await a.ok(`agent/requests/${priv}/execute`);
  await checker.ok(`checker/checks/${priv}/complete`, { value: "New phone" });
  assert.equal((await detail(a, priv)).state, "completed");

  // A video check that already passed stops counting if the request becomes Critical.
  const id = await call(a, WHO.emp2, "device_enrollment", { unavailable: LOST });
  await a.ok(`agent/requests/${id}/id-check`, { method: "video" });
  await checker.ok(`checker/checks/${id}`, { kind: "video_checker", result: "confirmed", documentType: DOC });
  await a.ok(`agent/requests/${id}/observations`, { callbackOffered: ATTACKER });
  assert.equal((await (await as(WHO.emp2Mgr)).post(`manager/checks/${id}`, { knowsPerson: true, result: "confirmed" })).status, 409);
});

test("recently changed numbers are never called", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, "E1020", "password_reset");
  await confirm("E1020", id);
  assert.equal(await callback(a, id, "password_reset"), "desk phone");
  idp("DELETE FROM contacts WHERE emp_no = 'E1020' AND label = 'desk phone'");
  const none = await call(a, "E1020", "mfa_reset");
  assert.equal((await a.post(`agent/requests/${none}/callback`)).status, 409);
  assert.ok((await detail(a, none)).steps.some((s: any) => s.kind === "id_check"));
});

test("an identity server outage blocks actions, but reporting still works", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "account_unlock");
  const emp1 = await as(WHO.emp1, "app");
  await confirm(WHO.emp1, id);
  mock.setOnline(false);
  assert.equal((await a.post(`agent/requests/${id}/execute`)).status, 503);
  assert.equal((await a.post("agent/requests", { name: nameOf(WHO.emp1), origin: "phone", action: "account_unlock" })).status, 503);
  assert.equal((await emp1.post(`me/requests/${id}/respond`, { decision: "not_me" })).status, 200);
  mock.setOnline(true);
  assert.equal(changes(), 0);
});

test("a direct reset in the identity system raises an alert", async () => {
  const sec = await as(WHO.sec);
  await sec.ok("demo", { directReset: WHO.emp1 });
  const dash = (await sec.get("security/dashboard")).body;
  assert.equal(dash.incidents.filter((i: any) => i.type === "side_door").length, 1);
  assert.equal((await sec.get("security/dashboard")).body.incidents.length, 1, "alerts once");
});

test("every endpoint enforces its role", async () => {
  const people: Record<string, string> = { employee: WHO.emp1, agent: WHO.agent, manager: WHO.emp1Mgr, security_admin: WHO.sec, identity_checker: WHO.checker };
  for (const [method, path, roles] of api.ROUTES) {
    if (roles === "public") continue;
    const p = path.replace(":id", "x");
    assert.equal((await raw(method, p)).status, 401, `${method} ${path} signed out`);
    if (roles.includes("employee")) continue;
    for (const [role, who] of Object.entries(people)) {
      if (roles.includes(role as any)) continue;
      const c = await as(who);
      // Plain employees cannot even hold an action portal session.
      assert.equal((await raw(method, p, {}, c.cookie)).status, role === "employee" ? 401 : 403, `${method} ${path} as ${role}`);
    }
  }
});

test("the two portals are separate: a session from one is worth nothing in the other", async () => {
  assert.equal((await raw("POST", "session/action", { userId: WHO.emp1 })).status, 403, "employees cannot enter the action portal");
  assert.equal((await raw("POST", "session/other", { userId: WHO.agent })).status, 400);
  const request = (await raw("POST", "session/request", { userId: WHO.agent, device: "app" })).cookie;
  const action = (await raw("POST", "session/action", { userId: WHO.agent })).cookie;
  assert.equal((await raw("GET", "me", undefined, request)).status, 200);
  assert.equal((await raw("GET", "agent/requests", undefined, action)).status, 200);
  assert.equal((await raw("GET", "agent/requests", undefined, request)).status, 401);
  assert.equal((await raw("GET", "me", undefined, action)).status, 401);
  // Renaming the cookie does not help: the server remembers which portal each session belongs to.
  assert.equal((await raw("GET", "agent/requests", undefined, request.replace("hds_request", "hds_action"))).status, 401);
  assert.equal((await raw("GET", "me", undefined, action.replace("hds_action", "hds_request"))).status, 401);
  // Signing out of one portal leaves the other alone.
  await raw("DELETE", "session/request", undefined, `${request}; ${action}`);
  assert.equal((await raw("GET", "me", undefined, request)).status, 401);
  assert.equal((await raw("GET", "agent/requests", undefined, action)).status, 200);
});

test("agent and employee responses hold no stored values, internal reasons or links", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.admin, "mfa_reset", { employeeId: undefined, contactChannel: ATTACKER, callbackOffered: ATTACKER });
  const open = (await a.get(`agent/requests/${id}`)).text;
  const me = (await (await as(WHO.admin, "app")).get("me")).text;
  const p = PEOPLE.find((x) => x.id === WHO.admin)!;
  for (const secret of [p.id, p.title, nameOf("E1004"), mobileOf(p.id), "example.com", "dev_", "T1", "T2", "weight", "score", "rivileged"]) {
    assert.ok(!open.includes(secret), `agent response contains ${secret}`);
  }
  for (const secret of ["Critical", "reasons", "band", "T1", "weight"]) assert.ok(!me.includes(secret), `employee response contains ${secret}`);

  const reset = await call(a, WHO.emp1, "password_reset");
  await confirm(WHO.emp1, reset);
  await callback(a, reset, "password_reset");
  const exec = await a.post(`agent/requests/${reset}/execute`);
  const link = await linkOf(await as(WHO.emp1, "app"));
  assert.ok(link && !(exec.text + (await a.get(`agent/requests/${reset}`)).text).includes(link));
});

test("policy changes need a second security admin and cannot go below the floor", async () => {
  const s1 = await as(WHO.sec);
  const { versions } = (await s1.get("policy")).body;
  const settings = versions[0].settings;
  assert.equal((await s1.post("policy", { note: "x", settings: { ...settings, minimums: { ...settings.minimums, mfa_reset: "Low" } } })).status, 400);
  const { version } = await s1.ok("policy", { note: "Urgency matters more", settings: { ...settings, weights: { ...settings.weights, urgency: 20 } } });
  assert.equal((await s1.post(`policy/${version}`, { decision: "approve" })).status, 403);
  assert.equal((await (await as(WHO.sec2)).post(`policy/${version}`, { decision: "approve" })).status, 200);
  assert.equal((await s1.get("policy")).body.active, version);
});

test("the audit log refuses edits and detects an altered row", async () => {
  await call(await as(WHO.agent), WHO.emp1, "password_reset");
  const sec = await as(WHO.sec);
  assert.equal((await sec.get("audit")).body.chain.ok, true);
  assert.throws(() => D.run("UPDATE audit_events SET actor = 'x' WHERE seq = 3"), /append-only/);
  assert.throws(() => D.run("DELETE FROM audit_events WHERE seq = 3"), /append-only/);
  const c = new DatabaseSync(join(D.dataDir, "app.db"));
  c.exec("DROP TRIGGER audit_no_update; UPDATE audit_events SET actor = 'x' WHERE seq = 3; CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END");
  c.close();
  const { chain } = (await sec.get("audit")).body;
  assert.deepEqual([chain.ok, chain.brokenAt], [false, 3]);
});

test("only the action service imports the identity writer", () => {
  const dir = join(import.meta.dirname, "../src/lib");
  const users = readdirSync(dir).filter((f) => f.endsWith(".ts") && readFileSync(join(dir, f), "utf8").includes("identity/writer"));
  assert.deepEqual(users, ["actions.ts"]);
});

test("the demo has ten numbered employees who ask and five staff who act", async () => {
  seed(DEMO);
  const accounts = async (portal: string) => (await raw("GET", `session/${portal}`)).body.accounts.map((a: any) => a.name);
  assert.deepEqual(await accounts("request"), Array.from({ length: 10 }, (_, i) => `Employee ${i + 1}`));
  assert.deepEqual(await accounts("action"), ["Help Desk Agent 1", "Help Desk Agent 2", "Identity Checker", "Manager", "Security Admin"]);
  assert.equal((await raw("POST", "session/request", { userId: "S2021" })).status, 403);
});

test("a requester's messages reach the agent, prove nothing, and cannot carry codes", async () => {
  const emp1 = await as(WHO.emp1, "app");
  const a = await as(WHO.agent);
  const text = "<b>Urgent</b>, please call me on +1 555 0199";
  const { id } = await emp1.ok("me/requests", { action: "password_reset", message: text });
  await a.ok(`agent/requests/${id}/claim`);
  const before = await detail(a, id);
  assert.deepEqual(before.messages.map((m: any) => m.body), [text]);
  await emp1.ok(`me/requests/${id}/messages`, { message: "I am at my desk until 5" });
  const after = await detail(a, id);
  assert.equal(after.messages.length, 2);
  assert.deepEqual([after.band, after.state, after.steps], [before.band, before.state, before.steps]);

  for (const bad of ["my code is 123456", "password: hunter2", "482913", "", "x".repeat(501)]) {
    assert.equal((await emp1.post(`me/requests/${id}/messages`, { message: bad })).status, 400, bad.slice(0, 20));
  }
  assert.equal((await emp1.post("me/requests", { action: "mfa_reset", message: "the PIN is 4821" })).status, 400);
  assert.equal((await emp1.get("me")).body.requests.length, 1, "a refused message opens no request");
  assert.equal((await (await as(WHO.emp2, "app")).post(`me/requests/${id}/messages`, { message: "hello" })).status, 404);
  for (let i = 0; i < 8; i++) await emp1.ok(`me/requests/${id}/messages`, { message: "hello" });
  assert.equal((await emp1.post(`me/requests/${id}/messages`, { message: "hello" })).status, 429);
  await emp1.ok(`me/requests/${id}/respond`, { decision: "deny" });
  assert.equal((await emp1.post(`me/requests/${id}/messages`, { message: "hello" })).status, 409, "closed");
});

test("images reach only the owner, the handling agent and security, and prove nothing", async () => {
  const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");
  const emp1 = await as(WHO.emp1, "app");
  const a = await as(WHO.agent);
  const { id } = await emp1.ok("me/requests", { action: "password_reset", image: png.toString("base64") });
  const image = (await emp1.get("me")).body.requests[0].messages[0].image;
  const fetchAs = async (c: { cookie: string }, portal: string) => api.handle(new Request(`http://test/api/${portal}/images/${image}`, { headers: { cookie: c.cookie } }));
  assert.equal((await fetchAs(a, "agent")).status, 404, "not handling it yet");
  await a.ok(`agent/requests/${id}/claim`);
  const d = await detail(a, id);
  assert.deepEqual([d.band, d.state, d.steps.filter((s: any) => s.done).length], ["Medium", "open", 0]);
  for (const [c, portal] of [[emp1, "me"], [a, "agent"], [await as(WHO.sec), "security"]] as const) {
    const res = await fetchAs(c, portal);
    assert.equal(res.headers.get("content-type"), "image/png");
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), png);
  }
  assert.equal((await fetchAs(await as(WHO.emp2, "app"), "me")).status, 404);
  assert.equal((await fetchAs(await as(WHO.agent2), "agent")).status, 404);
  const send = async (body: object) => (await emp1.post(`me/requests/${id}/messages`, body)).status;
  assert.equal(await send({ image: Buffer.from("<svg onload='alert(1)'/>").toString("base64") }), 400);
  assert.equal(await send({ image: "A".repeat(2_700_001) }), 413);
  assert.equal(await send({}), 400);
});
