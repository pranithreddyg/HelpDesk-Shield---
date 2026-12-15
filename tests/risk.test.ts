import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { as, assessment, call, D, detail, idp, mock, mobileOf, nameOf, raw, reset, trips, wait, WHO } from "./helpers.ts";
import { checkMapping, FIELD_MAP } from "../src/lib/identity/directory.ts";

beforeEach(reset);
const ATTACKER = "+1 555 0199";

test("routine requests land Low or Medium, and credential changes never score below Medium", async () => {
  const a = await as(WHO.agent);
  const band = async (action: string, extra = {}) => (await detail(a, await call(a, WHO.emp1, action, extra))).band;
  assert.equal(await band("account_unlock"), "Low");
  for (const x of ["password_reset", "mfa_reset", "recovery_contact_change", "device_enrollment"]) assert.equal(await band(x), "Medium");
  assert.equal(await band("permission_elevation", { actionDetail: "Production support" }), "High");
});

test("no usable registered app is at least High", async () => {
  const a = await as(WHO.agent);
  assert.equal((await detail(a, await call(a, "E1019", "account_unlock"))).band, "High");
  assert.equal((await detail(a, await call(a, WHO.emp1, "account_unlock", { unavailable: [{ channel: "registered app", reason: "lost" }] }))).band, "High");
});

test("T1: privileged MFA reset or enrollment, unless from the portal on a registered device", async () => {
  const a = await as(WHO.agent);
  for (const x of ["mfa_reset", "device_enrollment"]) assert.deepEqual(await trips(await call(a, WHO.admin, x)), ["T1"]);
  assert.deepEqual(await trips(await call(a, WHO.admin, "password_reset")), []);
  const safe = (await (await as(WHO.admin, "laptop")).ok("me/requests", { action: "mfa_reset" })).id;
  assert.deepEqual(await trips(safe), []);
  const unsafe = (await (await as(WHO.admin, "none")).ok("me/requests", { action: "mfa_reset" })).id;
  assert.deepEqual(await trips(unsafe), ["T1"]);
  idp("UPDATE employees SET is_admin = NULL WHERE emp_no = ?", WHO.emp1);
  assert.deepEqual(await trips(await call(a, WHO.emp1, "mfa_reset")), ["T1"], "unknown privilege is treated as privileged");
});

test("T2: offered callback number not on file", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "password_reset", { callbackOffered: ATTACKER });
  assert.deepEqual(await trips(id), ["T2"]);
  assert.equal((await detail(a, id)).band, "Critical");
  assert.deepEqual(await trips(await call(a, WHO.emp2, "password_reset", { callbackOffered: "1-555-0116" })), [], "a number on file is fine in any format");
});

test("T3: on leave, serving notice or unknown status", async () => {
  const a = await as(WHO.agent);
  for (const who of ["E1017", "E1021", "E1022"]) {
    const id = await call(a, who, "account_unlock");
    assert.deepEqual(await trips(id), ["T3"]);
    assert.equal((await detail(a, id)).band, "Critical");
  }
});

test("T4: unresolved This wasn't me report", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "password_reset");
  await (await as(WHO.emp1, "app")).ok(`me/requests/${id}/respond`, { decision: "not_me" });
  const other = await call(a, WHO.emp1, "account_unlock", { contactChannel: undefined });
  assert.deepEqual(await trips(other), ["T4"]);
});

test("T5: one channel used for different employees, except shared lines and withheld numbers", async () => {
  const a = await as(WHO.agent);
  const pair = async (ch: string | undefined, x: string, y: string) => {
    await call(a, x, "account_unlock", { contactChannel: ch });
    return trips(await call(a, y, "account_unlock", { contactChannel: ch }));
  };
  assert.deepEqual(await pair(ATTACKER, WHO.emp1, WHO.emp2), ["T5"]);
  assert.deepEqual(await pair("+1 555 0100", WHO.emp1, WHO.emp2), []);
  assert.deepEqual(await pair("withheld", WHO.emp1, WHO.emp2), []);
});

test("T6: refused in the last 7 days by account and action, or by channel; expiry does not count", async () => {
  const a = await as(WHO.agent);
  const deny = async (id: string, who: string) => (await as(who, "app")).ok(`me/requests/${id}/respond`, { decision: "deny" });
  await deny(await call(a, WHO.emp1, "password_reset", { contactChannel: ATTACKER }), WHO.emp1);
  assert.deepEqual(await trips(await call(a, WHO.emp1, "password_reset")), ["T6"], "same account and action");
  assert.deepEqual(await trips(await call(a, WHO.emp1, "account_unlock")), [], "same account, other action");
  assert.ok((await trips(await call(a, WHO.emp1, "account_unlock", { contactChannel: ATTACKER }))).includes("T6"), "same channel");
  wait(7 * D.DAY + 1);
  const later = await as(WHO.agent);
  assert.deepEqual(await trips(await call(later, WHO.emp1, "password_reset")), [], "after 7 days");

  const expired = await call(later, WHO.emp2, "password_reset");
  wait(25 * D.HOUR);
  const b = await as(WHO.agent);
  assert.equal((await detail(b, expired)).state, "expired");
  assert.deepEqual(await trips(await call(b, WHO.emp2, "password_reset")), []);
});

test("T7: three separate reasons, with one lost device counted once", async () => {
  const a = await as(WHO.agent);
  const one = await call(a, WHO.emp2, "device_enrollment", { unavailable: [{ channel: "registered app", reason: "lost" }, { channel: "work mobile", reason: "lost" }] });
  assert.deepEqual(await trips(one), []);
  assert.equal((await assessment(one)).assessments[0].signals.find((s: any) => s.id === "channels_unavailable").note, "1 separate reason");
  const three = await call(a, WHO.emp1, "device_enrollment", {
    unavailable: [{ channel: "registered app", reason: "lost" }, { channel: "desk phone", reason: "travelling" }, { channel: "personal email", reason: "locked out" }],
  });
  assert.deepEqual(await trips(three), ["T7"]);
});

test("offboarded accounts are denied outright", async () => {
  const a = await as(WHO.agent);
  const d = await detail(a, await call(a, "E1018", "account_unlock"));
  assert.equal(d.verdict, "Denied");
  assert.equal((await a.post(`agent/requests/${d.id}/callback`)).status, 409);
  await assert.rejects(as("E1018"), /Unknown test account/);
});

test("missing data raises risk, and an unmapped field group is a setup error", async () => {
  const a = await as(WHO.agent);
  const clean = await call(a, WHO.emp1, "account_unlock");
  idp("DELETE FROM auth_events WHERE emp_no = ?", WHO.emp2);
  const gap = await call(a, WHO.emp2, "account_unlock");
  assert.ok((await assessment(gap)).assessments[0].score > (await assessment(clean)).assessments[0].score);
  assert.throws(() => checkMapping(mock.connect("read"), { ...FIELD_MAP, "auth telemetry": { table: "auth_events", columns: ["nope"] } }), /not mapped: auth telemetry/);
});

test("phone requests show the device as not established, and a matching caller ID never lowers risk", async () => {
  const a = await as(WHO.agent);
  const on = await call(a, WHO.emp1, "password_reset");
  assert.equal((await detail(a, on)).device, "not established");
  const s = (await assessment(on)).assessments[0];
  assert.ok(s.signals.every((x: any) => x.weight >= 0));
  assert.equal(s.policyVersion, 1);
});

test("the band rises with new observations and never falls", async () => {
  const a = await as(WHO.agent);
  const id = await call(a, WHO.emp1, "password_reset");
  await a.ok(`agent/requests/${id}/observations`, { callbackOffered: ATTACKER });
  assert.equal((await detail(a, id)).band, "Critical");
  await a.ok(`agent/requests/${id}/observations`, { callbackOffered: mobileOf(WHO.emp1) });
  assert.equal((await detail(a, id)).band, "Critical");
});

test("lookups are limited per agent, and unknown claims unlock nothing", async () => {
  const a = await as(WHO.agent);
  assert.equal((await a.post("agent/requests", { name: "Nobody Here", origin: "phone", action: "password_reset" })).status, 404);
  for (let i = 0; i < 29; i++) await a.post("agent/requests", { name: "Nobody Here", origin: "phone", action: "password_reset" });
  assert.equal((await a.post("agent/requests", { name: nameOf(WHO.emp1), origin: "phone", action: "password_reset" })).status, 429);
  assert.equal((await raw("GET", "agent/requests")).status, 401);
});
