// Runs the four demos by clicking through the real page in Chrome. Usage: node tests/demos.ts [screenshot folder]
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const tmp = mkdtempSync(join(tmpdir(), "hds-demo-"));
const PORT = "3977";
const server = spawn(process.execPath, [join(import.meta.dirname, "../src/server.ts")], { env: { ...process.env, DATA_DIR: join(tmp, "data"), PORT, DEMO_CONTROLS: "1" }, stdio: "inherit" });
const chrome = spawn("google-chrome", ["--headless=new", "--remote-debugging-port=9377", `--user-data-dir=${join(tmp, "chrome")}`, "--no-first-run", "--window-size=1280,1000", "about:blank"], { stdio: "ignore" });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until<T>(fn: () => Promise<T>, what: string): Promise<NonNullable<T>> {
  for (let i = 0; i < 80; i++) {
    try {
      const v = await fn();
      if (v) return v as NonNullable<T>;
    } catch { /* not ready */ }
    await sleep(100);
  }
  throw new Error(`Timed out: ${what}`);
}
try {
  await until(() => fetch(`http://localhost:${PORT}/`), "server");
  const target = await until(async () => ((await (await fetch("http://127.0.0.1:9377/json")).json()) as any[]).find((t) => t.type === "page"), "chrome");
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let n = 0;
  const waiting = new Map<number, (v: any) => void>();
  const errors: string[] = [];
  ws.onmessage = (m) => {
    const d = JSON.parse(String(m.data));
    if (d.id) waiting.get(d.id)?.(d.result);
    if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description ?? d.params.exceptionDetails.text);
  };
  const cdp = (method: string, params = {}) => new Promise<any>((r) => { waiting.set(++n, r); ws.send(JSON.stringify({ id: n, method, params })); });
  const js = async (expression: string) => (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result.value;
  const see = (t: string) => until(() => js(`document.querySelector("#main").innerText.includes(${JSON.stringify(t)})`), `text "${t}"`);
  const click = async (sel: string, text = "") =>
    void (await until(() => js(`(()=>{const b=[...document.querySelectorAll(${JSON.stringify(sel)})].find(b=>!b.disabled&&b.innerText.includes(${JSON.stringify(text)}));if(b)b.click();return !!b})()`), `button ${sel} ${text}`));
  const shot = async (name: string) => {
    if (!shots) return;
    await sleep(200);
    writeFileSync(join(shots, `${name}.png`), Buffer.from((await cdp("Page.captureScreenshot", { format: "png", captureBeyondViewport: true })).data, "base64"));
  };
  const go = async (portal: string) => {
    await cdp("Page.navigate", { url: `http://localhost:${PORT}/${portal}` });
    await until(() => js(`location.pathname === "/${portal}" && !!document.querySelector("#main h1")`), `${portal} page`);
  };
  const be = async (id: string, device = "none") => {
    await go(id.startsWith("E") ? "request" : "action");
    if (await js(`!!document.querySelector("[data-do=out]")`)) await click("[data-do=out]");
    await see("Who are you playing?");
    await click(`[data-in=${id}][data-device=${device}]`);
    await until(() => js(`!!document.querySelector("[data-do=out]") && !!document.querySelector("#live")?.innerHTML`), "screen");
  };
  const step = (s: string) => console.log(`  ok  ${s}`);
  await cdp("Runtime.enable");
  await go("");
  await see("Asking and acting are kept apart");
  await shot("0-front");

  for (const p of ["request", "action"]) {
    await go(p);
    await see("Who are you playing?");
    await shot(`0-${p}`);
  }

  console.log("Demo 1: normal password reset");
  await be("E1001", "app");
  await js(`document.querySelector("[name=message]").value = "I forgot it after my holiday <b>sorry</b>"`);
  await click("form[data-form=portal] button.go");
  await see("I forgot it after my holiday <b>sorry</b>");
  await js(`document.querySelector("form[data-form=message] input").value = "I am at my desk until 5"`);
  await js(`(async()=>{const c=document.createElement("canvas");c.width=2400;c.height=900;const g=c.getContext("2d");g.fillStyle="#a01c1c";g.fillRect(0,0,2400,900);g.fillStyle="#fff";g.font="120px sans-serif";g.fillText("Sign-in error: password expired",200,480);
    const t=new DataTransfer();t.items.add(new File([await new Promise(r=>c.toBlob(r))],"error.png",{type:"image/png"}));document.querySelector("form[data-form=message] [type=file]").files=t.files})()`);
  await click("form[data-form=message] button");
  await see("I am at my desk until 5");
  await shot("1-message");
  await click("[data-answer=confirm]");
  await see("Waiting for checks");
  await be("S2021");
  await click("[data-claim]");
  await see("Message from the requester");
  await until(() => js(`document.querySelector("#live img")?.naturalWidth === 1600`), "the image, shrunk to 1600 pixels");
  await click("[data-post=callback]");
  await until(() => js(`(()=>{const s=document.querySelector("[name=statedAction]");if(s)s.value="password_reset";return !!s})()`), "call form");
  await click("form[data-form=callback] button", "Confirmed");
  await see("Unlocked");
  await see("Medium");
  await shot("1-unlocked");
  await click("[data-post=execute]");
  await see("Verified, link sent");
  await be("E1001", "app");
  await click("form[data-form=link] button");
  await see("Completed");
  step("Medium, app confirmation and callback, link used in the app");

  console.log("Demo 2: fake CFO");
  await be("S2021");
  await click("[data-tab=intake]");
  await click("[data-fill=cfo]");
  await click("form[data-form=agent] button.go");
  await see("Critical");
  await see("0 of 4 steps done");
  await shot("2-critical");
  await be("E1002", "app");
  await see("MFA reset");
  await shot("2-real-cfo");
  await click("[data-answer=not_me]");
  await see("Reported");
  await be("S2021");
  await click("[data-pick]", "Employee 2");
  await see("Suspected impersonation");
  await shot("2-frozen");
  step("Critical, then frozen by the real CFO");

  console.log("Demo 3: lost phone");
  await click("[data-tab=intake]");
  await click("[data-fill=lost]");
  await click("form[data-form=agent] button.go");
  await see("High");
  await click("[data-post=id-check][data-method=video]");
  await see("supervised video check arranged");
  await be("S2023");
  await click("form[data-form=check] button", "It is them");
  await see("No checks are waiting");
  await be("S2024");
  await click("[data-tab=checks]");
  await until(() => js(`(()=>{const c=document.querySelector("[name=knows]");if(c)c.checked=true;return !!c})()`), "manager check");
  await click("form[data-form=check] button", "It is them");
  await see("No checks are waiting");
  await click("[data-tab=approvals]");
  await click("[data-approve=approve]");
  await see("approved");
  await be("S2021");
  await click("[data-pick]", "Employee 3");
  await see("Unlocked");
  await click("[data-post=execute]");
  await see("Verified, link sent");
  await be("E1003");
  await click("form[data-form=link] button");
  await see("Completed");
  step("High, video check and manager approval, link used from email");

  console.log("Demo 4: attacker tries a second agent");
  await be("S2022");
  await click("[data-tab=intake]");
  await click("[data-fill=cfo]");
  await click("form[data-form=agent] button.go");
  await see("Related earlier request");
  await see("Security review");
  await be("S2025");
  await click("[data-tab=security]");
  await see("requested again");
  await click("[data-pick]", "See why");
  await see("Forced to Critical by");
  await shot("4-security");
  for (const t of ["policy", "audit"]) {
    await click(`[data-tab=${t}]`);
    await see(t === "audit" ? "Log is intact" : "in use");
    await shot(`5-${t}`);
  }
  step("linked, Critical, security alerted, audit chain intact");
  if (errors.length) throw new Error(`Page errors:\n${errors.join("\n")}`);
  console.log("All four demos passed in the browser.");
} catch (e) {
  console.error(e);
  process.exitCode = 1;
} finally {
  chrome.kill();
  server.kill();
}
