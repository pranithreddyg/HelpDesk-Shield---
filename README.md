# HelpDesk Shield

A prototype that stops attackers who pose as employees from talking a help desk into resetting accounts. The agent
records what the caller claims. The server scores the risk and keeps the action locked until the real employee is
verified through a channel already on file. No role can override the lock.

All people and numbers are fictional. Calls, messages, ID checks and resets are simulated and marked that way in the audit log.

## Run it

Needs Node.js 24 or newer and nothing else: there are no packages to install.

```
./run.sh          start the app at http://localhost:3000
./run.sh test     run the tests
./run.sh demos    click through the four demos in Chrome
./run.sh seed     reset all data, including the audit log
```

`run.sh` uses Node from `.node/` if present, then other copies it knows about, then the one on your PATH. It also turns on
the demo controls on the Security screen. Start with `DEMO_CONTROLS=0 ./run.sh` to hide them.

## Two portals

| Portal | Address | For | What happens there |
|---|---|---|---|
| Request | `/request` | Every employee | Ask for help, send the help desk a message or image, confirm or deny, press "This wasn't me", open one-time links |
| Action | `/action` | Staff only | Log contacts, verify, approve, perform the action, review incidents, policy and audit |

Each portal has its own sign-in, and the server rejects one portal's session in the other. Employees with no staff role
cannot sign in to the action portal. You can keep both open side by side in one browser.

People who phone, chat, email or walk up never sign in, so an agent logs those contacts in the action portal.

## The four demos

Open both portals and pick a person in each. Use "Switch person" to change. "Log a contact" has a button that fills in each call.

1. **Normal reset.** Employee 1 asks for a password reset and confirms it on their phone. Agent 1 picks it up, calls back
   and performs it. Employee 1 opens the link in their app. Medium risk.
2. **Fake CFO.** Agent 1 presses "Fake CFO call" and opens the request. It is Critical because the caller offered a new
   number. Employee 2, the real CFO, presses "This wasn't me" and the account is frozen.
3. **Lost phone.** Agent 1 presses "Lost phone" and arranges a video check. The Identity Checker and Manager confirm, the
   Manager approves, Agent 1 performs it, and Employee 3 opens the link from email on another device. High risk.
4. **Second try.** Agent 2 gets the same fake CFO call. The app links it, forces Critical and alerts the Security Admin,
   who can see why.

## Who is in it

**Request portal:** Employees 1 to 10. 1 to 3 star in the demos. 4 has an admin account, 5 is on leave, 6 is serving
notice, 7 changed phone number 2 days ago, 8 has no registered phone, 9 has missing records and 10 is ordinary.
A "Former Employee" (E1011) is in the directory but cannot sign in. Log a contact in that name to see a Denied request.

**Action portal:** Help Desk Agent 1, Help Desk Agent 2, Identity Checker, Manager and Security Admin.

After pulling a version that changes these accounts, run `./run.sh seed` once.

## How risk is decided

Each signal adds points: Medium from 25, High from 50, Critical from 80. Some actions have a minimum band, and seven rules
force Critical whatever the score. The band can rise during a request but never fall. Security admins see the points and
rules for every request under "Why?". Agents see neutral wording, and the employee sees none of it.

## Where things are

| File | Does |
|---|---|
| `src/lib/risk.ts` | Signals, the seven Critical rules, required steps |
| `src/lib/policy.ts` | Weights, limits, two-person policy changes |
| `src/lib/verification.ts` | Request state, time limits, tokens |
| `src/lib/actions.ts` | Action service, the only part that can change accounts |
| `src/lib/workflow.ts` | What each role can do |
| `src/lib/api.ts` | Every endpoint with its portal and the roles allowed to call it |
| `src/lib/identity/` | Typed interfaces, read-only directory client, mock identity server |
| `src/page.html`, `src/server.ts` | The web page and the server |

To connect a real identity server, replace `identity/directory.ts` and `identity/writer.ts`.

## Known limitations

- **Not Next.js or Tailwind.** The original brief asked for both. This fast build uses plain Node and one HTML page. The
  API takes a standard web `Request` and returns a `Response`, so it can be mounted in a Next.js route later.
- Messages go one way, from the employee to the help desk. The app refuses messages that look like they hold a password or
  code, but this catches only common forms, and it does not read text inside images.
- An image is only supporting information. It never unlocks a step, because images are easy to fake. The page shrinks images
  and removes hidden photo details before sending. Images are stored unencrypted in the local database.
- Sign-in is a list of test accounts with no password. Real use needs company single sign-on.
- Risk weights are set by hand, not learned from real incidents.
- The agent records how a callback went. A dishonest agent could record a false result, so credential changes also need
  the employee's app confirmation or an identity check.
- The demo has one Security Admin and one Manager. A policy change can be proposed but not approved, because a second
  security admin must approve it, and there is no backup if either person is unavailable. The tests cover both with a larger cast.
- Changes made directly in the identity system are detected when the Security screen is open, not by a background job.
- The policy screen edits weights, bands, limits and shared lines. Minimum bands, backups and approvers can be changed
  only through the API.
- The audit chain detects altered rows. Detecting removed final rows or a full rewrite needs the latest hash stored elsewhere.
- An attacker who holds both the employee's unlocked phone and their number can pass Low and Medium.
- The TypeScript has not been run through the type checker, because that package was not installed.
