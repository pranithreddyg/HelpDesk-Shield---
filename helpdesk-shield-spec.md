# HelpDesk Shield: build spec

Version 2 · Dec 15, 2026 · Gundreddy Pranith Reddy

## 1. What to build

Build a working web app prototype called HelpDesk Shield. It stops a help desk agent from completing a sensitive account action until the system has verified the requester through a channel the requester did not supply.

**The attack.** Someone contacts the help desk posing as an employee, IT staff or an executive. They use urgency, claimed authority and publicly available personal details to get a password reset, an MFA removal or confidential information. Today the only control is the agent's judgment under pressure.

**The approach.** The app compares what the requester claims with what the company's identity server holds, scores the risk, and sets how much proof is needed. The agent types the claim; the server supplies the truth.

**What the verdict means.** The app does not judge whether someone is honest. It reports whether they proved they are the employee they claim to be:

| Verdict | Meaning | Action |
|---|---|---|
| Verified | Every required step is on record and in date | Unlocked |
| Not verified | Proof is missing, failed or expired | Locked |
| Suspected impersonation | The real employee pressed "This wasn't me" | Frozen, security alerted |
| Denied | The account cannot be helped through this route, for example a former employee | Closed |

## 2. Core principles

**P1. Personal details are never proof.** Employee ID, date of birth, manager's name, department and start date can all be found by an attacker.

**P2. Only two things count as proof.** Demonstrated control of a channel already on file, or a human check face to face or on video under the rules in section 8.

**P3. The directory is for comparison, not quizzing.** The agent sees match or mismatch, never the stored value, and never tells the requester which checks matched.

**P4. The server enforces the lock.** There is no override for any role.

**P5. Deny by default.** Failure, timeout, missing proof or an unreachable identity server all block the action.

## 3. Architecture

### 3.1 Two separate connections to the identity server

| Component | Access | Purpose |
|---|---|---|
| Directory client | Read only | Looks up the claimed employee for risk scoring |
| Action service | Write, limited to the sensitive actions in section 5 | Performs the action after verification |

The action service runs under its own service identity. Before acting, it checks the verification record itself and requires a valid action token (section 9). No user, including a security admin, can call it without one.

Each connection sits behind a typed interface. For the prototype, both use a local mock with fictional records. Replacing the mock means changing the two client implementations and one field mapper.

### 3.2 Closing the side door

The lock is only real if agents cannot perform the same action elsewhere. Before any real deployment:

- Remove help desk agents' rights to reset passwords, MFA, recovery contacts and devices directly in the identity system.
- Alert security to any such change in the identity system's logs that has no matching HelpDesk Shield action token.
- Keep emergency administrator accounts outside this app, owned by security and monitored separately.

The prototype simulates the second point: a reset made directly in the mock raises an alert.

### 3.3 Where requests start

| Origin | What the app knows about the device |
|---|---|
| Employee portal, signed in | Registered or unregistered |
| Phone, chat, email or walk-up, entered by an agent | Not established |

A phone call does not reveal the caller's device, so the app must show "not established" and never guess. Caller ID can be faked: a matching number never lowers risk and never counts as proof.

## 4. Identity server data

Fill in the last column before connecting a real server. It is not needed for the mock.

| Field group | What the risk engine needs | Our server's field |
|---|---|---|
| Identity | Employee ID, full name, department, job title, start date | |
| Employment status | Active, on leave, serving notice or offboarded | |
| Contact of record | Phone numbers and emails, each with verified flag, date last changed, and linked device if any | |
| Reporting line | Manager ID and manager contact | |
| Account privilege | Admin flags, privileged groups, systems entitled | |
| Registered devices | Device IDs, enrollment date, last seen | |
| Auth telemetry | Last login with time, IP, location and device; recent failed logins; denied or ignored MFA prompts; self-service resets | |

Prior requests, verification failures and "This wasn't me" reports come from HelpDesk Shield's own database.

Integration rules:

1. **Missing data raises risk.** A field missing from a record is scored as a gap, never as clean.
2. **Unmapped is a setup error.** If a whole field group is not mapped, the app reports a configuration error at startup. Otherwise every request would score high.
3. **Unreachable means blocked.** The agent sees that the service is unavailable, and the event is logged.
4. **Every lookup is audited.** Record who looked up whom, when and for which request. Rate-limit lookups per agent.

## 5. Sensitive actions and minimum risk

Some actions start at a minimum band however clean the request looks.

| Action | Minimum band |
|---|---|
| Account unlock with no credential change | Low |
| Password reset | Medium |
| MFA reset | Medium |
| Recovery contact change | Medium |
| Device enrollment or re-enrollment | Medium |
| Permission elevation | High |
| Any action where the employee has no usable registered app | High |

Anything that changes a credential therefore always needs a callback.

## 6. Roles

| Role | Can do | Must not be able to do |
|---|---|---|
| Help desk agent | Open a request, record the claim and observations, start verification, trigger the action once unlocked | Approve anything, act as identity checker on a request they opened, see stored directory values or reset links |
| Identity checker | Record an in-person or video ID check | Check a request they opened or that concerns them |
| Employee | Confirm or deny in their registered app; press "This wasn't me" | Approve a request on their own account |
| Manager | Approve High and Critical for direct reports; join a video check | Approve a request on their own account |
| Security admin | Approve Critical, review incidents, release freezes, propose and approve policy changes, read the audit log | Approve a request on their own account, approve their own policy change, release a freeze on their own account |

Identity checker is an extra permission given to trained staff. The manager and security approvals on one request must come from different people.

### Finding an approver

- The app picks approvers from the directory or policy. The requester can never nominate one.
- Each manager has a named backup for absence. Anyone with no manager, such as the CEO, has an approver named in the policy in advance.
- Approvers sign in to the app to approve. A phone call, email or chat message is not an approval.
- If no approver is available, the request stays locked.

## 7. Risk scoring

A weighted rule engine scores each request Low, Medium, High or Critical. It uses visible rules so security can explain and tune each result.

### 7.1 Signals

| Source | Signals |
|---|---|
| Identity server | Contact channel matches nothing on file; portal request from an unregistered device; device not established; privileged account; unusual login location or timing; recent denied or ignored MFA prompts; recent failed logins; no registered device; contact details or directory record changed in the last 7 days; missing fields |
| App history | Prior verification failures; repeat contact after refusal; contact channel seen on other accounts |
| Agent-observed | Request type; urgency or deadline pressure; claimed authority; request for secrecy; new callback number offered; offered verification declined; channels claimed unavailable |

"Device not established" carries a small weight because it applies to every phone call.

### 7.2 Two signals with extra weight

**Excuse stacking.** Count the separate reasons given for channels being unavailable. Channels the directory links to the same lost device count as one reason, because losing one phone can remove the app, calls and texts together. Three or more separate reasons force Critical.

**Repeat contact after refusal.** Link requests by claimed identity and by contact channel, so a fresh request to a different agent is recognized.

### 7.3 Tripwires

These force Critical whatever the score:

| ID | Condition |
|---|---|
| T1 | MFA reset or device enrollment for a privileged account, unless started in the portal from a registered device |
| T2 | The requester offers a callback number that is not on file |
| T3 | Employment status is on leave, serving notice or unknown |
| T4 | An unresolved "This wasn't me" report exists on the account |
| T5 | The same contact channel was used for different employees, excluding shared company lines listed in the policy |
| T6 | The request matches one refused in the last 7 days, by account and action or by contact channel |
| T7 | Three or more separate reasons for unavailable channels |

For T6, "refused" means the employee denied the request, an identity check failed or an approver rejected it. A request that only expired does not count.

**Offboarded accounts are denied outright.** No approval can unlock them. HR must correct the directory first if the status is wrong.

A withheld number is treated as unknown and does not trigger T5.

### 7.4 What the agent sees

The agent sees the band, the next step and neutral reasons. Full reasons and weights are visible only to security admins.

| Internal signal | Agent sees |
|---|---|
| On leave or serving notice | Account needs security review |
| Privileged account | Extra approval required |
| Recent denied MFA prompts | Recent account activity needs review |
| Number not on file | Contact channel: not matched |
| Linked to an earlier refusal | Related earlier request |

Nothing sent or read to the requester may reveal a reason. The agent's standard line is: "I need to complete our verification steps before I can continue."

### 7.5 Policy and calibration

- Weights, bands, tripwires, time limits, shared lines and backup approvers live in a versioned policy.
- One security admin proposes a change and a different one approves it.
- Every assessment records the policy version used.
- The band can rise during a request but never falls. Completed steps stay valid within their time limit.
- Routine requests should land Low or Medium. If most show High, agents will stop paying attention.

## 8. Verification

### 8.1 Standard route

| Band | Required |
|---|---|
| Low | App confirmation |
| Medium | App confirmation + callback |
| High | App confirmation + callback + manager approval |
| Critical | App confirmation + callback + manager approval + security approval |

**App confirmation** shows the exact action, the time and a warning to deny it if the employee did not contact the help desk. It shows that the employee agrees, but not that they are the caller, which is why credential changes also need a callback.

**Callback rules:**

1. The agent ends the original contact and the app places the call. Work continues only on the new call.
2. The app picks an eligible number on file and shows the agent only a label, such as "work mobile".
3. A number changed in the last 7 days is not eligible. Neither is one on a device reported lost.
4. A number from the requester is never dialed or added.
5. On the new call, the employee confirms that they made the request and which action they want. Voicemail does not count.

If the employee has the app but no eligible number, use the no-app route.

### 8.2 No-app route

For a lost phone or any employee who cannot complete the app or callback steps. It starts at High.

| Band | Required |
|---|---|
| High | In-person ID check **or** supervised video check, + manager approval |
| Critical | In-person ID check + manager approval + security approval |

This route replaces only the step that is unavailable. App confirmation is still required if the app works, and a callback is still required if an eligible number, such as a desk phone, is available.

**In-person check.** An identity checker compares an approved photo ID with the person and the company's photo record, at a company site or a location security has approved.

**Supervised video check.** An identity checker and a manager or named backup who knows the person both join. The app sends their invitations to the contacts on file. Both must confirm the identity; if either is unsure, an in-person check is required. Deepfakes can defeat video, so it is never accepted for privileged accounts or Critical requests.

Privileged accounts on this route always require an in-person check. If one cannot be arranged, the request stays locked. Knowledge questions are never a fallback.

Each check records who performed it, when, the type of document and the result. It never stores the document number or an image.

### 8.3 Delivering the result

The agent never sees, reads out or forwards a password, code or reset link.

| Route | Delivery |
|---|---|
| Standard | One-time link in the employee's registered app |
| In-person | Employee completes the reset or enrollment at the desk, with the checker present |
| Supervised video | One-time link to another registered device, or to a verified email on file unchanged for 7 days; if neither exists, complete it in person |

Links are single-use and expire after 10 minutes. The employee sets their own password. After completion, the app notifies the employee on all channels on file that are not reported lost.

## 9. Time limits and tokens

| Item | Limit |
|---|---|
| Open request waiting for its first completed step | 24 hours |
| All verification steps and approvals | 60 minutes from the first completed step |
| Action token, issued when every step has passed | 10 minutes, single use |

- Each approval and token is bound to one request, one account and one action.
- If the 60 minutes run out, all steps must be repeated.
- If only the action token expires, the last step must be repeated within the 60 minutes.
- If the band rises after a token is issued, the token is cancelled.
- An expired, reused or mismatched token is refused and logged as an anomaly.

These limits are starting values held in the policy.

## 10. "This wasn't me" and freezes

Pressing the button in the registered app immediately:

1. Freezes the request and cancels its approvals and tokens.
2. Blocks further sensitive help desk actions on the account. Normal sign-in continues to work.
3. Alerts security and the employee's manager.

**Release.** A security admin confirms with the employee in person or by callback, records the findings and releases the freeze. They cannot release their own account.

**Preventing deliberate lockouts.** An attacker could make fake requests just to get someone blocked:

- A failed or refused request alone never freezes an account.
- When security resolves an incident, T4 and the account part of T6 are cleared for the real employee. The attacker's contact channel stays flagged.
- App prompts are rate-limited per account, so an attacker cannot flood the employee.

## 11. Screens

| Screen | Contents |
|---|---|
| Employee portal and app | Start a request, confirm, deny, "This wasn't me" |
| Agent | Intake, risk band with neutral reasons, verification tracker, guidance script |
| Identity checker | Assigned checks and result form |
| Manager | Approvals for direct reports, with the action and risk band |
| Security dashboard | Blocked attempts, targeted employees, linked requests, anomalies, incidents and freezes |
| Policy | Current version, proposed changes, approvals |
| Audit log | Search, integrity check and export, for security admins only |

Every High or Critical request shows the agent a short script for staying polite and firm. It makes clear that following procedure is never rude, and that a real colleague is not harmed by a callback.

## 12. Audit log

The log is append-only and hash-chained. It records each request, signal, score, policy version, lookup, verification step, approval, token event, freeze, policy change and outcome. Simulated events are marked as simulated.

## 13. Security rules

1. Never display, log or store passwords or MFA codes. Store reset links and tokens only as hashes.
2. Agents never see raw directory values or reset links.
3. Check role and permission on the server for every endpoint. Never trust a role sent by the client.
4. Nobody approves, checks or releases anything on their own account.
5. Approvals and tokens are single-use and expire.
6. Deny by default.
7. Rate-limit lookups, prompts and verification attempts, and log when limits apply.
8. Risk reasons never reach the requester.
9. Use fictional data only, in seeds, tests and screenshots.

## 14. Technology and data model

Next.js with the App Router, TypeScript, Tailwind and SQLite. Requires Node.js. The prototype uses seeded test accounts with server-side sessions; real use needs company single sign-on.

| Table | Holds |
|---|---|
| User | Staff accounts, roles and the identity checker permission |
| DirectoryRecord | The mock identity server's data |
| Request | Claimed identity, origin, contact channel, action, notes, state, linked requests |
| RiskAssessment | Score, band, signals, weights, policy version |
| VerificationStep | Type, channel label, status, times, who performed it |
| Approval | Approver, role, request, action, time, status |
| ActionToken | Token hash, request, account, action, expiry, used time |
| Incident | Reports, alerts, freeze state, findings, release |
| Policy | Versioned settings, proposer, approver |
| AuditEvent | Event details and previous row's hash |

Seed about 20 fictional employees, including active staff, a CFO, a CEO with no manager, a privileged admin, someone on leave, an offboarded account, someone with no registered device, and someone whose number changed this week.

## 15. Demo scenarios

1. **Legitimate password reset.** An active employee starts in the portal from a registered device. The request scores Medium and clears with app confirmation and a callback. The reset link arrives in the app.
2. **Executive impersonation, blocked.** A caller claiming to be the CFO urgently demands an MFA reset and offers a new callback number. T2 forces Critical. The real CFO presses "This wasn't me", which freezes the request and alerts security.
3. **Genuine lost phone.** An active, non-privileged employee has lost the phone that held their app and number. This counts as one reason, so the request starts at High. A supervised video check and manager approval unlock enrollment, and the link goes to the employee's verified email.
4. **Repeat attempt through a second agent.** The attacker from scenario 2 contacts a different agent from the same number. The app links the requests, forces Critical and alerts security without the agent needing to notice the pattern.

Show scenario 4 last. It proves that the control sits in the system, not in one agent's memory.

## 16. Tests

At minimum, prove that:

- A sensitive endpoint called directly, without verification, is refused.
- The action service refuses a missing, expired, reused or mismatched token.
- A reset made directly in the mock identity server raises an alert.
- Self-approval, self-checking and self-release are refused.
- One person cannot give both the manager and security approvals.
- A policy change cannot be approved by its proposer.
- An unreachable identity server blocks the action.
- Each tripwire forces Critical, and an offboarded account is denied.
- A credential change never scores below Medium.
- A number changed in the last 7 days is never called.
- One lost device counts as one reason.
- A privileged or Critical request cannot pass with a video check.
- A privileged admin with a lost phone can pass using the in-person Critical route.
- A resolved incident stops blocking the real employee but keeps the attacker's channel flagged.
- Agent responses from the API contain no raw directory values, internal reasons or reset links.
- Every endpoint enforces its role.
- The audit check detects an altered row.

## 17. Build order

Test each step before starting the next. Begin with a short plan and the data model.

1. Data model, migrations, seed data and test sign-in
2. Directory client, mock server and field mapper
3. Risk engine and policy
4. Verification steps, both routes and time limits
5. Approvals, action tokens and action service
6. Freezes, incidents and release
7. Agent and identity checker screens
8. Employee portal and app
9. Manager, security and policy screens
10. Dashboard, audit log and export

Deliver a running app, seed data, tests and a README with setup steps and known limitations.

## 18. Known limitations

- Calls, notifications, ID checks and resets are simulated, and the directory is a mock.
- Risk weights are set by hand, not learned from real incidents.
- There is no voice or deepfake detection. The supervised video route reduces that risk but does not remove it.
- An attacker who controls both the registered app and the phone number, for example through a stolen unlocked phone, can pass Low and Medium.
- Collusion between staff is reduced by separate approvals, not eliminated.
- The audit chain detects altered rows. Detecting a complete rewrite or removed final rows requires storing the latest hash in a separate system.
- During an identity server outage, all sensitive actions stop. The company needs its own emergency procedure.

## 19. Decisions for the company before real use

- Which identity server is used, and its field names
- Which photo IDs are accepted, and who the identity checkers are
- Backup approvers, including for the CEO
- How remote staff can complete an in-person check
- How quickly security must review a freeze
- How long request and audit records are kept

## Changes from version 1

| Change | Section |
|---|---|
| Added a separate action service and removed agents' direct reset rights | 3 |
| Separated portal requests from phone calls, where the device is unknown | 3.3 |
| Set minimum bands; credential changes always need a callback | 5 |
| Added identity checkers, backup approvers and separation between approvers | 6 |
| Counted one lost device as one reason; former employees are now denied | 7 |
| Replaced revealing risk reasons with neutral wording for agents | 7.4 |
| Required two people for policy changes | 7.5 |
| Excluded recently changed numbers from callbacks | 8.1 |
| Defined the no-app route for High and Critical, with stricter video checks | 8.2 |
| Defined secure delivery of reset links | 8.3 |
| Replaced the single 10-minute window with separate limits | 9 |
| Defined how freezes are released and deliberate lockouts prevented | 10 |
