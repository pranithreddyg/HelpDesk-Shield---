# Helpdesk (name not yet decided)

A help desk identity verification app. It checks that a person asking for access
is really the employee they claim to be, and keeps sensitive actions locked until
they prove it.

> **Status:** idea stage. Nothing described below has been built yet.

## The problem

Attackers contact a company's help desk while pretending to be an employee, IT
staff member, or executive. They use urgency, authority, and personal details
found online to persuade the agent to reset a password, remove multi-factor
authentication (MFA), or share security details.

This is called help desk social engineering. It was reportedly used in the 2023
attack on MGM Resorts. Training helps, but a convincing caller can still fool a
trained agent.

## The idea

The decision should not depend on whether an agent believes the caller.

- Knowing personal details, such as an employee ID or date of birth, never counts
  as proof of identity.
- Sensitive actions stay locked until the required checks pass.
- Agents cannot override the lock.
- If a check fails or is unavailable, the request is denied by default.

The app cannot read someone's intentions. It checks whether they can prove their
identity.

## How it would work

1. **Request:** the agent records the claimed identity, contact method, and what
   the person is asking for.
2. **Risk check:** fixed rules score the request and show the reasons, such as a
   privileged account, unknown number, new device, or repeated attempts.
3. **Identity check:** higher risk requires more proof.
4. **Verdict:** the app shows the result and unlocks or blocks the action.
5. **Record:** every step is saved in an audit log.

| Risk | Proof required |
|---|---|
| Low | Confirmation in the employee's registered app |
| Medium | App confirmation and a callback to the number on file |
| High | Both of the above, plus manager approval |
| Critical | All of the above, plus security team approval |

### Verdicts

- **Verified:** all checks passed, so the action unlocks.
- **Not verified:** proof is missing or expired, so the action stays locked.
- **Suspected impersonation:** the real employee reported "This wasn't me", so the
  request is frozen and security is alerted.

### Lost phone

An employee who cannot use their registered app needs an in-person or video ID
check, plus manager approval.

## Who would use it

- **Help desk agent:** handles requests
- **Employee:** confirms or denies requests made in their name
- **Manager:** approves high-risk requests
- **Security team:** approves critical requests and reviews alerts

## Planned first version

A Python and SQLite prototype with a simple web interface, demonstrating:

1. A real employee completing a password reset
2. An attacker posing as an executive being blocked
3. An employee with a lost phone being verified safely

### Limits

- Calls, app notifications, and account resets will be simulated.
- It will use fictional data only and will not be ready for real company data.
- It will not try to detect fake voices or video.
