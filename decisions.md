# Design decisions

## Password storage
- Chosen: scrypt with a random per-user salt, through Werkzeug (built into Flask).
- Why: it is deliberately slow and memory-hungry. Measured on our laptop:
  one hash takes about 320 ms, against about 0.003 ms for one SHA-256 hash.
- Rejected: plain SHA-256 (far too fast for guessing attacks). bcrypt and
  Argon2id are also good, but need extra libraries. Argon2id is the usual
  first choice today, and we would move to it in a larger system.
- Trade-off: each login costs about a third of a second of CPU time. That is
  fine for a handful of staff on modest hardware, but it limits how many
  logins per second the server can handle.

  ## Sessions
- Chosen: Flask's signed-cookie sessions. The key is generated randomly and kept
  outside the code. Cookie is HttpOnly, SameSite=Lax, and expires after 30 minutes.
- Why: no extra libraries or tables, and edited cookies are detected (tested).
- Rejected: server-side session table (more secure, since the user can't read the
  session contents, but more code to build and maintain for 3 machines).
- Trade-off: the cookie content is readable by the user and can't be cancelled
  remotely before it expires. We keep it to ID, username and role only.
- Not yet done: the Secure cookie flag needs HTTPS (network stage).

## Login errors
- One generic message for unknown user, wrong password and disabled account,
  plus a dummy hash check so response time doesn't reveal valid usernames.
  ## Lockout
- Chosen: 5 failed logins locks the account for 5 minutes. Counter resets on
  success. Every failure and lockout is written to the audit log.
- Why: stops unlimited password guessing (slow hashing alone only limits
  guesses per second). A loan officer who mistypes will be back in 5 minutes.
- Rejected: permanent lockout until an administrator unlocks (a mistyped password
  would stop a loan officer working, and attackers could lock out any staff member
  permanently). CAPTCHAs (extra dependency, no benefit on a small internal network).
- Trade-off: an attacker can still deliberately lock a named account for 5 minutes
  (denial of service). We accept that, because it is short and visible in the log.
- Not defended yet: guessing spread across many usernames from one source (would
  need per-address limits), and detection and alerting on lockout patterns.
  ## Object-level access (customers)
- Chosen: customers use /my-account, which has no ID in the URL. The customer ID
  is read from the signed session, and every query filters by it.
- Why: stops a customer reading another customer's record by editing an ID in the
  URL (IDOR). There is no client-supplied identifier to tamper with.
- Rejected: /customers/<id> with a check "is this my ID?". It works, but one
  forgotten check on any route creates a data leak.
- Trade-off: staff pages and the customer page are separate code, so some display
  code is duplicated.
- Not defended yet: customer data is stored unencrypted in the database file
  (encryption at rest comes in a later stage).
  ## Testing access control
- Chosen: an automated script that tries every role against every page and
  compares the result with a hand-written table of expected answers. Run on a
  copy of the database, so no real data is touched.
- Why: manual clicking is slow and easy to skip. The same check runs after every
  change. The expected table is typed separately from permissions.py so the test
  cannot simply agree with the code it is testing.
- Includes an adverse case: a forged session cookie is rejected.
- Not covered: the login page itself (tested by hand), and customers trying other
  customers' IDs on routes that take an ID (customers have no such route).

## Access control: what we deliberately did not defend yet
- A role change takes effect only when the user's session expires, because the
  role is stored in the cookie.
- No per-customer assignment for loan officers (any officer can see any customer).
  Acceptable for a handful of staff on one office network.
- No alerts on repeated "Access denied" entries. They are only logged.
## Testing access control
- Chosen: an automated script that tries every role against every page and
  compares the result with a hand-written table of expected answers. Run on a
  copy of the database, so no real data is touched.
- Why: manual clicking is slow and easy to skip. The same check runs after every
  change. The expected table is typed separately from permissions.py so the test
  cannot simply agree with the code it is testing.
- Includes an adverse case: a forged session cookie is rejected.
- Not covered: the login page itself (tested by hand), and customers trying other
  customers' IDs on routes that take an ID (customers have no such route).

## Access control: what we deliberately did not defend yet
- A role change takes effect only when the user's session expires, because the
  role is stored in the cookie.
- No per-customer assignment for loan officers (any officer can see any customer).
  Acceptable for a handful of staff on one office network.
- No alerts on repeated "Access denied" entries. They are only logged.
## Audit log integrity
- Chosen: each log entry stores HMAC-SHA256 over its contents plus the previous
  entry's hash (a hash chain). The key is kept outside the database.
- Why: the compliance function needs a tamper-evident trail. Editing or deleting
  any entry breaks the chain from that point. Writing an entry costs microseconds,
  so loan officers notice no delay.
- Rejected: plain SHA-256 chain (anyone who can edit the database can recompute
  every later hash). Digital signatures per entry (asymmetric keys add cost and
  complexity, and here the same system writes and verifies). A separate log
  server (the right answer in production, too much for three machines).
- Trade-off: writers briefly take the database write lock so the chain cannot fork.
  Logs stay readable in plain text, so auditors can review them easily.
- Not defended yet: deleting the newest entries is not detectable by the chain
  alone (nothing after them points back). Someone who steals both the database and
  the key file can rebuild a valid chain.
  ## Multi-factor authentication
- Chosen: time-based one-time codes (TOTP, RFC 6238) from an authenticator app, asked
  once per sign-in for every role, after the password. Secrets are 160-bit random,
  stored encrypted (AES-256-GCM). Used codes cannot be replayed. Wrong codes count
  toward the same lockout as wrong passwords.
- Why: the brief names credential theft and phishing as threats. A stolen or phished
  password alone no longer opens an account. A code is cheap for staff (about 10
  seconds per sign-in) and needs no extra hardware or SMS service.
- Friction line: the code is asked at sign-in only, not on each loan approval. Loan
  officers stay fast (one extra step per 30-minute session) while an attacker with a
  stolen password is still stopped at the door.
- Rejected: SMS codes (SIM-swap attacks, needs a paid service). Email codes (the
  mailbox becomes the weak link). Hardware keys (best protection, but cost and logistics
  for a start-up). A code on every approval (too slow for the loan officers' workflow).
- Not defended yet: phishing that relays a live code in real time (only hardware keys
  or passkeys stop that). No recovery codes: a user who loses their phone needs an
  administrator to reset their enrolment. The first person to sign in with the
  password enrols the device, so initial passwords must reach users securely.
  ## MFA enrolment and recovery
- The setup page shows the secret as a QR code (drawn inside our own app, never by
  an outside website) and as text. The page is marked no-store so it is not cached.
- Recovery: a user who loses their phone asks an administrator, who runs
  reset_mfa.py on the server. The reset is written to the tamper-evident log, and the
  user enrols again at next sign-in.
- Not defended yet: the administrator must verify the person's identity before a
  reset (a social engineering risk, covered in the phishing report). There are no
  self-service recovery codes.