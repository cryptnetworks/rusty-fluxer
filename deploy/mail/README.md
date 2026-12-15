# Verification mail transport check

This isolated prerequisite sends a single plain-text message through implicit TLS using the email package's existing Nodemailer dependency. It accepts a one-shot handoff from the Rust maintenance command. No deployment profile starts a sender. Do not enable email discovery or infer mailbox ownership from relay acceptance.

Use a frozen workspace install including fluxer_api/pkgs/email, Node 26, Python 3.12 with aiosmtpd 1.4.6 in an isolated test environment, and OpenSSL. From the repository root run

```sh
python3 -B deploy/mail/test_delivery.py
```

The test generates its own temporary certificate and synthetic fragment, binds only to numeric loopback, and keeps the captured message in memory. It requires rejection of an untrusted certificate and a declined recipient and checks one accepted envelope, decoded body and fragment. No external provider or login is needed. A timeout or missing acceptance is **indeterminate** and must not be recorded as delivery. The test does not exercise SMTP authentication, STARTTLS, localization, browser verification or persistent retries.

The interface accepts trusted deployment settings and one normalized mailbox. Future integration must source the origin and relay from operator configuration, load any authentication from mounted secrets, and keep the address and proof out of logs, arguments and environment variables. The first supported address and token alphabets are intentionally narrow. The test generates a random 64-character token with no account authority. The pinned reference uses the fragment form in fluxer_api/pkgs/email/src/EmailService.ts and the ownership and resend rules in fluxer_api/src/api/auth/AuthEmail.ts.

## Private operator-assisted enrollment

This is an opt-in pre-enrollment flow for one host, not self-service signup. Use a configured email-identity PostgreSQL instance with closed registration and the existing restricted operator connection. The service and maintenance binary must use the same private, persistent, instance-specific directory specified by FLUXER_MAILBOX_DIRECTORY. Use an absolute path owned by their dedicated UID, mode 0700. Do not share it across instances. Use the normal runtime connection for the service. Never give the mail process database credentials.

Use the same binaries and unchanged migrations. Set the directory before starting the service. Prepare owner-only normalized address and password files as described in the [PostgreSQL guide](../postgres/README.md). For the Node sender use a separate owner-only JSON configuration file with host, numeric port, sender address and HTTPS origin (no path or trailing slash). Optional ca is the trusted PEM certificate and auth contains user and pass supplied from a mounted secret. The isolated test also permits an HTTP numeric loopback app origin only with a numeric loopback SMTP host and a .test recipient. SMTP itself always uses TLS.

Run the following from the source root with the maintenance binary on PATH. Supply a new output pathname inside a private temporary memory-backed directory, never a log, build context or shared directory. Disable command tracing. The sender reads a single record from stdin. Do not dump the record or the received URL.

~~~sh
set -eu
umask 077
fluxer-rust-port --ordinary-account issue-verification "$name" "$address_file" "$handoff"
trap 'rm -f -- "$handoff"' EXIT
node deploy/mail/send.cjs "$smtp_file" < "$handoff"
~~~

Have the recipient open the received link directly in a browser. The unchanged lab relay blocks cross-site webmail page navigation. Do not relax its request policy. After the stock confirmation screen, run the following as the operator and restart the application to refresh its account snapshot.

~~~sh
fluxer-rust-port --ordinary-account create-confirmed "$name" "$password_file" --email-file "$address_file"
~~~

Only this command enforces the proof. Existing manual create, the owner wizard and registration do not acquire a mailbox requirement. No discovery flag is enabled. The verification API issues no session. The operator controls the password and the final decision. This is unsuitable for a workflow requiring automatic confirmation of an already registered user.

The private redb ledger stores a SHA-256 digest of 48 random bytes encoded as a 64-character token, and a digest binding normalized username and email. Issuance replaces the previous link, up to three times per pair in 15 minutes. The verification route has a separate process-wide 20-attempt budget per 15 minutes. The link expires after 15 minutes. After confirmation the operator has 15 minutes to complete provisioning. An unavailable ledger fails closed. A new proof is required if the database commit fails after redemption. Reconcile an uncertain commit before retrying. Confirmation is consumed before the account transaction commits. There is no permanent verification attribute or distributed transaction. Do not restore spent proofs from a stale snapshot. On rollback stop both processes and retire the enrollment ledger, then reissue outstanding links after a new opt-in. The earlier binary cannot process these links.

For a local check, require refusal before confirmation, HTTP 204 and the stock success page, HTTP 400 on reuse, a restart before redemption, rejection of a different identity, then successful creation and fresh email login after a second restart. Unit tests cover the expiry boundary without changing machine time. Self-service resend, delivery retries, address changes and external mail remain outside this profile.
