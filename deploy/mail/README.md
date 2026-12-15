# Verification mail transport check

This isolated prerequisite sends a single plain-text message through implicit TLS using the email package's existing Nodemailer dependency. It is **not connected to the Rust service**. No deployment profile starts a sender. Do not enable email discovery or infer mailbox ownership from relay acceptance.

Use a frozen workspace install including fluxer_api/pkgs/email, Node 26, Python 3.12 with aiosmtpd 1.4.6 in an isolated test environment, and OpenSSL. From the repository root run

```sh
python3 -B deploy/mail/test_delivery.py
```

The test generates its own temporary certificate and synthetic fragment, binds only to numeric loopback, and keeps the captured message in memory. It requires rejection of an untrusted certificate and a declined recipient and checks one accepted envelope, decoded body and fragment. No external provider or login is needed. A timeout or missing acceptance is **indeterminate** and must not be recorded as delivery. The test does not exercise SMTP authentication, STARTTLS, localization, browser verification or persistent retries.

The interface accepts trusted deployment settings and one normalized mailbox. Future integration must source the origin and relay from operator configuration, load any authentication from mounted secrets, and keep the address and proof out of logs, arguments and environment variables. The first supported address and token alphabets are intentionally narrow. The test generates a random 64-character token with no account authority. The pinned reference uses the fragment form in fluxer_api/pkgs/email/src/EmailService.ts and the ownership and resend rules in fluxer_api/src/api/auth/AuthEmail.ts.

The Rust profile currently requires emails_enabled=false in rust-port/src/local_auth.rs. Before enabling any delivery, add durable address-bound, expiring one-use proof, account state refresh, the signed-in resend limit, and a reliable handoff. Require both a normal mail-client click through the intended edge and the stock verification response before claiming success. Keep ordinary cross-origin API requests restricted.
