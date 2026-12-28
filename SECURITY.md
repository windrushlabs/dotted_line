# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in DottedLine, please report it privately rather than opening a public GitHub issue:

- Use GitHub Security Advisories on `windrushlabs/dotted_line`, or
- Email `security@windrushlabs.com` with reproduction steps and impact details.

We will acknowledge receipt and coordinate a fix before public disclosure.

## Security Model & Host Application Responsibilities

DottedLine is a mountable Rails Engine and relies on the host application for several operational safeguards:

1. **Authentication callbacks fail closed**: Admin routes (`/requests`, `/templates`, `/keys`) require `config.authenticate_admin`, and owner self-service routes (`/my_keys`, `/my_signatures`) require `config.authenticate_user` + `config.current_user_email`. Unconfigured routes respond with `401 Unauthorized`.
2. **Bearer signing link log redaction**: DottedLine never stores raw signing tokens or OTP codes in the database (only SHA-256 digests) and automatically configures Rails `filter_parameters` and `filter_redirect` (`%r{/s/[^/?#]+}`). Host applications **must also redact `/s/[^/?#]+` paths** in reverse proxy access logs, load balancers, APM traces, and Rails' `Started GET` request-start logs so bearer signing links cannot be harvested from logs.
3. **Signing link lifetime**: Signing links do not expire automatically. While a signer is waiting to sign, an admin can resend the invitation to rotate `token_digest` and invalidate the previous link. While a request is out for signing and someone still has to sign, an admin can also void it, which ends signing and disables every signer's link; it does not recall copies already downloaded. Once a signer signs or declines, signing is disabled, but the original link retains read/download access (completed PDF, manifest, checksums, and verification bundle after completion; original PDF and status summary after declining) with no built-in post-completion revocation. Use `email_otp`, `sms_otp`, or `key` authentication for higher-assurance documents so every fresh session must re-verify before viewing or downloading from the link. The completed PDF is emailed as an attachment to every signer, and to the sender when their email is recorded, whichever mode is used.
4. **HTTPS & WebAuthn**: Always serve mounted routes over HTTPS in production, and set `config.webauthn_origin` explicitly to your exact HTTPS origin.
5. **TSA trust anchors**: Configure `config.tsa_trust_anchors` with your TSA's CA certificate(s) so timestamp responses are cryptographically verified both at acquisition and during historical key-revocation checks.
