# Changelog

All notable changes to DottedLine are documented in this file.

## 0.0.3 - 2026-12-28

### Added
- The Send dialog shows "No fields placed" next to each signer who has none.
- Void a sent signature request from its page or with `SignatureRequest#void!`, for example when it went to the wrong address. Voiding ends signing, disables every signer's link, is recorded in the audit trail, and emits `dotted_line.signature_request.voided`. A request that everyone has signed can no longer be voided. No migration is needed.

### Changed
- The email with the completed PDF is now sent through Active Job, so one failed delivery no longer stops the others or shows the last signer an error. Production apps need a running queue worker.

### Fixed
- PDFs signed with `SignatureRequest.sign_programmatically!` no longer print "Audit Chain Integrity: Verification Failed" and an outdated audit chain head when the audit trail is intact. PDFs signed with 0.0.1 or 0.0.2 keep the wrong text, because the signed file cannot change; the request page and `SignatureRequest#verify_audit_chain` show the correct result.
- A PDF that the default stamper cannot rebuild, usually because it has layers, is now refused when it is sent or sealed. Before, sealing failed only after everyone had signed.
- The signing page now tells signers to ask the sender for any listed evidence file they have not seen.
- A wide letter in a narrow text box, such as "M" in a middle initial box, no longer stops the signed PDF from being created after the last signer finishes. Requests already stuck this way can be completed with Retry Sealing.
- The signature pad draws under the finger on phones narrower than about 400 pixels. Before, the ink trailed behind it.
- The builder and signing pages now show Chinese, Japanese, and Korean text in PDFs that rely on predefined character maps. Before, that text was blank. The gem now bundles PDF.js's character maps.
- The documentation no longer calls signing links single-use, and says that the completed PDF is emailed to every signer whichever verification mode is used.
- A signer whose verification code cannot be sent, by text message or email, now sees a message asking them to try again. Before, the page failed with an error, and reloading it asked for a code that never arrived. The provider's error goes to `Rails.error` and is never shown to the signer; the log gets only its class. A code sent earlier keeps working, and the audit trail no longer records a failed email as sent. `Signer#deliver_otp!` now raises `DottedLine::DeliveryError`, with the original error as its cause.

## 0.0.2 - 2026-12-07

### Changed
- Updated the locked development and test dependencies, including WebMock 4.4.0. The engine's code and runtime dependency requirements are unchanged.

## 0.0.1 - 2026-12-06

Initial release of DottedLine, an MIT-licensed mountable Rails Engine for PDF electronic signatures with cryptographic provenance.

### Added
- Reusable PDF templates and signature requests with parallel and sequential signing waves and optional polymorphic `signable` ownership.
- Self-contained Hotwire + `pdf.js` (with bundled JBIG2/CCITT and OpenJPEG WASM decoders) drag-and-drop field builder and signer UI compatible with both Sprockets and Propshaft.
- Cryptographic signing keys (`SigningKey`) supporting Ed25519, WebAuthn ES256 passkeys, X.509 RSA (`>= 2048` bits) / ECDSA keys, and post-quantum ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) keys on OpenSSL 3.5+, with admin (`/keys`) and owner-scoped (`/my_keys`) management, rotation, backdated revocation, and RFC 3161 pre-revocation verification.
- Hybrid dual-signing that binds one classical and one post-quantum key over the same canonical payload for signers, programmatic signing, and collector sealing.
- Archive re-sealing (`SignatureRequest#reseal_archive!`) that re-attests a completed package's manifest and audit chain head with a fresh key or hybrid pair, timestamped when a TSA is configured, and emits `dotted_line.signature_request.archive_resealed`.
- Multi-mode signer authentication: `email_link`, `email_otp`, `sms_otp` (via pluggable `config.sms_adapter`), `in_person` (GPS capture + collector signing-key attestation), `key` (cryptographic challenge-response gate), and `programmatic`.
- Multi-artifact signing packages (`EvidenceArtifact`) with canonical JSON manifest, domain-separated SHA-256 Merkle root, stale-evidence submission guard, and collector-key-only package sealing.
- Wet-ink photo signature extraction, owner-scoped saved signatures (`/my_signatures`), and builder/signer keyboard shortcuts.
- Signer consent statement in an overridable partial (`dotted_line/shared/_consent_statement.html.erb`) so host applications can supply their own wording and disclosures.
- Programmatic APIs (`SignatureRequest.sign_programmatically!` and `SignatureRequest.seal_package!`).
- Pluggable PDF stampers (`PrawnCombinePdf` default and optional `Qpdf` CLI stamper) and PKCS#7 (CMS) digital sealer with RFC 3161 TSA timestamping.
- Standalone `.sha256` checksums and detached `.tar.gz` offline verification bundles with `sha256sum` and `openssl` verification commands.
- Append-only SHA-256 hash-chained audit logs for signature requests (`AuditEvent`) and signing keys (`KeyAuditEvent`).
