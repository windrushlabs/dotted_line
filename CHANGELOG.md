# Changelog

All notable changes to DottedLine are documented in this file.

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
