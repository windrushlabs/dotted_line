# DottedLine

[![Gem Version](https://img.shields.io/gem/v/dotted_line)](https://rubygems.org/gems/dotted_line)
[![Downloads](https://img.shields.io/gem/dt/dotted_line)](https://rubygems.org/gems/dotted_line)
[![CI](https://img.shields.io/github/actions/workflow/status/windrushlabs/dotted_line/ci.yml?branch=main&label=CI)](https://github.com/windrushlabs/dotted_line/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/windrushlabs/dotted_line)](MIT-LICENSE)

DottedLine is an MIT-licensed, mountable Rails Engine for PDF electronic signatures with cryptographic provenance.

> **Early release:** DottedLine is at version 0.0.x. Its public API, configuration options, and database schema may change between releases without a deprecation period. Pin an exact version and test it thoroughly before relying on it for production signatures.

It ships with a self-contained Hotwire + `pdf.js` builder and signer UI (zero host bundler config required, working under both Sprockets and Propshaft) and supports:

- Reusable PDF templates and signature requests with optional polymorphic `signable` ownership
- Parallel and sequential multi-party signing waves
- Six signer authentication modes: Email Link, Email OTP, SMS OTP, In-Person (GPS + collector key attestation), Cryptographic Key / WebAuthn Passkey, and Programmatic
- Signing key management (`/keys` admin and `/my_keys` owner-scoped self-service) supporting Ed25519, WebAuthn ES256 passkeys, X.509 RSA/ECDSA, and NIST post-quantum ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) keys (on OpenSSL 3.5+), with hybrid classical + post-quantum dual-signing, rotation, backdated revocation, archive re-sealing, and RFC 3161 pre-revocation verification
- Multi-artifact signing packages (photos, inspection reports, supporting PDFs) bound into a canonical manifest and SHA-256 Merkle root, plus collector-key-only package sealing
- Wet-ink photo signature extraction, owner-scoped saved signatures (`/my_signatures`), and builder/signer keyboard shortcuts
- Append-only SHA-256 hash-chained audit trails for both signature requests and signing keys
- Pluggable PDF stamping (`PrawnCombinePdf` default + optional `qpdf` stamper) and PKCS#7 (CMS) digital sealing
- RFC 3161 Time Stamping Authority (TSA) integration and standalone offline verification bundles (`.tar.gz` + `.sha256` + `VERIFY.txt`)

## Requirements

- Ruby `>= 3.3.0` (tested in CI on Ruby 3.3, 3.4, 4.0, and 4.1)
- Rails `~> 8.1` with Active Storage, Action Mailer, and Active Job
- Database: **SQLite 3** or **PostgreSQL** (migrations use JSON column defaults, so MySQL is not currently supported)

## Installation

Add `dotted_line` to your application's `Gemfile`:

```ruby
gem "dotted_line"
```

Install Active Storage (if not already installed) and copy DottedLine's migrations:

```bash
bin/rails active_storage:install
bin/rails dotted_line:install:migrations
bin/rails db:migrate
```

Mount the engine in `config/routes.rb`:

```ruby
mount DottedLine::Engine => "/sign"
```

## Configuration

Create `config/initializers/dotted_line.rb`:

```ruby
DottedLine.configure do |config|
  # Parent classes for engine controllers and mailers.
  config.parent_controller = "ApplicationController"
  config.parent_mailer = "ApplicationMailer"

  # Required for admin routes (/sign/requests, /sign/templates, /sign/keys).
  # Runs in the admin controller (or receives it if the lambda takes an argument).
  # Return a truthy value to allow the request; anything else responds with 401 unless you render or redirect.
  config.authenticate_admin = -> { current_user&.admin? || redirect_to(main_app.login_path) }

  # Optional (required for in-person collection and admin collector-key-only sealing).
  # Recorded in the audit trail as the sender/collector and copied on completed PDFs.
  config.current_admin_email = -> { current_user.email }

  config.default_sender_email = "signatures@example.com"
  config.app_name = "DottedLine"

  # Optional owner-scoped self-service routes (/sign/my_keys, /sign/my_signatures).
  # Fail closed with 401 until configured.
  # config.authenticate_user = -> { current_user.present? || redirect_to(main_app.login_path) }
  # config.current_user_email = -> { current_user.email }
  # config.current_user_name = -> { current_user.name }

  # Optional PKCS#7 (CMS) digital signature on the completed PDF (PEM string, file path, or OpenSSL object).
  # The private key must be RSA.
  # config.signing_certificate = Rails.root.join("config/signing/cert.pem")
  # config.signing_private_key = Rails.root.join("config/signing/key.pem")

  # Optional RFC 3161 Time Stamping Authority (sends only the 32-byte SHA-256 digest).
  # config.tsa_url = "https://freetsa.org/tsr"
  # config.tsa_timeout = 15 # seconds (default: 15)
  # config.tsa_client = CustomTsaClient.new # overrides tsa_url when set
  # Required to verify TSA responses at acquisition and to validate pre-revocation key signatures:
  # config.tsa_trust_anchors = [ Rails.root.join("config/signing/tsa_root.pem") ]

  # Optional WebAuthn passkey settings (required for browser passkey enrollment and signing).
  # config.webauthn_origin = "https://app.example.com"
  # config.webauthn_rp_id = "example.com" # defaults to webauthn_origin's host

  # Optional SMS OTP adapter (required when adding signers with auth_mode: "sms_otp").
  # Must respond to #call(phone_number:, code:, signer:) and return a Hash such as { delivery_id: "...", provider: "..." }.
  # Raise an error when the provider refuses the message or can't be reached: the signer is asked to try again, and the error goes to Rails.error.
  # config.sms_adapter = ->(phone_number:, code:, signer:) { { delivery_id: "SM...", provider: "twilio" } }

  # OTP security settings.
  # config.otp_ttl = 15.minutes # default: 15.minutes
  # config.otp_max_attempts = 5 # default: 5

  # Optional custom adapters.
  # config.pdf_stamper = DottedLine::PdfStampers::Qpdf.new
  # config.pdf_sealer = CustomPdfSealer.new
end
```

Signing links are built with Action Mailer's `default_url_options`, so configure your production host there. Keep its `raise_delivery_errors` on in production (Rails' default); with it off, a verification email that fails is treated as sent. Completion emails are sent through Active Job, so run a queue worker in production. OTP and key-challenge endpoints are rate limited via your application's cache store.

## Signer Authentication Modes

| Mode | Description |
|---|---|
| `email_link` | Unguessable SHA-256-digested bearer link emailed to the signer. |
| `email_otp` | Email link gated behind a 6-digit email one-time code before viewing or signing. |
| `sms_otp` | Email link gated behind a 6-digit SMS one-time code sent via `config.sms_adapter` to an E.164 phone number. |
| `in_person` | Collector-hosted signing session (`/sign/requests/:id/signers/:signer_id/in_person`) capturing device GPS (or explicit denied/unavailable status) and attested by the collector's active `SigningKey`. No email invitation is sent. |
| `key` | Email link gated behind a single-use cryptographic challenge signed by an active registered `SigningKey` (WebAuthn ES256 passkey or detached Ed25519/X.509 signature). |
| `programmatic` | Created exclusively by `SignatureRequest.sign_programmatically!` for headless API signing (public signing routes reject programmatic signers). |

## Signing Keys, Rotation, and Revocation

- **Admin key registry (`/sign/keys`)** and **owner self-service (`/sign/my_keys`)** allow registering Ed25519, WebAuthn ES256 passkey, X.509 RSA (`>= 2048` bits), X.509 ECDSA, and post-quantum **ML-DSA** (`ml_dsa_44`, `ml_dsa_65`, `ml_dsa_87` — FIPS 204) and **SLH-DSA** (`slh_dsa` — all 12 FIPS 205 parameter sets) public keys. Private keys are never accepted or persisted.
- **OpenSSL 3.5+ graceful degradation**: ML-DSA and SLH-DSA use Ruby's native `OpenSSL::PKey` when the host links OpenSSL 3.5+. On hosts with older OpenSSL (e.g. OpenSSL 3.0), classical keys work normally, registering or signing with a post-quantum key returns a clear error, and verifying stored post-quantum signatures reports `:unsupported_algorithm` rather than falsely failing as `:invalid_signature`.
- **Hybrid dual-signing**: Signers, programmatic jobs, collector seals, and archive re-seals can bind one classical key and one post-quantum key over the exact same canonical payload, linking both `KeySignature` records with a shared `hybrid_group` UUID.
- **Archive re-sealing**: Completed packages can be periodically re-attested (and re-timestamped when a TSA is configured) via `SignatureRequest#reseal_archive!` (or from the completed request page) with fresh post-quantum keys or hybrid pairs, chaining `package_manifest_sha256`, `audit_chain_head_sha256`, and `previous_reseal_signature_sha256` without mutating the original sealed PDF or `manifest.json`.
- Every key maintains its own append-only SHA-256 hash-chained `KeyAuditEvent` log (`key_registered`, `key_rotated`, `key_used`, `key_revoked`).
- **Rotation** registers a replacement key and blocks the old key from new signatures while keeping historical signatures valid.
- **Revocation** immediately blocks new signatures and supports backdated effective compromise times (`revoked_at`). Historical signatures are re-evaluated against `revoked_at` using RFC 3161 trusted timestamps when `config.tsa_trust_anchors` is configured.

## Multi-Artifact Signing Packages

- Attach supporting photos, inspection reports, or PDFs (`EvidenceArtifact`) to a draft request or to a sent request before the first signature is recorded.
- Every artifact is SHA-256 hashed on upload and bound into a canonical `package_manifest_json` and domain-separated SHA-256 `package_merkle_root`.
- The Merkle root is bound into signer key signatures, collector attestations, audit events, and the Certificate of Completion. If evidence changes while a signing page is open, submission is rejected so the signer reviews the updated package.
- Draft packages with zero external signers (containing a PDF, evidence artifacts, or both) can be sealed directly by an authenticated collector with a `SigningKey` (`seal_with_collector_key!`), producing a standalone Certificate of Completion PDF when no base PDF is attached.

## Wet-Ink Extraction, Saved Signatures, and Shortcuts

- **Signature Pad**: Signers can draw, type, extract a signature from a photo on white paper (with adjustable paper-threshold slider and chroma-aware ink preservation), or pick a saved signature.
- **Saved Signatures (`/sign/my_signatures`)**: Authenticated users can manage reusable drawn, typed, or photo-extracted signatures (strictly validated as decodable PNGs under 512 KB). On public signing pages, saved signatures are shown only to OTP- or key-verified signers.
- **Keyboard Shortcuts**: In the field builder, press `S` (signature), `T` (text), `D` (date), or `Esc` (clear tool). On the signing page, press `N` to jump to the next incomplete field.

## Programmatic Signing

Headless signing for automated workflows and background jobs:

```ruby
# Single-call headless signing (requires signing_key + private_key, saved_signature, or both)
request = DottedLine::SignatureRequest.sign_programmatically!(
  pdf: { io: File.open("contract.pdf", "rb"), filename: "contract.pdf", content_type: "application/pdf" },
  title: "Master Services Agreement",
  signer_name: "Alex Rivera",
  signer_email: "alex@example.com",
  signing_key: key,
  private_key: ed25519_private_key,
  saved_signature: saved_sig,
  fields: [
    { field_type: "signature", page: 1, x: 0.1, y: 0.8, width: 0.25, height: 0.06 },
    { field_type: "date", page: 1, x: 0.4, y: 0.8, width: 0.18, height: 0.04, value: "2026-12-01" }
  ],
  evidence: [
    { label: "Inspection Photo", kind: "photo", file: { io: File.open("photo.png", "rb"), filename: "photo.png", content_type: "image/png" } }
  ],
  actor_email: "automation@example.com"
)

# Collector-key-only package sealing (PDF optional when evidence is present; optional hybrid pair)
package = DottedLine::SignatureRequest.seal_package!(
  title: "Delivery Proof #402",
  collector_key: collector_ed25519_key,
  private_key: collector_ed25519_private_key,
  secondary_collector_key: collector_ml_dsa_key,
  secondary_private_key: collector_ml_dsa_private_key,
  evidence: [
    { label: "Doorstep Photo", kind: "photo", file: { io: File.open("doorstep.jpg", "rb"), filename: "doorstep.jpg", content_type: "image/jpeg" } }
  ]
)

# Long-term archive re-sealing of a completed package
package.reseal_archive!(
  signing_key: archive_ml_dsa_key,
  private_key: archive_ml_dsa_private_key,
  actor_email: "archive@example.com"
)
```

## Pluggable Adapters

- **PDF Stamper (`config.pdf_stamper`)**: Responds to `#stamp(signature_request:)` and returns binary PDF bytes.
  - Default: `DottedLine::PdfStampers::PrawnCombinePdf` (pure Ruby, zero external binaries).
  - Optional: `DottedLine::PdfStampers::Qpdf.new` (requires the `qpdf` CLI binary on `PATH`; preserves original PDF structure, selectable text, bookmarks, and document title).
- **PDF Sealer (`config.pdf_sealer`)**: Responds to `#seal(pdf_bytes:, signature_request:)` and returns a `DottedLine::PdfSealers::Pkcs7::SealResult` (or object responding to `pdf_bytes`, `tsa_token`, `pkcs7_signed`). Defaults to `DottedLine::PdfSealers::Pkcs7`.

## Offline Verification Bundle

Completed requests expose downloadable standalone `.sha256` checksums and a `.tar.gz` verification bundle containing:

- `CHECKSUMS.sha256` — SHA-256 digests for the signed PDF and every file in the archive
- `manifest.json` — canonical package artifact and signer manifest
- `timestamp.tsr` — RFC 3161 timestamp reply (when configured)
- `key_signatures/*` — canonical signed payloads, raw signatures, public keys/certificates, WebAuthn assertion artifacts, and per-signature `.tsr` tokens
- `VERIFY.txt` — self-contained `sha256sum -c` and `openssl` verification commands (including `openssl pkeyutl -verify` for Ed25519, ML-DSA, and SLH-DSA signatures, WebAuthn passkey assertion and challenge checks, checks that each archive re-seal covers the delivered signed PDF and `manifest.json`, and `-attime` for historical TSA certificate verification)

## ActiveSupport::Notifications

DottedLine instruments lifecycle events on `ActiveSupport::Notifications`:

- `dotted_line.signature_request.sent`
- `dotted_line.signer.signed`
- `dotted_line.signature_request.completed`
- `dotted_line.signature_request.archive_resealed`
- `dotted_line.signature_request.declined`
- `dotted_line.signature_request.voided`
- `dotted_line.signing_key.rotated`
- `dotted_line.signing_key.revoked`

## Security & Operational Notes

- **Token & secret hygiene**: Raw signing tokens and OTP codes are never persisted in the database or passed to Active Job; only SHA-256 digests (`token_digest`, `otp_code_digest`) are stored.
- **Log redaction**: The engine automatically registers parameter filters (`token`, `otp_code`, `signature_data`, `key_signature_base64`, `collector_signature_base64`, `private_key`) and a redirect filter (`%r{/s/[^/?#]+}`) on Rails' configuration. Because Rails' request logger and reverse proxies record the raw URL path before routing (`Started GET "/sign/s/<token>"`), configure your reverse proxy, ingress, and Rails request logger to redact `/s/[^/?#]+` paths in production.
- **Link lifetime**: Signing links do not expire on a wall-clock timer. While a signer is waiting to sign, an admin can resend the invitation (which rotates `token_digest` and invalidates the previous link). While a request is out for signing and someone still has to sign, an admin can also void it (`SignatureRequest#void!`), which ends signing and disables every signer's link. After a signer signs or declines, the ability to sign ends immediately, but the original link retains read/download access (to the completed PDF, manifest, checksums, and verification bundle after completion, or the original PDF and status summary after declining) with no built-in expiry or post-completion revocation. For sensitive documents, use `email_otp`, `sms_otp`, or `key` authentication so every fresh browser session must verify before viewing or downloading from the link. The completed PDF is emailed as an attachment to every signer, and to the sender when their email is recorded, whichever mode is used.
- See [SECURITY.md](SECURITY.md) for security policy details and vulnerability reporting.

## Limitations

- The default `PrawnCombinePdf` stamper rewrites the PDF, so any digital signature already present on an uploaded document does not survive. Upload unsigned documents. It also cannot rebuild PDFs with layers (optional content), so sending or sealing one is refused: upload a flattened copy or use the `Qpdf` stamper.
- Stamped text uses the bundled DejaVu Sans font, which covers Latin, Greek, and Cyrillic scripts. Other scripts, such as Chinese, Japanese, and Korean, require a custom stamper.
- The built-in digital seal is a detached PKCS#7 (CMS) signature, not a PAdES baseline profile.
- X.509 signing keys are treated as public-key containers (certificate chain, expiry, and CRL/OCSP checks are not yet enforced).
- Browser preview of CCITT Group 4, JBIG2, and JPEG 2000 scanned PDFs uses bundled WebAssembly decoders (`jbig2.wasm`, `openjpeg.wasm`) and requires WebAssembly support in the browser.

## Legal Notice

DottedLine is software, not legal advice, and is provided "as is", without warranty of any kind, under the [MIT License](MIT-LICENSE).

Windrush Labs and DottedLine's contributors make no representation that signatures, consent records, audit trails, certificates of completion, timestamps, or verification bundles produced with DottedLine are legally valid, binding, enforceable, or admissible, or that DottedLine meets the requirements of any law, regulation, or standard in any jurisdiction.

You are solely responsible for determining which legal requirements apply to your use of DottedLine and for meeting them, including the consent wording and disclosures shown to signers, signer identity verification, record retention, and the handling of the personal data DottedLine stores (signer names, email addresses, phone numbers, IP addresses, browser user agents, and GPS locations). The default consent wording is generic; to replace it, override the `dotted_line/shared/_consent_statement.html.erb` partial in your application, which receives `signer` and `in_person` locals. Consult your own lawyer.

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Released under the [MIT License](MIT-LICENSE).

Third-party assets bundled in this gem are distributed under their own permissive licenses:

- **DejaVu Fonts**: [lib/dotted_line/fonts/LICENSE-DejaVu.txt](lib/dotted_line/fonts/LICENSE-DejaVu.txt)
- **PDF.js (v6.5.438)**: Apache License 2.0 — [vendor/assets/javascripts/dotted_line/vendor/LICENSE-pdfjs-Apache-2.0.txt](vendor/assets/javascripts/dotted_line/vendor/LICENSE-pdfjs-Apache-2.0.txt)
- **PDF.js JBIG2 & OpenJPEG WASM decoders**: BSD / Apache-2.0 — see `vendor/assets/javascripts/dotted_line/vendor/wasm/LICENSE_*.txt`
- **PDF.js character maps (Adobe CMap resources)**: BSD — [vendor/assets/javascripts/dotted_line/vendor/cmaps/LICENSE](vendor/assets/javascripts/dotted_line/vendor/cmaps/LICENSE)
- **Turbo (v8.0.23)**: MIT License — [vendor/assets/javascripts/dotted_line/vendor/LICENSE-turbo-MIT.txt](vendor/assets/javascripts/dotted_line/vendor/LICENSE-turbo-MIT.txt)
- **Stimulus (v3.2.1)**: MIT License — [vendor/assets/javascripts/dotted_line/vendor/LICENSE-stimulus-MIT.txt](vendor/assets/javascripts/dotted_line/vendor/LICENSE-stimulus-MIT.txt)
