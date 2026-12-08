# Agent Instructions

DottedLine is an MIT-licensed, mountable Rails Engine gem (`isolate_namespace DottedLine`).

## Repositories

- Development happens in the private `windrushlabs/dotted_line_internal` (`origin`): branches, PRs, reviews, and issues.
- `windrushlabs/dotted_line` is the public repo the gemspec links to. It never receives internal history: each release the user asks for goes there as one new commit on its `main`, made with `git commit-tree` from the internal release tag's tree, whose only parent is the previous public release commit (none for the first), tagged with the version. Before pushing, confirm `git merge-base <new commit> origin/main` finds no common commit. Never push internal commits, branches, or PRs there.

## Stack & Conventions

- Ruby 4.0.10, Rails ~> 8.1, Active Storage, Action Mailer, Active Job.
- MIT-friendly runtime dependencies only (never add AGPL `hexapdf` as a hard dependency).
- Keep the engine UI self-contained (zero host bundler config required, working under both Sprockets and Propshaft).
- Never persist raw signing tokens or OTP codes in the database or Active Job arguments; store only SHA-256 digests (`token_digest`, `otp_code_digest`) and never expose raw signing links in the admin UI.
- Business rules live in models, not service objects.
- Make no legal claims anywhere public (docs, UI, emails, generated PDFs, release notes): never say signatures are legally valid, binding, enforceable, admissible, or compliant, and never describe what a law or standard requires or name one as satisfied. The README's Legal Notice is the only legal text, and it only disclaims.

## Checks

- RuboCop: `bin/rubocop`
- Brakeman: `bundle exec brakeman --no-pager --force-scan --rails8 --path . --quiet`
- Focused test file: `bin/rails test test/models/dotted_line/signature_request_test.rb`
