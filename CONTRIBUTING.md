# Contributing to DottedLine

Bug reports, feature requests, and pull requests are welcome.

## Reporting Issues

- Search existing issues before opening a new one.
- Include your Ruby, Rails, and DottedLine versions, the steps to reproduce the problem, and what you expected to happen.
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

## Development Setup

DottedLine is tested against the dummy Rails app in `test/dummy`, which uses SQLite.

```sh
bundle install
RAILS_ENV=test bin/rails app:db:prepare
bin/rails test
```

Tests for the optional `qpdf` stamper are skipped unless the `qpdf` binary is installed, and post-quantum key tests are skipped unless Ruby is linked against OpenSSL 3.5 or later.

## Pull Requests

- For anything beyond a small fix, open an issue first so we can agree on the approach.
- Keep each pull request focused on one change, and add or update tests for the behavior you change.
- Update `README.md` when you change documented behavior, and add a `CHANGELOG.md` entry for user-facing changes.
- Run the checks before submitting:

  ```sh
  bin/rubocop
  bundle exec brakeman --no-pager --force-scan --rails8 --path . --quiet
  bin/rails test
  ```

Development happens in a private repository, and this repository receives the `main` branch and release tags. We apply accepted pull requests there, credit you as the commit author, and publish the change here with the next release, so your pull request will be closed rather than merged.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](MIT-LICENSE).
