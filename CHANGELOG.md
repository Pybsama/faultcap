# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, minor versions may contain
breaking changes, which are listed here.

## Unreleased

- Recognise Rust panics and compiler errors with codes such as `E0308`. Record the `rustc` version
  and compare `Cargo.toml` and `Cargo.lock` by digest.

## 0.1.0 - 2026-12-29

First public release.

- `faultcap run` captures a failing command and keeps its exit code.
- `faultcap capture` reports on an environment or an existing log.
- `faultcap inspect` and `faultcap export` show a report or convert it to Markdown or JSON.
- `faultcap verify` compares the captured conditions with your machine and explains each difference.
- `faultcap replay` runs the captured command after asking, and says whether it is the same failure.
- Redaction by known local value, token shape, label and custom rule, with a final leak scan.
- The `.fcap` format, version 1, with a reader that treats every file as hostile.
- Integrations for Python, Node.js, Git and Docker.

Known limitations are listed in
[PROJECT_STATUS.md](https://github.com/wolf32b/faultcap/blob/main/PROJECT_STATUS.md).
