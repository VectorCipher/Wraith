# Changelog

## v0.3.0-rc.1 — Offline preview candidate (unreleased)

- Initialize and inspect a schema 1 Knowledge Core catalog. Run a synthetic
  demo without retaining its temporary records.
- Review eight provider entries, save profile preferences, and inspect
  credential links. Desktop credential storage requires a supported OS vault.
- Preview setup without writing files, or choose interactive or headless setup.
- Inspect Local Lock status and declared destinations. The locked CLI restricts
  Python networking and child processes. It blocks live commands.
- Reduce sensitive data in new scan summaries, logs and HTML reports. New
  summaries omit paths and ports. Existing records are unchanged.
- Test offline profile handling and report snapshot compatibility with v0.2.0.

Provider smoke tests exercise local configuration only. They do not verify
external service health, adapter responses or model availability. See the
[release gates and rollback procedure](docs/releases/v0.3.0.md#acceptance-gates).
