# Changelog

## 0.2.0 (2027-01-01)

- Rewritten in Rust on sampati-sdk v0.1.4-beta; runtime is now a native binary (`bin/sampati-plugin-zoho`) instead of Node.
- Same read-only behaviour: OAuth refresh-token exchange across `in`, `com`, `eu`, `au`, `jp`, `ca` data centers, users, roles, MFA status where exposed, audit log export availability, and scheduled backup metadata.
## 0.1.0 (2026-12-28)

- Initial release implementing Sampati Plugin SDK v1 stdio protocol (`zoho.org`).
- Zero external runtime dependencies with OAuth 2.0 refresh-token exchange across `in`, `com`, `eu`, `au`, `jp`, `ca` Zoho data centers.
- Collects users, roles, MFA status (where exposed), audit log export availability, and scheduled backup metadata.
