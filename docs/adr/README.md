# Architecture decision records

Architecture decision records (ADRs) capture security-sensitive choices that
future implementation steps rely on. Records are immutable once accepted except
for corrections; a changed decision should be documented by a new ADR that
supersedes the old one.

| ADR | Decision |
|---|---|
| [0001](0001-separate-okta-applications.md) | Separate Okta applications for browser and CLI clients |
| [0002](0002-stateless-browser-sessions.md) | Stateless encrypted browser sessions for the MVP |
| [0003](0003-oidc-and-jwt-libraries.md) | Standards-oriented OIDC and JWT libraries |
| [0004](0004-separate-server-and-cli-binaries.md) | Separate server and CLI binaries |
| [0005](0005-external-url-and-forwarded-headers.md) | Explicit external URL and bounded forwarded-header trust |
