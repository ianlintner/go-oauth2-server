# Security Policy

## Reporting a vulnerability

We take security issues in `go-oauth2-server` seriously. **Please do not open a
public GitHub issue for a security vulnerability.**

Report vulnerabilities privately via the GitHub
[Security Advisories](https://github.com/ianlintner/go-oauth2-server/security/advisories/new)
interface for this repository, so the maintainer can triage and coordinate a
fix before any public disclosure.

When reporting, please include:

- A concise description of the vulnerability and its potential impact.
- The affected component, ideally identified by file path and line range.
- Steps to reproduce, ideally with a minimal example.
- The affected version (commit SHA or release tag).
- Any known mitigations or workarounds.
- Whether you would like to be credited in the public disclosure.

## Supported versions

`v1.0.0` has **not been tagged yet**. Until the owner tags `v1.0.0`, security
fixes land on the `main` branch only; older commits are not patched separately.

| Version            | Security fixes |
| ------------------ | -------------- |
| Latest `main`      | Yes            |
| pre-1.0 commits    | No             |

Once `v1.0.0` ships, the planned `1.0.x` support window is:

| Release line                  | Security fixes |
| ----------------------------- | -------------- |
| Latest `1.0.x` minor/patch    | Yes            |
| Older `1.0.x` minor/patch     | No             |
| Pre-1.0 commits (`0.x`)       | No             |

Security fixes for the `1.0.x` line are delivered on its latest minor/patch
release. Go patch upgrades track the pinned `go 1.26.x` toolchain line until
`1.1.0` is released or 12 months have elapsed since `1.0.0`, whichever is
later. There are no backports to unreleased pre-1.0 commits (`0.x`).

## Response expectations

Reports are handled through a coordinated-disclosure process:

1. **Acknowledgement** — within 5 business days of the report.
2. **Triage and reproduction** — within 30 days.
3. **Fix development and validation** — timeline depends on severity and
   complexity.
4. **Public disclosure** — coordinated with the reporter; CVEs are filed where
   appropriate.

Reporters are asked to refrain from public disclosure until a fix is available
and a disclosure date has been agreed.
