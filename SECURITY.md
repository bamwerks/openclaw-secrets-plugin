# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository
(private vulnerability reporting). Do not open a public issue.

Include what you found, how to reproduce it, and the impact you expect.
You should get a first reply within 7 days.

## Scope

This plugin gates secret access for OpenClaw agents. Issues that let an
agent or a non-owner sender read a controlled or restricted secret, forge or
extend a grant, bypass TOTP, or run a broker command outside
`allowedCommands` are in scope. See [THREAT_MODEL.md](THREAT_MODEL.md) for the trust boundaries
and the known open gaps.

## Supported versions

Only the latest commit on `main` is supported.
