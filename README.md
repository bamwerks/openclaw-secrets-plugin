# openclaw-secrets-plugin

A standalone OpenClaw plugin providing tiered, TOTP-gated, agent-blind secrets access.

![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg) ![OpenClaw compatible](https://img.shields.io/badge/OpenClaw-compatible-blue.svg)

## Overview

Three tiers of secrets:

| Tier | Agent Access | Grant Required | Description |
|------|-------------|----------------|-------------|
| `open` | Value returned | No | Low-sensitivity credentials |
| `controlled` | Value returned when granted | Yes (TOTP-approved) | Medium-sensitivity, time-limited access |
| `restricted` | Metadata ONLY — agent-blind | N/A | High-sensitivity — value never flows to agent |

## Tools

| Tool | Who gets it | Returns a secret value? |
|------|-------------|-------------------------|
| `secrets_list` | every sender | No |
| `secrets_status` | every sender | No |
| `secrets_get` | owner only | open and controlled (with a grant) |
| `secrets_grant` | owner only | No |
| `secrets_elevate` | owner only | No |
| `secrets_invoke` | owner only | No (exit code only) |

"Owner only" means the tool is offered only when OpenClaw reports the sender as the owner (`senderIsOwner === true`).

### `secrets_list`
List all registered secrets and their tiers. Never returns values.

### `secrets_status`
Check grant status for a specific secret (granted, expiry). Never returns values.

### `secrets_get`
Retrieve a secret by name. Behavior depends on tier:
- **open**: returns the value directly
- **controlled**: returns the value if a valid signed grant exists; otherwise tells the agent to ask the operator for a TOTP code and call `secrets_grant`
- **restricted**: returns metadata only; the value is never fetched

Controlled reads are recorded in the audit log.

### `secrets_grant`
`{ name, code, ttlSeconds? }`. Asks the `secrets-approve` helper to validate the 6-digit TOTP code and write a signed grant for a controlled or restricted secret. `ttlSeconds` is a request: the plugin clamps it to `grantMaxTtlSeconds`, and the helper applies its own `maxTtlSeconds` cap. A code works once; reuse is rejected, and repeated bad codes lock approvals out for a while.

### `secrets_elevate`
`{ code }`. Same as `secrets_grant` for the special `elevate` grant, which unlocks privileged gateway operations. The lifetime (30 minutes by default) is set by the helper only.

### `secrets_invoke`
`{ name, command, args? }`. Runs an `allowedCommands` alias through the secrets broker for a restricted secret with an active grant. The broker runs as `brokerUser`, injects the secret itself, and the plugin returns only success and exit code. Calls are recorded in the audit log.

---

## Quick Start

### Prerequisites

- macOS (plugin uses macOS Keychain for credential storage)
- Node.js (the version your OpenClaw install requires)
- OpenClaw installed (see recommended setup below)

### Recommended OpenClaw Setup

If you haven't already, install OpenClaw to the recommended system path:

```bash
# Create the openclaw system directory
sudo mkdir -p /opt/openclaw/projects

# Install OpenClaw globally
npm install -g openclaw

# Initialize OpenClaw at /opt/openclaw
HOME=/opt/openclaw openclaw init
```

> **Why `/opt/openclaw`?** Keeping OpenClaw at a dedicated system path (separate from your user home) isolates agent credentials, workspace files, and plugins from your personal environment. It also makes the setup reproducible.

### Install the Plugin

Clone the plugin into your projects folder:

```bash
git clone https://github.com/bamwerks/openclaw-secrets-plugin /opt/openclaw/projects/openclaw-secrets-plugin
cd /opt/openclaw/projects/openclaw-secrets-plugin
npm install
```

### Configure openclaw.json

Add to your OpenClaw config at `/opt/openclaw/.openclaw/openclaw.json`:

```json
{
  "plugins": {
    "load": {
      "paths": ["/opt/openclaw/projects/openclaw-secrets-plugin"]
    }
  }
}
```

To expose the tools to your agents:

```json
{
  "agents": {
    "list": [{
      "id": "main",
      "tools": {
        "allow": ["secrets_list", "secrets_status", "secrets_get", "secrets_grant", "secrets_elevate", "secrets_invoke"]
      }
    }]
  }
}
```

### Set Up the Registry

```bash
cp /opt/openclaw/projects/openclaw-secrets-plugin/config/secrets.registry.example \
   /opt/openclaw/.openclaw/workspace/scripts/secrets.registry
```

Edit `secrets.registry` to define your secrets (see [Registry Format](#registry-format) below).

### Verify Installation

```bash
openclaw doctor
openclaw secrets list
```

If `secrets_list` appears in the tool list, the plugin is active.

---

## Plugin Configuration

Defaults shown. `brokerUser` has no default and is required for `secrets_grant`, `secrets_elevate` and `secrets_invoke`:

```json
{
  "plugins": {
    "config": {
      "openclaw-secrets-plugin": {
        "registryPath": "/opt/openclaw/.openclaw/workspace/scripts/secrets.registry",
        "grantsDir": "/opt/openclaw/.openclaw/grants",
        "brokerBin": "/usr/local/libexec/openclaw/secrets-broker",
        "brokerUser": "<admin-account>",
        "secretsBin": "/opt/openclaw/.openclaw/workspace/scripts/secrets",
        "approveBin": "/usr/local/libexec/openclaw/secrets-approve.mjs",
        "grantPublicKeyPath": "/usr/local/etc/openclaw/grant-signing.pub",
        "grantTtlSlackMs": 5000,
        "grantDefaultTtlSeconds": 300,
        "grantMaxTtlSeconds": 3600,
        "allowedCommands": []
      }
    }
  }
}
```

## Grant Helper Setup

Grants are written only by `helper/secrets-approve.mjs`, running as `brokerUser`. The plugin runs as the same account as your agents, so it must not be able to write grants itself. See [THREAT_MODEL.md](THREAT_MODEL.md) for why.

Run these as an admin, replacing `<broker>` with your `brokerUser`:

```bash
# 1. Install the helper root-owned, with an absolute node path in its first line
sudo install -d -o root -g wheel -m 755 /usr/local/libexec/openclaw /usr/local/etc/openclaw
sudo install -o root -g wheel -m 755 helper/secrets-approve.mjs /usr/local/libexec/openclaw/secrets-approve.mjs
sudo sed -i '' "1s|.*|#!$(command -v node)|" /usr/local/libexec/openclaw/secrets-approve.mjs

# 2. Helper config (root-owned) and private state (broker-owned, 0700)
sudo install -o root -g wheel -m 644 helper/secrets-approve.example.json /usr/local/etc/openclaw/secrets-approve.json
sudo install -d -o <broker> -m 700 /usr/local/var/openclaw-secrets

# 3. TOTP validator: move it out of the openclaw workspace, root-owned
sudo install -o root -g wheel -m 755 <current-validator> /usr/local/libexec/openclaw/secrets-totp-validate

# 4. Grants directory: broker writes, openclaw reads
sudo chown <broker> /opt/openclaw/.openclaw/grants && sudo chmod 755 /opt/openclaw/.openclaw/grants

# 5. Signing key. The public key must not be writable by openclaw.
sudo touch /usr/local/etc/openclaw/grant-signing.pub && sudo chown <broker> /usr/local/etc/openclaw/grant-signing.pub
sudo -u <broker> /usr/local/libexec/openclaw/secrets-approve.mjs init

# 6. Append-only audit log
sudo -u <broker> touch /usr/local/var/openclaw-secrets/audit.jsonl
sudo chflags sappnd /usr/local/var/openclaw-secrets/audit.jsonl
```

Then allow the openclaw user to run the helper, in `sudo visudo -f /etc/sudoers.d/openclaw-secrets`:

```
openclaw ALL=(<broker>) NOPASSWD: /usr/local/libexec/openclaw/secrets-approve.mjs
```

Helper commands:

| Command | What it does |
|---|---|
| `init [--force]` | create the signing key pair (`--force` replaces it and voids every grant) |
| `grant <name> <ttl>` | read a code from stdin, write a signed grant, TTL capped at `maxTtlSeconds` |
| `elevate` | read a code from stdin, write the signed `elevate` grant |
| `verify <name>` | exit 0 if the grant is valid. Use this from any script that checks grants. |
| `record <event> <name>` | append a plugin event to the audit log |
| `audit-verify` | check the audit log hash chain |

## Registry Format

```
# name|tier  (tier: open | controlled | restricted)
bamwerks_app_id|open
cloudflare_api_token|controlled
oauth_client_secret|restricted
```

## Grant File Format

Grant files live at `<grantsDir>/<name>.grant` and contain one JSON object:

```json
{"v":1,"name":"cloudflare_api_token","iat":1797815168,"exp":1797815468,"nonce":"<hex>","sig":"<base64 Ed25519 signature>"}
```

A grant is valid when its signature checks out against `grantPublicKeyPath`, its `name` matches the file, and `exp` is in the future (with `grantTtlSlackMs` slack). Bare timestamp files from earlier versions are rejected.

## Security Design

See [THREAT_MODEL.md](THREAT_MODEL.md). In short:

- **Restricted** secrets exit before any keychain call; the value is used only by the broker and never reaches the agent context
- **Controlled** secrets require a signed, time-limited grant approved with a one-time TOTP code
- **Open** secrets need no approval, so only put identifiers there that are safe to leak; never private keys
- Grants are signed by a helper running as a separate account; the plugin cannot forge them, and neither can an agent
- The helper rejects reused codes, locks out after repeated bad codes, caps grant lifetime, and keeps a hash-chained audit log

## Development

```bash
# Type check
npm run typecheck

# Run tests
npm test
```

## OpenClaw Plugin Discovery Requirements

> **Lesson learned from initial deployment — required for any OpenClaw plugin:**

1. **`openclaw.plugin.json` must be at the project root** (not in `src/`)
2. **Root barrel file required** — `index.ts` at root re-exporting from `./src/index.js`
3. **Manifest `entry` must be `./index.ts`** (root), not `./src/index.ts`
4. **`plugins.load.paths` must point to the directory**, not a file:
   ```json
   { "plugins": { "load": { "paths": ["/opt/openclaw/projects/openclaw-secrets-plugin"] } } }
   ```
5. **Run `openclaw doctor`** after installing to catch manifest/config issues before restarting

These requirements are NOT documented in the OpenClaw plugin docs as of 2026.3.2.


## See Also

[openclaw-starter](https://github.com/bamwerks/openclaw-starter) — production pipeline patterns that use this plugin, including memory architecture, swarm templates, and macOS service setup.

## Provenance

This project's code and documentation were generated by AI agents working under the direction and review of Brandt Meyers, who designs, governs and maintains the system that produces it.

## Contributing

Contributions must be signed off under the Developer Certificate of Origin. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright (c) 2026 Brandt Meyers.

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).
