# Threat model

This plugin decides which secrets an OpenClaw agent may see, and when. This
document says what it protects, from whom, and where the protection stops.

## Accounts and trust boundaries

| Account | Runs | Trusted for |
|---|---|---|
| `openclaw` | the gateway, this plugin, and every shell command an agent runs | nothing secret: assume an agent fully controls it |
| broker account (`brokerUser`) | `secrets-approve` (grants) and `secrets-broker` (restricted use), via sudo rules scoped to those two files | the grant signing key, used TOTP codes, the failure counter, the audit log, restricted secret values |
| root | owns the helper binaries, their config, the grant public key | everything |
| owner | the human with the TOTP device | approving grants |

The key point: **the plugin runs as the same account as the agent.** Anything
the plugin can read or write in-process, an agent can read or write with a
shell command. So nothing the plugin does in-process can be a security
boundary on its own. Every decision that must hold against a misbehaving agent
is made by the broker account, outside the agent's reach.

## Assets

- Secret values in the controlled and restricted tiers
- Grants: the right to read a controlled secret, or to use a restricted one through the broker, for a limited time
- The elevate grant, which unlocks privileged gateway operations
- The audit trail of who was granted what

## Adversaries

1. **A misbehaving agent**: prompt-injected, confused, or malicious. Can call
   any tool it is given and run any command as `openclaw`.
2. **A non-owner sender** in a channel the agent listens to.
3. **Someone who sees a TOTP code**: it passes through chat and agent context.

Out of scope: an attacker with the broker account or root, physical access,
and compromise of the owner's TOTP device.

## Tiers

| Tier | What the agent gets | Gate | Holds against a misbehaving agent? |
|---|---|---|---|
| `open` | the value, no approval | owner-only tool | Not a secret tier. Use it only for identifiers that are safe to leak. |
| `controlled` | the value, while a grant is valid | signed grant from a TOTP code | Partly. See "Controlled tier fetch path" below. |
| `restricted` | metadata only; the value is used by the broker and never returned | signed grant + `allowedCommands` + broker account | Yes, as long as the broker account, its keychain and its sudo rule are set up as described. |

## Threats and mitigations

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | Agent writes its own grant file | Grants are Ed25519-signed by `secrets-approve` with a key only the broker account can read. The plugin rejects unsigned files, bad signatures, and grants copied to another name. | Fixed in this version |
| T2 | Agent replaces the public key so its own signatures verify | The plugin refuses a key file, or key directory, that its own account owns or that is group- or world-writable. All grants are rejected until fixed. | Fixed |
| T3 | Agent reuses a TOTP code it saw in chat | The helper marks each accepted code as used (atomic, exclusive create) and rejects a second use for 10 minutes, longer than any code stays valid. | Fixed |
| T4 | Agent brute-forces codes in a loop | After `maxFailures` bad codes in `failureWindowSeconds` the helper refuses, without calling the validator, until the window passes. | Fixed |
| T5 | Agent asks for a long grant | The helper caps every grant at its own `maxTtlSeconds` (hard ceiling 24h), whatever the plugin sends. The elevate lifetime is set only by the helper. | Fixed |
| T6 | Agent swaps the TOTP validator for `exit 0` | The helper refuses a validator, or validator directory, not owned by root or the broker account, or writable by others. | Fixed |
| T7 | Agent hides what it was granted | Every approve attempt (granted, invalid, replay, lockout) is appended to a hash-chained JSONL log owned by the broker account. The plugin also records controlled reads and broker calls. `secrets-approve audit-verify` finds edited or removed lines. Set `chflags sappnd` on the log so even the broker account can only append. | Fixed; `sappnd` is a setup step |
| T8 | Non-owner sender reads or grants | Value-bearing and grant tools exist only when the host reports `senderIsOwner === true`. | Fixed earlier |
| T9 | Agent edits the registry to move a secret to `open` | The registry must not be writable by `openclaw`. The plugin logs a warning at start-up when it is. | Warning only; setup step |
| T10 | Agent reads a controlled secret without the plugin | See below. | Open |
| T11 | Agent uses a code the owner meant for secret A to grant secret B | The audit log records the name. The code still travels through the agent. | Open: needs an approval path that bypasses the agent |
| T12 | Broker command leaks the value (e.g. writes it to a file) | `allowedCommands` is an allowlist; each command must be reviewed so its output and side effects carry no secret. The plugin returns only the exit code. | Depends on configuration |
| T13 | Something trusts an unsigned grant file | Anything else that reads grants (for example a shell `elevate` command) must call `secrets-approve verify <name>` instead of reading the file. | Setup step |
| T14 | Agent deletes grant files | Denial of service only. Avoid it by giving the grants directory to the broker account. | Setup step |

### Controlled tier fetch path (T10)

`secrets_get` fetches controlled values by running `secretsBin` as
`openclaw`. If `openclaw` can run that script, or read the keychain behind it,
an agent can do the same directly and skip the grant. The plugin cannot close
this from inside the `openclaw` account. To make the controlled tier a real
boundary, the value must live where only the broker account can read it, and
the fetch must check the grant there, for example a `secretsBin` that runs
through sudo as the broker account and calls `secrets-approve verify <name>`
before it prints anything. Until then, treat `controlled` as an approval
workflow that keeps an honest agent within bounds, not as protection against
a hostile one.

## Residual risks

- The hash chain detects edits and deletions inside the log. It does not stop
  the broker account from rewriting the whole file; `chflags sappnd` (set by
  root) does.
- A still-valid signed grant can be copied back after it is removed. It
  expires at its signed time, which the helper caps.
- The plugin's own clamp on TTL (`grantMaxTtlSeconds`) is a convenience. The
  helper's cap is the one that holds.
