import { readFileSync, statSync } from "node:fs";
import { createPublicKey } from "node:crypto";
import path from "node:path";
import { verifyGrant } from "../helper/secrets-approve.mjs";
import type { GrantInfo } from "./types.js";

const NOT_GRANTED: GrantInfo = { granted: false, expiresAt: null, expiresInMs: null };

export interface StatLike {
  uid: number;
  mode: number;
}

/**
 * Throw if the plugin's own account could change `p` or its directory.
 *
 * The plugin runs as the openclaw user, the same account agents run shell
 * commands as. If that account can replace the grant public key, it can sign
 * its own grants, so the key must be owned by someone else and not be group-
 * or world-writable.
 */
export function assertNotSelfWritable(
  p: string,
  selfUid: number | undefined = process.getuid?.(),
  stat: (p: string) => StatLike = statSync
): void {
  for (const target of [p, path.dirname(p)]) {
    const st = stat(target);
    if (selfUid !== undefined && st.uid === selfUid) {
      throw new Error(`${target} is owned by the plugin's own account`);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(`${target} is group- or world-writable`);
    }
  }
}

export interface ReadGrantOptions {
  publicKeyPath: string;
  slackMs?: number;
  /** Tests only: skip the ownership check on the public key. */
  skipKeyOwnershipCheck?: boolean;
  now?: number;
}

/**
 * Read `<grantsDir>/<name>.grant` and accept it only if it carries a valid
 * Ed25519 signature from the secrets-approve helper's key. Unsigned files
 * (the old bare-timestamp format) are rejected: anything running as openclaw
 * could have written them.
 */
export function readGrant(grantsDir: string, name: string, opts: ReadGrantOptions): GrantInfo {
  if (!/^[\w-]+$/.test(name)) return NOT_GRANTED;
  let content: string;
  let keyPem: Buffer;
  try {
    content = readFileSync(path.join(grantsDir, `${name}.grant`), "utf8");
    if (!opts.skipKeyOwnershipCheck) assertNotSelfWritable(opts.publicKeyPath);
    keyPem = readFileSync(opts.publicKeyPath);
  } catch {
    return NOT_GRANTED;
  }

  const now = opts.now ?? Date.now();
  const slackMs = opts.slackMs ?? 5000;
  let result: { valid: boolean; exp?: number };
  try {
    result = verifyGrant(content, name, createPublicKey(keyPem), now - slackMs);
  } catch {
    return NOT_GRANTED;
  }
  if (result.exp === undefined) return NOT_GRANTED;

  const expiresAt = new Date(result.exp * 1000);
  return {
    granted: result.valid,
    expiresAt,
    expiresInMs: Math.max(0, expiresAt.getTime() - now),
  };
}
