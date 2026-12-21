/**
 * approve.ts — client for the secrets-approve helper.
 *
 * The plugin never writes grant files itself. It asks the helper, which runs
 * as `brokerUser` through sudo, to validate the TOTP code, enforce replay and
 * lockout rules, cap the TTL, sign the grant and write the audit entry.
 * The TOTP code goes over stdin so it never shows up in a process listing.
 */

import { spawn } from "node:child_process";

export const SUDO_BIN = "/usr/bin/sudo";
const SAFE_USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;

export interface ApproveResult {
  granted: boolean;
  name: string;
  expiresAt?: string;
  expiresInSeconds?: number;
  error?: string;
}

export interface HelperTarget {
  brokerUser: string;
  approveBin: string;
}

export interface HelperRun {
  exitCode: number;
  stdout: string;
}

export type HelperRunner = (argv: string[], stdin: string) => Promise<HelperRun>;

/** Run `sudo -n -u <brokerUser> <approveBin> ...args`, feeding stdin. */
export function sudoRunner(target: HelperTarget): HelperRunner {
  return (args, stdin) =>
    new Promise((resolve, reject) => {
      if (!SAFE_USER_RE.test(target.brokerUser)) {
        reject(
          new Error(
            "brokerUser is not set or invalid. Set plugins.config.openclaw-secrets-plugin.brokerUser to the account that runs secrets-approve."
          )
        );
        return;
      }
      const child = spawn(SUDO_BIN, ["-n", "-u", target.brokerUser, target.approveBin, ...args], {
        env: { PATH: "/usr/bin:/bin:/usr/local/bin" },
        stdio: ["pipe", "pipe", "ignore"],
        timeout: 15000,
      });
      let stdout = "";
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (d: string) => {
        if (stdout.length < 65536) stdout += d;
      });
      child.on("error", reject);
      child.on("close", (code) => resolve({ exitCode: code ?? 1, stdout }));
      child.stdin.end(stdin);
    });
}

function parseResult(name: string, run: HelperRun): ApproveResult {
  try {
    const parsed = JSON.parse(run.stdout.trim().split("\n").pop() ?? "") as Partial<ApproveResult>;
    return {
      granted: run.exitCode === 0 && parsed.granted === true,
      name,
      expiresAt: typeof parsed.expiresAt === "string" ? parsed.expiresAt : undefined,
      expiresInSeconds: typeof parsed.expiresInSeconds === "number" ? parsed.expiresInSeconds : undefined,
      error: typeof parsed.error === "string" ? parsed.error : run.exitCode === 0 ? undefined : "denied",
    };
  } catch {
    return { granted: false, name, error: `secrets-approve exited ${run.exitCode}` };
  }
}

export async function requestGrant(
  run: HelperRunner,
  name: string,
  code: string,
  ttlSeconds: number
): Promise<ApproveResult> {
  return parseResult(name, await run(["grant", name, String(Math.floor(ttlSeconds))], code));
}

export async function requestElevate(run: HelperRunner, code: string): Promise<ApproveResult> {
  return parseResult("elevate", await run(["elevate"], code));
}

/**
 * Best-effort audit record for value reads and broker calls. Failures are
 * swallowed: the audit trail must not become a way to deny service.
 */
export async function recordEvent(
  run: HelperRunner,
  event: "secret_read" | "broker_invoke",
  name: string
): Promise<void> {
  try {
    await run(["record", event, name], "");
  } catch {
    /* best effort */
  }
}
