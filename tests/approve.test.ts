import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { requestGrant, sudoRunner } from "../src/approve.js";
import type { HelperRunner } from "../src/approve.js";
import { createSecretsGrantTool, createSecretsElevateTool } from "../src/index.js";
import { resolveConfig } from "../src/config.js";

type Call = { argv: string[]; stdin: string };

function fakeRunner(exitCode: number, out: object): { run: HelperRunner; calls: Call[] } {
  const calls: Call[] = [];
  return {
    calls,
    run: async (argv, stdin) => {
      calls.push({ argv, stdin });
      return { exitCode, stdout: JSON.stringify(out) + "\n" };
    },
  };
}

let registryPath: string;
beforeEach(() => {
  const dir = mkdtempSync(path.join(tmpdir(), "reg-"));
  registryPath = path.join(dir, "secrets.registry");
  writeFileSync(registryPath, "db-pass|controlled\napp-id|open\n");
});

describe("requestGrant", () => {
  it("passes the code on stdin, never in argv", async () => {
    const { run, calls } = fakeRunner(0, { granted: true, expiresAt: "x", expiresInSeconds: 60 });
    await requestGrant(run, "db-pass", "123456", 60);
    expect(calls[0]!.argv).toEqual(["grant", "db-pass", "60"]);
    expect(calls[0]!.argv.join(" ")).not.toContain("123456");
    expect(calls[0]!.stdin).toBe("123456");
  });

  it("treats a non-zero exit as denied even if stdout claims success", async () => {
    const { run } = fakeRunner(1, { granted: true });
    expect((await requestGrant(run, "db-pass", "123456", 60)).granted).toBe(false);
  });

  it("treats unparseable output as denied", async () => {
    const run: HelperRunner = async () => ({ exitCode: 0, stdout: "garbage" });
    expect((await requestGrant(run, "db-pass", "123456", 60)).granted).toBe(false);
  });
});

describe("sudoRunner", () => {
  it("refuses to run without a valid brokerUser", async () => {
    for (const bad of ["", "root;id", "-u"]) {
      await expect(sudoRunner({ brokerUser: bad, approveBin: "/x" })(["verify", "a"], "")).rejects.toThrow(/brokerUser/);
    }
  });
});

describe("secrets_grant tool", () => {
  it("clamps the requested TTL to grantMaxTtlSeconds before asking the helper", async () => {
    const cfg = resolveConfig({ registryPath, grantMaxTtlSeconds: 600 });
    const { run, calls } = fakeRunner(0, { granted: true, expiresAt: "t", expiresInSeconds: 600 });
    const tool = createSecretsGrantTool(cfg, run);
    await tool.execute("id", { name: "db-pass", code: "123456", ttlSeconds: 86400 });
    expect(calls[0]!.argv).toEqual(["grant", "db-pass", "600"]);
  });

  it("does not call the helper for open secrets or bad codes", async () => {
    const cfg = resolveConfig({ registryPath });
    const { run, calls } = fakeRunner(0, { granted: true });
    const tool = createSecretsGrantTool(cfg, run);
    await tool.execute("id", { name: "app-id", code: "123456" });
    await tool.execute("id", { name: "db-pass", code: "12x456" });
    expect(calls).toHaveLength(0);
  });

  it("reports the helper's denial reason", async () => {
    const cfg = resolveConfig({ registryPath });
    const { run } = fakeRunner(1, { granted: false, error: "TOTP code already used" });
    const res = await createSecretsGrantTool(cfg, run).execute("id", { name: "db-pass", code: "123456" });
    expect(JSON.stringify(res)).toContain("already used");
  });
});

describe("secrets_elevate tool", () => {
  it("sends only the code; the helper picks the lifetime", async () => {
    const cfg = resolveConfig({ registryPath });
    const { run, calls } = fakeRunner(0, { granted: true, expiresAt: "t", expiresInSeconds: 1800 });
    const res = await createSecretsElevateTool(cfg, run).execute("id", { code: "123456" });
    expect(calls[0]!.argv).toEqual(["elevate"]);
    expect(JSON.stringify(res)).toContain("30 minutes");
  });
});

describe("manifests", () => {
  it("declare every config key the plugin reads, in both copies", () => {
    const keys = Object.keys(resolveConfig({})).sort();
    for (const file of ["openclaw.plugin.json", "src/openclaw.plugin.json"]) {
      const m = JSON.parse(readFileSync(path.join(__dirname, "..", file), "utf8"));
      expect(Object.keys(m.configSchema.properties).sort(), file).toEqual(keys);
    }
  });
});
