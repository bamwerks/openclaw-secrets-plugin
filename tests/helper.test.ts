import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  approve,
  audit,
  auditVerify,
  assertTrustedPath,
  resolveHelperConfig,
  verifyGrant,
  consumeCode,
  HARD_MAX_TTL_SECONDS,
} from "../helper/secrets-approve.mjs";

type Cfg = ReturnType<typeof resolveHelperConfig>;

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const VALID = new Set(["123456", "654321", "111111"]);
let cfg: Cfg;
let validatorCalls = 0;

const deps = () => ({
  validateCode: (code: string) => {
    validatorCalls++;
    return VALID.has(code);
  },
  loadPrivateKey: () => privateKey,
});

function grantFile(name: string) {
  return readFileSync(path.join(cfg.grantsDir, `${name}.grant`), "utf8");
}

beforeEach(() => {
  const root = mkdtempSync(path.join(tmpdir(), "approve-"));
  const stateDir = path.join(root, "state");
  const grantsDir = path.join(root, "grants");
  mkdirSync(stateDir, { mode: 0o700 });
  mkdirSync(grantsDir);
  cfg = resolveHelperConfig({
    grantsDir,
    stateDir,
    auditLogPath: path.join(stateDir, "audit.jsonl"),
    maxTtlSeconds: 900,
    elevateTtlSeconds: 1800,
    maxFailures: 3,
  });
  validatorCalls = 0;
});

describe("approve", () => {
  it("writes a signed grant the plugin can verify", () => {
    const r = approve(cfg, deps(), { name: "db-pass", code: "123456", requestedTtl: 300, kind: "grant" });
    expect(r.granted).toBe(true);
    expect(r.expiresInSeconds).toBe(300);
    expect(verifyGrant(grantFile("db-pass"), "db-pass", publicKey).valid).toBe(true);
  });

  it("caps the TTL on the helper side, whatever the caller asks for", () => {
    const r = approve(cfg, deps(), { name: "db-pass", code: "123456", requestedTtl: 86400, kind: "grant" });
    expect(r.expiresInSeconds).toBe(900);
    const g = JSON.parse(grantFile("db-pass"));
    expect(g.exp - g.iat).toBe(900);
  });

  it("never allows a config cap above one day", () => {
    expect(resolveHelperConfig({ maxTtlSeconds: 10 * 86400 }).maxTtlSeconds).toBe(HARD_MAX_TTL_SECONDS);
  });

  it("rejects a reused TOTP code", () => {
    expect(approve(cfg, deps(), { name: "a", code: "123456", requestedTtl: 60, kind: "grant" }).granted).toBe(true);
    const again = approve(cfg, deps(), { name: "b", code: "123456", requestedTtl: 60, kind: "grant" });
    expect(again.granted).toBe(false);
    expect(again.error).toMatch(/already used/);
    expect(existsSync(path.join(cfg.grantsDir, "b.grant"))).toBe(false);
  });

  it("marks a code used atomically (second consume loses)", () => {
    expect(consumeCode(cfg, "222222")).toBe(true);
    expect(consumeCode(cfg, "222222")).toBe(false);
  });

  it("locks out after maxFailures bad codes without calling the validator", () => {
    for (let i = 0; i < 3; i++) {
      expect(approve(cfg, deps(), { name: "a", code: "000000", requestedTtl: 60, kind: "grant" }).error).toMatch(/invalid/);
    }
    const calls = validatorCalls;
    const r = approve(cfg, deps(), { name: "a", code: "123456", requestedTtl: 60, kind: "grant" });
    expect(r.granted).toBe(false);
    expect(r.error).toMatch(/too many/);
    expect(validatorCalls).toBe(calls);
  });

  it("lets the lockout expire after the window", () => {
    const t0 = Date.now();
    for (let i = 0; i < 3; i++) {
      approve(cfg, { ...deps(), now: () => t0 }, { name: "a", code: "000000", requestedTtl: 60, kind: "grant" });
    }
    const later = () => t0 + cfg.failureWindowSeconds * 1000 + 1;
    expect(approve(cfg, { ...deps(), now: later }, { name: "a", code: "654321", requestedTtl: 60, kind: "grant" }).granted).toBe(true);
  });

  it("gives elevate its fixed lifetime", () => {
    const r = approve(cfg, deps(), { name: "elevate", code: "654321", requestedTtl: 5, kind: "elevate" });
    expect(r.granted).toBe(true);
    expect(r.expiresInSeconds).toBe(1800);
  });

  it("refuses to write the elevate grant through grant", () => {
    const r = approve(cfg, deps(), { name: "elevate", code: "654321", requestedTtl: 60, kind: "grant" });
    expect(r.granted).toBe(false);
    expect(validatorCalls).toBe(0);
  });

  it("rejects bad names and code formats before validating", () => {
    expect(approve(cfg, deps(), { name: "../x", code: "123456", requestedTtl: 60, kind: "grant" }).granted).toBe(false);
    expect(approve(cfg, deps(), { name: "x", code: "12345", requestedTtl: 60, kind: "grant" }).granted).toBe(false);
    expect(validatorCalls).toBe(0);
  });

  it("audits every outcome", () => {
    approve(cfg, deps(), { name: "a", code: "000000", requestedTtl: 60, kind: "grant" });
    approve(cfg, deps(), { name: "a", code: "111111", requestedTtl: 60, kind: "grant" });
    approve(cfg, deps(), { name: "a", code: "111111", requestedTtl: 60, kind: "grant" });
    const lines = readFileSync(cfg.auditLogPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines.map((l) => l.result)).toEqual(["invalid_code", "granted", "replay"]);
    expect(JSON.stringify(lines)).not.toContain("111111");
  });
});

describe("audit log hash chain", () => {
  it("verifies an untouched log", () => {
    for (let i = 0; i < 4; i++) audit(cfg, { event: "test", n: i });
    expect(auditVerify(cfg.auditLogPath)).toEqual({ ok: true, lines: 4 });
  });

  it("detects a deleted line", () => {
    for (let i = 0; i < 4; i++) audit(cfg, { event: "test", n: i });
    const lines = readFileSync(cfg.auditLogPath, "utf8").trim().split("\n");
    lines.splice(1, 1);
    writeFileSync(cfg.auditLogPath, lines.join("\n") + "\n");
    expect(auditVerify(cfg.auditLogPath)).toMatchObject({ ok: false, badLine: 2 });
  });

  it("detects an edited line", () => {
    for (let i = 0; i < 3; i++) audit(cfg, { event: "test", n: i });
    const content = readFileSync(cfg.auditLogPath, "utf8").replace('"n":0', '"n":9');
    writeFileSync(cfg.auditLogPath, content);
    expect(auditVerify(cfg.auditLogPath)).toMatchObject({ ok: false, badLine: 1 });
  });
});

describe("assertTrustedPath", () => {
  const ME = 502;
  const stat = (map: Record<string, { uid: number; mode: number }>) => (p: string) => {
    const s = map[p];
    if (!s) throw new Error(`no stat for ${p}`);
    return s;
  };

  it("accepts root- or self-owned, non-writable paths", () => {
    expect(() =>
      assertTrustedPath("/usr/local/libexec/v", { uid: ME, stat: stat({ "/usr/local/libexec/v": { uid: 0, mode: 0o100755 }, "/usr/local/libexec": { uid: ME, mode: 0o40755 } }) })
    ).not.toThrow();
  });

  it("rejects a validator owned by another account (e.g. openclaw)", () => {
    expect(() =>
      assertTrustedPath("/opt/openclaw/v", { uid: ME, stat: stat({ "/opt/openclaw/v": { uid: 503, mode: 0o100755 }, "/opt/openclaw": { uid: 0, mode: 0o40755 } }) })
    ).toThrow(/owned by uid 503/);
  });

  it("rejects a world-writable directory", () => {
    expect(() =>
      assertTrustedPath("/tmp/v", { uid: ME, stat: stat({ "/tmp/v": { uid: 0, mode: 0o100755 }, "/tmp": { uid: 0, mode: 0o41777 } }) })
    ).toThrow(/writable/);
  });
});

describe("initKeys and readTrustedFile", () => {
  it("refuses to overwrite an existing key without --force, and reads it back as private", async () => {
    const { initKeys, readTrustedFile } = await import("../helper/secrets-approve.mjs");
    const c = { ...cfg, privateKeyPath: path.join(cfg.stateDir, "k"), publicKeyPath: path.join(cfg.stateDir, "k.pub") };
    initKeys(c, false);
    expect(() => initKeys(c, false)).toThrow(/exists/);
    expect(readTrustedFile(c.privateKeyPath, { privateFile: true }).toString()).toContain("PRIVATE KEY");
    initKeys(c, true);
  });
});
