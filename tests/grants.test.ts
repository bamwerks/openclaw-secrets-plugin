import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";
import { readGrant, assertNotSelfWritable } from "../src/grants.js";
import { signGrant } from "../helper/secrets-approve.mjs";

let dir: string;
let pubPath: string;
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");

function write(name: string, content: string) {
  writeFileSync(path.join(dir, `${name}.grant`), content);
}
function read(name: string, now?: number) {
  return readGrant(dir, name, { publicKeyPath: pubPath, slackMs: 0, skipKeyOwnershipCheck: true, now });
}

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "grants-"));
  pubPath = path.join(dir, "grant-signing.pub");
  writeFileSync(pubPath, publicKey.export({ type: "spki", format: "pem" }));
});

describe("readGrant (signed grants)", () => {
  it("accepts a grant signed by the helper key", () => {
    write("db-pass", JSON.stringify(signGrant("db-pass", 300, privateKey)));
    const g = read("db-pass");
    expect(g.granted).toBe(true);
    expect(g.expiresInMs).toBeGreaterThan(290_000);
  });

  it("rejects the old unsigned timestamp format (forgeable by the openclaw user)", () => {
    write("db-pass", String(Math.floor(Date.now() / 1000) + 3600));
    expect(read("db-pass").granted).toBe(false);
  });

  it("rejects a grant signed by another key", () => {
    write("db-pass", JSON.stringify(signGrant("db-pass", 300, other.privateKey)));
    expect(read("db-pass").granted).toBe(false);
  });

  it("rejects a grant copied to another secret's name", () => {
    write("db-pass", JSON.stringify(signGrant("open-thing", 300, privateKey)));
    expect(read("db-pass").granted).toBe(false);
  });

  it("rejects a grant whose expiry was edited", () => {
    const g = signGrant("db-pass", 60, privateKey);
    write("db-pass", JSON.stringify({ ...g, exp: g.exp + 86000 }));
    expect(read("db-pass").granted).toBe(false);
  });

  it("reports an expired signed grant as not granted", () => {
    write("db-pass", JSON.stringify(signGrant("db-pass", 60, privateKey, Date.now() - 120_000)));
    const g = read("db-pass");
    expect(g.granted).toBe(false);
    expect(g.expiresInMs).toBe(0);
  });

  it("returns not granted when the file or key is missing", () => {
    expect(read("nope").granted).toBe(false);
    write("db-pass", JSON.stringify(signGrant("db-pass", 300, privateKey)));
    pubPath = path.join(dir, "missing.pub");
    expect(read("db-pass").granted).toBe(false);
  });

  it("refuses names with path characters", () => {
    expect(read("../etc/passwd").granted).toBe(false);
  });

  it("checks public key ownership by default", () => {
    write("db-pass", JSON.stringify(signGrant("db-pass", 300, privateKey)));
    // The temp key is owned by the test's own account, as a key the agent
    // could replace would be. Without the skip flag it must be rejected.
    const g = readGrant(dir, "db-pass", { publicKeyPath: pubPath, slackMs: 0 });
    expect(g.granted).toBe(false);
    expect(readFileSync(pubPath, "utf8")).toContain("PUBLIC KEY");
  });
});

describe("assertNotSelfWritable", () => {
  const SELF = 501;
  const stat = (map: Record<string, { uid: number; mode: number }>) => (p: string) => {
    const s = map[p];
    if (!s) throw new Error(`no stat for ${p}`);
    return s;
  };

  it("passes for a root-owned 0644 key in a root-owned 0755 dir", () => {
    expect(() =>
      assertNotSelfWritable("/etc/k.pub", SELF, stat({ "/etc/k.pub": { uid: 0, mode: 0o100644 }, "/etc": { uid: 0, mode: 0o40755 } }))
    ).not.toThrow();
  });

  it("fails when the key is owned by the plugin account", () => {
    expect(() =>
      assertNotSelfWritable("/etc/k.pub", SELF, stat({ "/etc/k.pub": { uid: SELF, mode: 0o100644 }, "/etc": { uid: 0, mode: 0o40755 } }))
    ).toThrow(/own account/);
  });

  it("fails when the directory is owned by the plugin account", () => {
    expect(() =>
      assertNotSelfWritable("/etc/k.pub", SELF, stat({ "/etc/k.pub": { uid: 0, mode: 0o100644 }, "/etc": { uid: SELF, mode: 0o40755 } }))
    ).toThrow(/own account/);
  });

  it("fails when the key is group-writable", () => {
    expect(() =>
      assertNotSelfWritable("/etc/k.pub", SELF, stat({ "/etc/k.pub": { uid: 0, mode: 0o100664 }, "/etc": { uid: 0, mode: 0o40755 } }))
    ).toThrow(/writable/);
  });
});
