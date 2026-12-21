#!/usr/bin/env node
// @ts-check
/**
 * secrets-approve — the only writer of grant files.
 *
 * Runs as the broker account (`brokerUser`), never as the openclaw user.
 * The plugin calls it through a sudoers rule scoped to this one file:
 *
 *   openclaw ALL=(<brokerUser>) NOPASSWD: /usr/local/libexec/openclaw/secrets-approve.mjs
 *
 * Why a separate account: the plugin runs inside the gateway as the openclaw
 * user, and so does every shell command an agent runs. Anything the plugin can
 * write or read, the agent can too. So this helper holds what the agent must
 * not have: the grant signing key, the record of used TOTP codes, the failure
 * counter and the audit log. It also decides the grant lifetime.
 *
 * Subcommands (TOTP codes are read from stdin, never argv):
 *   init [--force]          create the Ed25519 grant signing key pair
 *   grant <name> <ttl>      validate a code, write a signed grant (TTL capped)
 *   elevate                 validate a code, write the signed "elevate" grant
 *   verify <name>           exit 0 if <name> has a valid signed grant
 *   record <event> <name>   append a plugin event to the audit log
 *   audit-verify            check the audit log hash chain
 *
 * Exit codes: 0 ok, 1 denied, 2 usage or configuration error.
 *
 * This file has no dependencies beyond Node's standard library so it can be
 * installed on its own, root-owned, outside the plugin checkout.
 */

import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeFileSync,
  fstatSync,
} from "node:fs";
import { execFileSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** Fixed location. Not overridable from the environment: sudo callers must not steer it. */
export const CONFIG_PATH = "/usr/local/etc/openclaw/secrets-approve.json";

/** No grant outlives a day, whatever the config says. */
export const HARD_MAX_TTL_SECONDS = 86400;

const NAME_RE = /^[\w-]{1,64}$/;
const CODE_RE = /^\d{6}$/;
const RECORD_EVENTS = new Set(["secret_read", "broker_invoke"]);
/** How long a used code is remembered. A TOTP code is valid for at most ~90s. */
const USED_CODE_RETENTION_MS = 10 * 60 * 1000;
const GRANT_DOMAIN = "openclaw-secrets-grant";

/**
 * @typedef {object} HelperConfig
 * @property {string} grantsDir          where signed grants are written (readable by openclaw)
 * @property {string} stateDir           private state: used codes, failures (0700, broker only)
 * @property {string} privateKeyPath     Ed25519 signing key (0600, broker only)
 * @property {string} publicKeyPath      Ed25519 public key (0644, read by the plugin)
 * @property {string} auditLogPath       append-only JSONL audit log
 * @property {string} totpValidator      executable: argv[1] = code, exit 0 = valid
 * @property {number} maxTtlSeconds      server-side cap for `grant`
 * @property {number} elevateTtlSeconds  fixed lifetime of the elevate grant
 * @property {number} maxFailures        failed codes allowed per window before lockout
 * @property {number} failureWindowSeconds
 */

/** @type {HelperConfig} */
export const DEFAULT_HELPER_CONFIG = {
  grantsDir: "/opt/openclaw/.openclaw/grants",
  stateDir: "/usr/local/var/openclaw-secrets",
  privateKeyPath: "/usr/local/var/openclaw-secrets/grant-signing.key",
  publicKeyPath: "/usr/local/etc/openclaw/grant-signing.pub",
  auditLogPath: "/usr/local/var/openclaw-secrets/audit.jsonl",
  totpValidator: "/usr/local/libexec/openclaw/secrets-totp-validate",
  maxTtlSeconds: 3600,
  elevateTtlSeconds: 1800,
  maxFailures: 5,
  failureWindowSeconds: 600,
};

/**
 * @param {Record<string, unknown>} raw
 * @returns {HelperConfig}
 */
export function resolveHelperConfig(raw) {
  /** @type {HelperConfig} */
  const cfg = { ...DEFAULT_HELPER_CONFIG };
  for (const key of /** @type {(keyof HelperConfig)[]} */ (Object.keys(DEFAULT_HELPER_CONFIG))) {
    const v = raw[key];
    if (v === undefined) continue;
    if (typeof v !== typeof DEFAULT_HELPER_CONFIG[key]) {
      throw new Error(`config ${key} must be a ${typeof DEFAULT_HELPER_CONFIG[key]}`);
    }
    /** @type {Record<string, unknown>} */ (cfg)[key] = v;
  }
  for (const key of ["maxTtlSeconds", "elevateTtlSeconds", "maxFailures", "failureWindowSeconds"]) {
    const n = /** @type {Record<string, number>} */ (/** @type {unknown} */ (cfg))[key];
    if (!Number.isInteger(n) || n <= 0) throw new Error(`config ${key} must be a positive integer`);
  }
  cfg.maxTtlSeconds = Math.min(cfg.maxTtlSeconds, HARD_MAX_TTL_SECONDS);
  cfg.elevateTtlSeconds = Math.min(cfg.elevateTtlSeconds, HARD_MAX_TTL_SECONDS);
  return cfg;
}

// ─── Trust checks ────────────────────────────────────────────────────────────

/**
 * Refuse a file or directory that someone other than root or this account
 * could change. Used for the TOTP validator (else the agent swaps it for
 * `exit 0`) and for our own state directory.
 *
 * @param {string} p
 * @param {{ uid?: number, stat?: (p: string) => { uid: number, mode: number } }} [opts]
 */
export function assertTrustedPath(p, opts = {}) {
  const uid = opts.uid ?? process.getuid?.() ?? 0;
  const stat = opts.stat ?? statSync;
  for (const target of [p, path.dirname(p)]) {
    const st = stat(target);
    if (st.uid !== 0 && st.uid !== uid) {
      throw new Error(`${target} is owned by uid ${st.uid}; must be root or the broker account`);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(`${target} is group- or world-writable`);
    }
  }
}

/**
 * Read a file and check its owner and mode on the same open descriptor, so
 * the file checked is the file read. The directory is checked by path.
 *
 * @param {string} p
 * @param {{ privateFile?: boolean }} [opts] privateFile: also refuse group/other read
 * @returns {Buffer}
 */
export function readTrustedFile(p, opts = {}) {
  const uid = process.getuid?.() ?? 0;
  const dir = statSync(path.dirname(p));
  if ((dir.uid !== 0 && dir.uid !== uid) || (dir.mode & 0o022) !== 0) {
    throw new Error(`${path.dirname(p)} is not owned by root or the broker account, or is writable by others`);
  }
  const fd = openSync(p, "r");
  try {
    const st = fstatSync(fd);
    if (st.uid !== 0 && st.uid !== uid) throw new Error(`${p} is owned by uid ${st.uid}`);
    if ((st.mode & (opts.privateFile ? 0o077 : 0o022)) !== 0) {
      throw new Error(`${p} has unsafe permissions ${(st.mode & 0o777).toString(8)}`);
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

// ─── Grant signing ───────────────────────────────────────────────────────────

/**
 * The exact bytes that are signed. The plugin rebuilds the same string.
 * @param {{ name: string, iat: number, exp: number, nonce: string }} g
 */
export function grantMessage(g) {
  return Buffer.from([GRANT_DOMAIN, "v1", g.name, String(g.iat), String(g.exp), g.nonce].join("\n"));
}

/**
 * @param {string} name
 * @param {number} ttlSeconds
 * @param {import("node:crypto").KeyObject} privateKey
 * @param {number} [nowMs]
 */
export function signGrant(name, ttlSeconds, privateKey, nowMs = Date.now()) {
  const iat = Math.floor(nowMs / 1000);
  const g = { v: 1, name, iat, exp: iat + ttlSeconds, nonce: randomBytes(16).toString("hex") };
  const sig = sign(null, grantMessage(g), privateKey).toString("base64");
  return { ...g, sig };
}

/**
 * @param {string} content
 * @param {string} name
 * @param {import("node:crypto").KeyObject} publicKey
 * @param {number} [nowMs]
 * @returns {{ valid: boolean, exp?: number, reason?: string }}
 */
export function verifyGrant(content, name, publicKey, nowMs = Date.now()) {
  /** @type {any} */
  let g;
  try {
    g = JSON.parse(content);
  } catch {
    return { valid: false, reason: "not a signed grant" };
  }
  if (!g || g.v !== 1 || g.name !== name || typeof g.sig !== "string") {
    return { valid: false, reason: "malformed or wrong name" };
  }
  if (!Number.isInteger(g.iat) || !Number.isInteger(g.exp) || typeof g.nonce !== "string") {
    return { valid: false, reason: "malformed" };
  }
  const ok = verify(null, grantMessage(g), publicKey, Buffer.from(g.sig, "base64"));
  if (!ok) return { valid: false, reason: "bad signature" };
  const now = Math.floor(nowMs / 1000);
  if (g.exp - g.iat > HARD_MAX_TTL_SECONDS || g.iat > now + 60) {
    return { valid: false, reason: "lifetime out of bounds" };
  }
  if (g.exp <= now) return { valid: false, exp: g.exp, reason: "expired" };
  return { valid: true, exp: g.exp };
}

// ─── Audit log ───────────────────────────────────────────────────────────────

/**
 * @param {Record<string, unknown>} entry
 * @param {string} prev
 */
function entryHash(entry, prev) {
  return createHash("sha256").update(prev).update(JSON.stringify(entry)).digest("hex");
}

/** @param {string} file */
function lastLine(file) {
  let fd;
  try {
    fd = openSync(file, "r");
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === "ENOENT") return "";
    throw err;
  }
  try {
    const size = fstatSync(fd).size;
    const len = Math.min(size, 8192);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    const lines = buf.toString("utf8").split("\n").filter(Boolean);
    return lines[lines.length - 1] ?? "";
  } finally {
    closeSync(fd);
  }
}

/**
 * Append one hash-chained entry. Each line carries the hash of the line
 * before it, so a deleted or edited line breaks the chain (see auditVerify).
 * Append-only at the OS level comes from `chflags sappnd` (see THREAT_MODEL.md).
 *
 * @param {HelperConfig} cfg
 * @param {Record<string, unknown>} fields
 */
export function audit(cfg, fields) {
  withLock(cfg, () => {
    let prev = "0".repeat(64);
    const last = lastLine(cfg.auditLogPath);
    if (last) {
      try {
        prev = JSON.parse(last).hash ?? prev;
      } catch {
        prev = createHash("sha256").update(last).digest("hex");
      }
    }
    const entry = { ts: new Date().toISOString(), ...fields, prev };
    const line = JSON.stringify({ ...entry, hash: entryHash(entry, prev) }) + "\n";
    appendFileSync(cfg.auditLogPath, line, { mode: 0o640 });
  });
}

/**
 * @param {string} file
 * @returns {{ ok: boolean, lines: number, badLine?: number }}
 */
export function auditVerify(file) {
  let content;
  try {
    content = readFileSync(file, "utf8");
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === "ENOENT") return { ok: true, lines: 0 };
    throw err;
  }
  const lines = content.split("\n").filter(Boolean);
  let prev = "0".repeat(64);
  for (let i = 0; i < lines.length; i++) {
    let rec;
    try {
      rec = JSON.parse(/** @type {string} */ (lines[i]));
    } catch {
      return { ok: false, lines: lines.length, badLine: i + 1 };
    }
    const { hash, ...entry } = rec;
    if (entry.prev !== prev || entryHash(entry, prev) !== hash) {
      return { ok: false, lines: lines.length, badLine: i + 1 };
    }
    prev = hash;
  }
  return { ok: true, lines: lines.length };
}

// ─── State: lock, used codes, failures ───────────────────────────────────────

/**
 * Serialize state changes across concurrent helper runs with a lock directory.
 * @template T
 * @param {HelperConfig} cfg
 * @param {() => T} fn
 * @returns {T}
 */
function withLock(cfg, fn) {
  const lock = path.join(cfg.stateDir, "lock");
  const deadline = Date.now() + 3000;
  for (;;) {
    try {
      mkdirSync(lock, { mode: 0o700 });
      break;
    } catch (err) {
      if (/** @type {NodeJS.ErrnoException} */ (err).code !== "EEXIST") throw err;
      // A lock older than 10s belongs to a crashed run.
      try {
        if (Date.now() - statSync(lock).mtimeMs > 10_000) rmdirSync(lock);
      } catch {
        /* raced with its owner */
      }
      if (Date.now() > deadline) throw new Error("state lock busy");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    }
  }
  try {
    return fn();
  } finally {
    rmdirSync(lock);
  }
}

/**
 * Mark a code as used. Atomic (O_EXCL): of two concurrent uses of the same
 * code, exactly one wins. Returns false when the code was used before.
 * @param {HelperConfig} cfg
 * @param {string} code
 * @param {number} [nowMs]
 */
export function consumeCode(cfg, code, nowMs = Date.now()) {
  const dir = path.join(cfg.stateDir, "used-codes");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const f of readdirSync(dir)) {
    const p = path.join(dir, f);
    try {
      if (nowMs - statSync(p).mtimeMs > USED_CODE_RETENTION_MS) unlinkSync(p);
    } catch {
      /* removed by a concurrent run */
    }
  }
  const marker = path.join(dir, createHash("sha256").update(code).digest("hex"));
  try {
    closeSync(openSync(marker, "wx", 0o600));
    return true;
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === "EEXIST") return false;
    throw err;
  }
}

/**
 * @param {HelperConfig} cfg
 * @param {number} nowMs
 * @returns {number[]}
 */
function recentFailures(cfg, nowMs) {
  const file = path.join(cfg.stateDir, "failures.json");
  try {
    const list = JSON.parse(readFileSync(file, "utf8"));
    if (!Array.isArray(list)) return [];
    return list.filter((t) => typeof t === "number" && nowMs - t < cfg.failureWindowSeconds * 1000);
  } catch {
    return [];
  }
}

/** @param {HelperConfig} cfg @param {number[]} list */
function saveFailures(cfg, list) {
  const file = path.join(cfg.stateDir, "failures.json");
  writeFileSync(file + ".tmp", JSON.stringify(list), { mode: 0o600 });
  renameSync(file + ".tmp", file);
}

// ─── Approve flow ────────────────────────────────────────────────────────────

/**
 * @typedef {object} ApproveResult
 * @property {boolean} granted
 * @property {string} name
 * @property {string} [expiresAt]
 * @property {number} [expiresInSeconds]
 * @property {string} [error]
 */

/**
 * @typedef {object} ApproveDeps
 * @property {(code: string) => boolean} validateCode
 * @property {() => import("node:crypto").KeyObject} loadPrivateKey
 * @property {() => number} [now]
 */

/** @param {HelperConfig} cfg @returns {ApproveDeps} */
export function defaultDeps(cfg) {
  return {
    validateCode: (code) => {
      assertTrustedPath(cfg.totpValidator);
      try {
        execFileSync(cfg.totpValidator, [code], {
          timeout: 5000,
          stdio: "ignore",
          env: { PATH: "/usr/bin:/bin" },
        });
        return true;
      } catch {
        return false;
      }
    },
    loadPrivateKey: () => createPrivateKey(readTrustedFile(cfg.privateKeyPath, { privateFile: true })),
  };
}

/**
 * Validate a TOTP code and write a signed grant. Order matters:
 * lockout check, code validation, replay check, then write and audit.
 *
 * @param {HelperConfig} cfg
 * @param {ApproveDeps} deps
 * @param {{ name: string, code: string, requestedTtl: number, kind: "grant" | "elevate" }} req
 * @returns {ApproveResult}
 */
export function approve(cfg, deps, req) {
  const nowMs = deps.now?.() ?? Date.now();
  const { name, code, kind } = req;
  /** @param {string} result @param {Record<string, unknown>} [extra] */
  const log = (result, extra = {}) => audit(cfg, { event: kind, name, result, source: "helper", ...extra });
  /** @param {string} error @param {string} result */
  const deny = (error, result) => {
    log(result);
    return { granted: false, name, error };
  };

  if (!NAME_RE.test(name)) return { granted: false, name, error: "invalid name" };
  if (kind === "grant" && name === "elevate") {
    return deny("use the elevate command for the elevate grant", "refused");
  }
  if (!CODE_RE.test(code)) return deny("TOTP code must be 6 digits", "bad_format");

  // Lockout: an agent that can call this in a loop must not brute-force codes.
  const locked = withLock(cfg, () => recentFailures(cfg, nowMs).length >= cfg.maxFailures);
  if (locked) return deny("too many failed codes; try again later", "locked_out");

  if (!deps.validateCode(code)) {
    withLock(cfg, () => saveFailures(cfg, [...recentFailures(cfg, nowMs), nowMs]));
    return deny("invalid TOTP code", "invalid_code");
  }
  if (!consumeCode(cfg, code, nowMs)) return deny("TOTP code already used", "replay");

  // The caller's TTL is only a request. This process decides.
  const ttl =
    kind === "elevate"
      ? cfg.elevateTtlSeconds
      : Math.max(1, Math.min(Math.floor(req.requestedTtl) || cfg.maxTtlSeconds, cfg.maxTtlSeconds));

  const grant = signGrant(name, ttl, deps.loadPrivateKey(), nowMs);
  const file = path.join(cfg.grantsDir, `${name}.grant`);
  const tmp = `${file}.${grant.nonce}.tmp`;
  writeFileSync(tmp, JSON.stringify(grant) + "\n", { mode: 0o644 });
  renameSync(tmp, file);

  const expiresAt = new Date(grant.exp * 1000).toISOString();
  log("granted", { ttlSeconds: ttl, requestedTtl: req.requestedTtl, expiresAt });
  return { granted: true, name, expiresAt, expiresInSeconds: ttl };
}

// ─── CLI ─────────────────────────────────────────────────────────────────────

/** @param {HelperConfig} cfg @param {boolean} force */
export function initKeys(cfg, force) {
  mkdirSync(path.dirname(cfg.privateKeyPath), { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  try {
    // "wx" fails if the key exists, without a separate exists check to race.
    writeFileSync(cfg.privateKeyPath, privateKey.export({ type: "pkcs8", format: "pem" }), {
      mode: 0o600,
      flag: force ? "w" : "wx",
    });
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === "EEXIST") {
      throw new Error(`${cfg.privateKeyPath} exists; pass --force to replace it (revokes all grants)`);
    }
    throw err;
  }
  writeFileSync(cfg.publicKeyPath, publicKey.export({ type: "spki", format: "pem" }), { mode: 0o644 });
}

/** @returns {string} */
function readStdinCode() {
  try {
    return readFileSync(0, "utf8").trim();
  } catch {
    return "";
  }
}

/**
 * @param {string[]} argv
 * @returns {number} exit code
 */
export function main(argv) {
  /** @param {unknown} obj */
  const out = (obj) => process.stdout.write(JSON.stringify(obj) + "\n");
  let cfg;
  try {
    /** @type {Record<string, unknown>} */
    let raw = {};
    try {
      raw = JSON.parse(readTrustedFile(CONFIG_PATH).toString("utf8"));
    } catch (err) {
      if (/** @type {NodeJS.ErrnoException} */ (err).code !== "ENOENT") throw err;
    }
    cfg = resolveHelperConfig(raw);
    mkdirSync(cfg.stateDir, { recursive: true, mode: 0o700 });
    assertTrustedPath(cfg.stateDir);
  } catch (err) {
    out({ error: `configuration: ${/** @type {Error} */ (err).message}` });
    return 2;
  }

  const [cmd, a1, a2] = argv;
  try {
    switch (cmd) {
      case "init":
        initKeys(cfg, a1 === "--force");
        audit(cfg, { event: "init", result: "ok", source: "helper" });
        out({ ok: true, publicKeyPath: cfg.publicKeyPath });
        return 0;
      case "grant":
      case "elevate": {
        const name = cmd === "elevate" ? "elevate" : a1 ?? "";
        const requestedTtl = cmd === "elevate" ? 0 : Number(a2 ?? 0);
        const r = approve(cfg, defaultDeps(cfg), { name, code: readStdinCode(), requestedTtl, kind: cmd });
        out(r);
        return r.granted ? 0 : 1;
      }
      case "verify": {
        const name = a1 ?? "";
        if (!NAME_RE.test(name)) return 2;
        let content;
        try {
          content = readFileSync(path.join(cfg.grantsDir, `${name}.grant`), "utf8");
        } catch {
          out({ valid: false, reason: "no grant" });
          return 1;
        }
        const pub = createPublicKey(readTrustedFile(cfg.publicKeyPath));
        const r = verifyGrant(content, name, pub);
        out(r);
        return r.valid ? 0 : 1;
      }
      case "record": {
        // Unauthenticated: anything running as openclaw can call this. It can
        // add lines but never remove or rewrite them.
        if (!a1 || !RECORD_EVENTS.has(a1) || !NAME_RE.test(a2 ?? "")) return 2;
        audit(cfg, { event: a1, name: a2, result: "reported", source: "plugin" });
        return 0;
      }
      case "audit-verify": {
        const r = auditVerify(cfg.auditLogPath);
        out(r);
        return r.ok ? 0 : 1;
      }
      default:
        out({ error: "usage: secrets-approve init|grant <name> <ttl>|elevate|verify <name>|record <event> <name>|audit-verify" });
        return 2;
    }
  } catch (err) {
    out({ error: /** @type {Error} */ (err).message });
    return 2;
  }
}

/** True when this file is the program being run, not a module imported by the plugin. */
function isMain() {
  try {
    return !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  process.exitCode = main(process.argv.slice(2));
}
