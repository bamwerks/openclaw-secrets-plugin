import type { PluginConfig } from "./types.js";

export const DEFAULT_CONFIG: PluginConfig = {
  registryPath:
    "/opt/openclaw/.openclaw/workspace/scripts/secrets.registry",
  grantsDir: "/opt/openclaw/.openclaw/grants",
  brokerBin: "/usr/local/libexec/openclaw/secrets-broker",
  brokerUser: "",
  secretsBin: "/opt/openclaw/.openclaw/workspace/scripts/secrets",
  approveBin: "/usr/local/libexec/openclaw/secrets-approve.mjs",
  grantPublicKeyPath: "/usr/local/etc/openclaw/grant-signing.pub",
  grantTtlSlackMs: 5000,
  grantDefaultTtlSeconds: 300,
  grantMaxTtlSeconds: 3600,
  allowedCommands: [],
};

/** Hard ceiling shared with the helper: no grant outlives a day. */
export const HARD_MAX_TTL_SECONDS = 86400;

export function resolveConfig(
  pluginConfig?: Record<string, unknown>
): PluginConfig {
  if (!pluginConfig) return DEFAULT_CONFIG;
  const str = (k: keyof PluginConfig): string => {
    const v = pluginConfig[k];
    return typeof v === "string" ? v : (DEFAULT_CONFIG[k] as string);
  };
  const posInt = (k: keyof PluginConfig): number => {
    const v = pluginConfig[k];
    return typeof v === "number" && Number.isInteger(v) && v > 0 ? v : (DEFAULT_CONFIG[k] as number);
  };
  const slack = pluginConfig["grantTtlSlackMs"];
  const grantMaxTtlSeconds = Math.min(posInt("grantMaxTtlSeconds"), HARD_MAX_TTL_SECONDS);
  return {
    registryPath: str("registryPath"),
    grantsDir: str("grantsDir"),
    brokerBin: str("brokerBin"),
    brokerUser: str("brokerUser"),
    secretsBin: str("secretsBin"),
    approveBin: str("approveBin"),
    grantPublicKeyPath: str("grantPublicKeyPath"),
    grantTtlSlackMs:
      typeof slack === "number" && slack >= 0 && slack <= 60000 ? slack : DEFAULT_CONFIG.grantTtlSlackMs,
    grantDefaultTtlSeconds: Math.min(posInt("grantDefaultTtlSeconds"), grantMaxTtlSeconds),
    grantMaxTtlSeconds,
    allowedCommands: Array.isArray(pluginConfig["allowedCommands"])
      ? (pluginConfig["allowedCommands"] as unknown[]).filter(
          (c): c is string => typeof c === "string"
        )
      : DEFAULT_CONFIG.allowedCommands,
  };
}
