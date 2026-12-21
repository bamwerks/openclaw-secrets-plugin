import { describe, it, expect, vi } from "vitest";
import type {
  AnyAgentTool,
  OpenClawPluginApi,
  OpenClawPluginToolContext,
} from "openclaw/plugin-sdk/plugin-entry";
import plugin from "../src/index.js";

type Registered = AnyAgentTool | ((ctx: OpenClawPluginToolContext) => AnyAgentTool | null);

function registerAll(): Registered[] {
  const registered: Registered[] = [];
  const api = {
    pluginConfig: { brokerUser: "broker" },
    registerTool: vi.fn((tool: Registered) => {
      registered.push(tool);
    }),
    logger: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
  } as unknown as OpenClawPluginApi;
  plugin.register?.(api);
  return registered;
}

function toolsFor(ctx: Partial<OpenClawPluginToolContext>): string[] {
  return registerAll()
    .map((t) => (typeof t === "function" ? t(ctx as OpenClawPluginToolContext) : t))
    .filter((t): t is AnyAgentTool => t != null)
    .map((t) => t.name)
    .sort();
}

describe("plugin registration owner gating", () => {
  it("gives the owner all six tools", () => {
    expect(toolsFor({ senderIsOwner: true })).toEqual([
      "secrets_elevate",
      "secrets_get",
      "secrets_grant",
      "secrets_invoke",
      "secrets_list",
      "secrets_status",
    ]);
  });

  it("gives a non-owner only the metadata tools", () => {
    expect(toolsFor({ senderIsOwner: false })).toEqual(["secrets_list", "secrets_status"]);
  });

  it("treats an unknown owner status as non-owner", () => {
    expect(toolsFor({})).toEqual(["secrets_list", "secrets_status"]);
  });
});
