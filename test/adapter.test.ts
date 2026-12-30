import { describe, expect, it } from "vitest";

import { createHttpJsonAdapter, HttpAdapterError, redactSecret } from "../src/adapter.js";
import type { KeyConfiguration } from "../src/crypto.js";
import { MemoryVaultStorage } from "../src/storage.js";
import { VaultBroker } from "../src/vault-broker.js";

const secret = ["synthetic", "adapter", "secret", "value"].join("_");
const kek = Buffer.alloc(32, 0x77).toString("base64");
const env: KeyConfiguration = {
  VAULT_ACTIVE_KEK: "v1",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kek }),
};
const owner = "f".repeat(64);

describe("createHttpJsonAdapter", () => {
  it("rejects non-HTTPS base URLs, embedded credentials, queries, and fragments", () => {
    const badUrls = [
      "http://api.example.com",
      ["https://", "user", ":", "pass", "@api.example.com"].join(""),
      "https://api.example.com?token=1",
      "https://api.example.com#frag",
      "not-a-url",
    ];
    for (const baseUrl of badUrls) {
      expect(() => createHttpJsonAdapter({ id: "example-api", baseUrl })).toThrow(HttpAdapterError);
    }
  });

  it("rejects protocol-relative and origin-escaping request paths", async () => {
    const adapter = createHttpJsonAdapter({
      id: "example-api",
      baseUrl: "https://api.example.com/v1",
      transport: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    });

    for (const path of ["//evil.example/steal", "https://evil.example/steal"]) {
      await expect(adapter.execute({ path }, secret, {})).rejects.toMatchObject({
        code: "invalid_request",
      });
    }
  });

  it("injects credential late and ignores caller-supplied auth header overrides", async () => {
    let observedAuth = "";
    const adapter = createHttpJsonAdapter<{ ok: boolean }>({
      id: "example-api",
      baseUrl: "https://api.example.com/v1",
      authHeader: "X-Api-Key",
      transport: async (_url, init) => {
        observedAuth = new Headers(init?.headers).get("x-api-key") ?? "";
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    const result = await adapter.execute(
      { path: "/lookup", headers: { "x-api-key": "spoofed-header" } },
      secret,
      {},
    );
    expect(result.data.ok).toBe(true);
    expect(observedAuth).toBe(secret);
  });

  it("enforces request timeout", async () => {
    const adapter = createHttpJsonAdapter({
      id: "example-api",
      baseUrl: "https://api.example.com",
      timeoutMs: 25,
      transport: async (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new Error("aborted"));
          });
        }),
    });

    await expect(adapter.execute({ path: "/slow" }, secret, {})).rejects.toMatchObject({
      code: "timeout",
    });
  });

  it("never leaks credentials in adapter or broker errors", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env, integrationId: "example-api", ownerId: owner });
    await broker.saveCredential(secret);

    const leakyAdapter = createHttpJsonAdapter({
      id: "example-api",
      baseUrl: "https://api.example.com",
      transport: async () => {
        throw new Error(`network failure while sending ${secret}`);
      },
    });

    await expect(broker.executeWithCredential(leakyAdapter, { path: "/fail" })).rejects.toSatisfy(
      (err: unknown) =>
        err instanceof Error && !err.message.includes(secret) && err.message.includes("[REDACTED]"),
    );

    expect(redactSecret(`token=${secret}`, secret)).toBe("token=[REDACTED]");
  });

  it("redacts credentials from error.stack and sanitizes or drops error.cause", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env, integrationId: "example-api", ownerId: owner });
    await broker.saveCredential(secret);

    const causeAdapter = {
      id: "example-api",
      async execute() {
        const err = new Error("upstream failed", {
          cause: new Error(`bearer ${secret}`),
        });
        err.stack = `Error: upstream failed\n    at leaky (${secret}:1:1)`;
        throw err;
      },
    };

    await expect(broker.executeWithCredential(causeAdapter, { path: "/fail" })).rejects.toSatisfy(
      (err: unknown) => {
        if (!(err instanceof Error)) return false;
        const causeMsg = err.cause instanceof Error ? err.cause.message : "";
        return (
          !err.message.includes(secret) &&
          !(err.stack ?? "").includes(secret) &&
          (err.stack ?? "").includes("[REDACTED]") &&
          !causeMsg.includes(secret) &&
          causeMsg.includes("[REDACTED]")
        );
      },
    );

    const objectCauseAdapter = {
      id: "example-api",
      async execute() {
        throw new Error("upstream failed", { cause: { token: secret } });
      },
    };

    await expect(
      broker.executeWithCredential(objectCauseAdapter, { path: "/fail" }),
    ).rejects.toSatisfy((err: unknown) => err instanceof Error && err.cause === undefined);
  });
});
