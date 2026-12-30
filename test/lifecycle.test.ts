import { describe, expect, it } from "vitest";

import { createHttpJsonAdapter, type IntegrationAdapter } from "../src/adapter.js";
import type { KeyConfiguration } from "../src/crypto.js";
import { OwnerControl } from "../src/owner-control.js";
import { MemoryVaultStorage } from "../src/storage.js";
import { VaultBroker } from "../src/vault-broker.js";

const kek = Buffer.alloc(32, 0x55).toString("base64");
const env: KeyConfiguration = {
  VAULT_ACTIVE_KEK: "v1",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kek }),
};

const owner = "c".repeat(64);
const integrationId = "example-api";
const secret = ["synthetic", "lifecycle", "secret", "token"].join("_");

describe("VaultBroker lifecycle and cache purging", () => {
  it("saves, executes, replaces, revokes, and blocks calls after revocation", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env, integrationId, ownerId: owner });

    expect(await broker.getConnectionStatus()).toMatchObject({
      connected: false,
      version: 0,
      kekId: null,
      retired: false,
    });

    const saved = await broker.saveCredential(secret);
    expect(saved).toMatchObject({ connected: true, version: 1, kekId: "v1", retired: false });

    const adapter = createHttpJsonAdapter<{ seenAuth: string }>({
      id: integrationId,
      baseUrl: "https://api.example.com",
      transport: async (_url, init) => {
        const auth = new Headers(init?.headers).get("authorization") ?? "";
        return new Response(JSON.stringify({ seenAuth: auth }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    const first = await broker.executeWithCredential(adapter, { path: "/check" });
    expect(first.data.seenAuth).toBe(`Bearer ${secret}`);

    const replacedSecret = ["synthetic", "replacement", "secret", "token"].join("_");
    const replaced = await broker.rotateCredential({ newSecret: replacedSecret });
    expect(replaced).toMatchObject({ connected: true, version: 2, kekId: "v1" });

    const second = await broker.executeWithCredential(adapter, { path: "/check" });
    expect(second.data.seenAuth).toBe(`Bearer ${replacedSecret}`);

    const revoked = await broker.revokeCredential({ expectedVersion: 2 });
    expect(revoked).toMatchObject({ connected: false, version: 3, kekId: null, retired: false });

    await expect(broker.executeWithCredential(adapter, { path: "/check" })).rejects.toThrow(
      "not_connected",
    );
  });

  it("purges all cache:* entries across 128-key bulk delete chunks on revocation", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env, integrationId, ownerId: owner });
    await broker.saveCredential(secret);

    for (let i = 0; i < 150; i++) {
      await storage.put(`cache:entry:${String(i).padStart(3, "0")}`, { ok: true });
    }
    await storage.put("cache-clean-cursor", "cache:entry:050");
    await storage.put("unrelated-key", "keep");

    await broker.revokeCredential();

    const remainingCache = await storage.list({ prefix: "cache:" });
    expect(remainingCache.size).toBe(0);
    expect(await storage.get("cache-clean-cursor")).toBeUndefined();
    expect(await storage.get("unrelated-key")).toBe("keep");
  });

  it("blocks reconnection permanently after retire: true", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env, integrationId, ownerId: owner });
    await broker.saveCredential(secret);
    const retired = await broker.revokeCredential({ retire: true });
    expect(retired.retired).toBe(true);
    await expect(broker.saveCredential(secret)).rejects.toThrow("owner_retired");
    await expect(broker.rotateCredential()).rejects.toThrow("owner_retired");
  });

  it("enforces optimistic version checks and rejects mismatched adapter IDs", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env, integrationId, ownerId: owner });
    await broker.saveCredential(secret);
    await expect(broker.saveCredential(secret, { expectedVersion: 0 })).rejects.toThrow(
      "version_conflict",
    );
    await expect(broker.revokeCredential({ expectedVersion: 99 })).rejects.toThrow(
      "version_conflict",
    );

    const wrongAdapter: IntegrationAdapter<unknown, unknown> = {
      id: "other-service",
      async execute() {
        return { ok: true };
      },
    };
    await expect(broker.executeWithCredential(wrongAdapter, {})).rejects.toThrow(
      "integration_mismatch",
    );
  });

  it("enforces sliding-window quotas and circuit breaker via OwnerControl", async () => {
    let clock = 1_700_000_000_000;
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({
      storage,
      env,
      integrationId,
      ownerId: owner,
      now: () => clock,
      controlPolicy: { maxDailyChecks: 5, circuitFailures: 2, circuitPauseMs: 60_000 },
    });
    await broker.saveCredential(secret);

    const control = new OwnerControl(storage, () => clock, {
      maxDailyChecks: 5,
      circuitFailures: 2,
      circuitPauseMs: 60_000,
    });

    const r1 = await control.reserve(owner, 1, 5);
    expect("reservation" in r1).toBe(true);
    if ("reservation" in r1) {
      await control.finish(owner, r1.reservation, { state: "unavailable", attempted: true });
    }
    const r2 = await control.reserve(owner, 1, 5);
    expect("reservation" in r2).toBe(true);
    if ("reservation" in r2) {
      await control.finish(owner, r2.reservation, { state: "timeout", attempted: true });
    }

    const r3 = await control.reserve(owner, 1, 5);
    expect(r3).toEqual({ state: "circuit_open" });
    expect(await control.connectionHealth(1, 5)).toBe("unavailable");

    // Advancing past pause opens a single half-open probe that closes the circuit on success.
    clock += 61_000;
    const probe = await control.reserve(owner, 1, 5);
    expect("reservation" in probe).toBe(true);
    if ("reservation" in probe) {
      await control.finish(owner, probe.reservation, { state: "available", attempted: true });
    }
    expect(await control.connectionHealth(1, 5)).toBe("ready");
  });
});
