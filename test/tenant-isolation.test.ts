import { describe, expect, it } from "vitest";

import { ByokVaultDurableObject, brokerNamespaceKey } from "../src/cloudflare.js";
import { readConnection } from "../src/connection-state.js";
import { encryptCredential, type KeyConfiguration } from "../src/crypto.js";
import { MemoryVaultStorage } from "../src/storage.js";
import { VaultBroker } from "../src/vault-broker.js";

const kek = Buffer.alloc(32, 0x66).toString("base64");
const env: KeyConfiguration = {
  VAULT_ACTIVE_KEK: "v1",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kek }),
};

const teamOwner = "d".repeat(64);
const personalOwner = "e".repeat(64);
const integrationId = "example-api";
const teamSecret = ["synthetic", "team", "secret", "value"].join("_");
const personalSecret = ["synthetic", "personal", "secret", "value"].join("_");

describe("multi-tenant owner isolation", () => {
  it("isolates storage, credentials, cache, and retirement between team and personal owners", async () => {
    const teamStorage = new MemoryVaultStorage();
    const personalStorage = new MemoryVaultStorage();

    const teamBroker = new VaultBroker({
      storage: teamStorage,
      env,
      integrationId,
      ownerId: teamOwner,
    });
    const personalBroker = new VaultBroker({
      storage: personalStorage,
      env,
      integrationId,
      ownerId: personalOwner,
    });

    await teamBroker.saveCredential(teamSecret);
    await teamStorage.put("cache:203.0.113.10", { cached: true });

    expect((await personalBroker.getConnectionStatus()).connected).toBe(false);
    await personalBroker.saveCredential(personalSecret);
    await personalBroker.revokeCredential({ retire: true });

    expect((await personalBroker.getConnectionStatus()).retired).toBe(true);
    expect(await teamBroker.getConnectionStatus()).toMatchObject({
      connected: true,
      version: 1,
      retired: false,
    });
    expect(await teamStorage.get("cache:203.0.113.10")).toEqual({ cached: true });
  });

  it("rejects transplanted connection records owned by a different tenant", async () => {
    const storage = new MemoryVaultStorage();
    const cred = await encryptCredential(integrationId, teamOwner, 1, teamSecret, env);
    await storage.put("connection", {
      integrationId,
      ownerId: teamOwner,
      version: 1,
      credential: cred,
    });

    await expect(readConnection(storage, personalOwner, integrationId)).rejects.toThrow(
      "invalid_connection",
    );
    await expect(readConnection(storage, teamOwner, "other-api")).rejects.toThrow(
      "invalid_connection",
    );
  });

  it("enforces Durable Object ID binding in ByokVaultDurableObject", async () => {
    const makeId = (name: string) => ({
      equals(other: { toString(): string }) {
        return other.toString() === name;
      },
      toString() {
        return name;
      },
    });
    const namespace = {
      idFromName: (name: string) => makeId(name),
    };
    const storage = new MemoryVaultStorage();
    const doInstance = new ByokVaultDurableObject(
      { id: makeId(brokerNamespaceKey(integrationId, teamOwner)), storage },
      { ...env, BYOK_VAULT: namespace },
    );

    await expect(doInstance.getConnectionStatus(integrationId, personalOwner)).rejects.toThrow(
      "owner_id_mismatch",
    );
    const status = await doInstance.saveCredential(integrationId, teamOwner, teamSecret);
    expect(status).toMatchObject({ connected: true, version: 1, kekId: "v1" });
  });
});
