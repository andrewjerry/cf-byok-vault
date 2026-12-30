import { describe, expect, it } from "vitest";

import type { ConnectionRecord } from "../src/connection-state.js";
import { decryptCredential, encryptCredential, type KeyConfiguration } from "../src/crypto.js";
import { MemoryVaultStorage } from "../src/storage.js";
import { VaultBroker } from "../src/vault-broker.js";

function syntheticKek(byte: number): string {
  return Buffer.alloc(32, byte).toString("base64");
}

const kek1 = syntheticKek(0x31);
const kek2 = syntheticKek(0x32);
const kekRetired = syntheticKek(0x39);

const envV1: KeyConfiguration = {
  VAULT_ACTIVE_KEK: "v1",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kek1 }),
};
const envV1V2: KeyConfiguration = {
  VAULT_ACTIVE_KEK: "v2",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kek1, v2: kek2 }),
};
const envV2Only: KeyConfiguration = {
  VAULT_ACTIVE_KEK: "v2",
  VAULT_KEK_KEYS: JSON.stringify({ v2: kek2 }),
};

const owner = "1".repeat(64);
const integrationId = "demo-service";
const secret = ["synthetic", "rotation", "secret", "value"].join("_");

describe("KEK rotation lifecycle", () => {
  it("rotates stored credential to v2, remains idempotent, and decrypts after retiring v1", async () => {
    const storage = new MemoryVaultStorage();
    const brokerV1 = new VaultBroker({ storage, env: envV1, integrationId, ownerId: owner });
    await brokerV1.saveCredential(secret);

    const brokerV1V2 = new VaultBroker({ storage, env: envV1V2, integrationId, ownerId: owner });
    const firstRotate = await brokerV1V2.rotateCredential();
    expect(firstRotate).toMatchObject({ connected: true, version: 1, kekId: "v2" });

    const secondRotate = await brokerV1V2.rotateCredential();
    expect(secondRotate).toMatchObject({ connected: true, version: 1, kekId: "v2" });

    const record = await storage.get<ConnectionRecord>("connection");
    expect(record?.credential).not.toBeNull();
    expect(
      await decryptCredential(integrationId, owner, record!.credential!, envV2Only),
    ).toBe(secret);
  });

  it("returns disconnected status when rotating an empty slot", async () => {
    const storage = new MemoryVaultStorage();
    const broker = new VaultBroker({ storage, env: envV1V2, integrationId, ownerId: owner });
    const status = await broker.rotateCredential();
    expect(status).toEqual({
      integrationId,
      ownerId: owner,
      connected: false,
      version: 0,
      kekId: null,
      retired: false,
    });
  });

  it("preserves revocation when rotateCredential and revokeCredential overlap", async () => {
    const storage = new MemoryVaultStorage();
    const brokerV1 = new VaultBroker({ storage, env: envV1, integrationId, ownerId: owner });
    await brokerV1.saveCredential(secret);

    const brokerV1V2 = new VaultBroker({ storage, env: envV1V2, integrationId, ownerId: owner });
    await Promise.all([brokerV1V2.rotateCredential(), brokerV1V2.revokeCredential()]);

    const record = await storage.get<ConnectionRecord>("connection");
    expect(record?.credential).toBeNull();
    expect(record?.version).toBe(2);
  });

  it("fails closed and leaves existing ciphertext untouched when old KEK is unavailable", async () => {
    const storage = new MemoryVaultStorage();
    const missingEnv: KeyConfiguration = {
      VAULT_ACTIVE_KEK: "retained",
      VAULT_KEK_KEYS: JSON.stringify({ retained: kekRetired }),
    };
    const original = await encryptCredential(integrationId, owner, 2, secret, missingEnv);
    await storage.put<ConnectionRecord>("connection", {
      integrationId,
      ownerId: owner,
      version: 2,
      credential: original,
    });

    const brokerV2 = new VaultBroker({ storage, env: envV1V2, integrationId, ownerId: owner });
    await expect(brokerV2.rotateCredential()).rejects.toThrow("key_unavailable");

    const record = await storage.get<ConnectionRecord>("connection");
    expect(record?.credential).toEqual(original);
  });
});
