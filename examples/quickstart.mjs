import {
  createHttpJsonAdapter,
  decryptCredential,
  encryptCredential,
  MemoryVaultStorage,
  VaultBroker,
} from "../dist/index.js";

// Build synthetic 32-byte KEKs dynamically so no static key material is checked in.
function syntheticKek(fillByte) {
  return Buffer.alloc(32, fillByte).toString("base64");
}

const kekV1 = syntheticKek(0x41);
const kekV2 = syntheticKek(0x42);

const ownerA = "a".repeat(64);
const ownerB = "b".repeat(64);
const integrationId = "example-api";
const tenantSecret = ["demo", "tenant", "credential", "placeholder"].join("_");

const initialEnv = {
  VAULT_ACTIVE_KEK: "v1",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kekV1, v2: kekV2 }),
};

const storage = new MemoryVaultStorage();
const brokerV1 = new VaultBroker({ storage, env: initialEnv, integrationId, ownerId: ownerA });

// 1. Save tenant BYOK credential under KEK v1.
const saved = await brokerV1.saveCredential(tenantSecret);
console.log("1. saved:", JSON.stringify({ connected: saved.connected, version: saved.version, kekId: saved.kekId }));

// 2. Execute through a generic HTTPS-only adapter using a mocked transport.
const adapter = createHttpJsonAdapter({
  id: integrationId,
  baseUrl: "https://api.example.com/v1",
  transport: async (input, init) => {
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const receivedPrefix = auth.startsWith("Bearer ") ? "Bearer [REDACTED]" : "missing";
    return new Response(JSON.stringify({ ok: true, url: String(input), auth: receivedPrefix }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
});

const response = await brokerV1.executeWithCredential(adapter, { path: "/status" });
console.log("2. execute:", JSON.stringify(response.data));

// 3. Rotate KEK from v1 to v2 (rewraps DEK without changing version or ciphertext).
const rotatedEnv = {
  VAULT_ACTIVE_KEK: "v2",
  VAULT_KEK_KEYS: JSON.stringify({ v1: kekV1, v2: kekV2 }),
};
const brokerV2 = new VaultBroker({ storage, env: rotatedEnv, integrationId, ownerId: ownerA });
const rotated = await brokerV2.rotateCredential();
console.log("3. rotated:", JSON.stringify({ version: rotated.version, kekId: rotated.kekId }));

// 4. Verify cross-owner AAD transplant is rejected.
const encrypted = await encryptCredential(integrationId, ownerA, 1, tenantSecret, rotatedEnv);
let transplantRejected = false;
try {
  await decryptCredential(integrationId, ownerB, encrypted, rotatedEnv);
} catch {
  transplantRejected = true;
}
console.log("4. cross-owner AAD transplant rejected:", transplantRejected);

// 5. Revoke credential and confirm subsequent executions fail closed.
const revoked = await brokerV2.revokeCredential();
let executeAfterRevokeBlocked = false;
try {
  await brokerV2.executeWithCredential(adapter, { path: "/status" });
} catch {
  executeAfterRevokeBlocked = true;
}
console.log(
  "5. revoked:",
  JSON.stringify({ connected: revoked.connected, version: revoked.version, blocked: executeAfterRevokeBlocked }),
);
