import { describe, expect, it } from "vitest";

import {
  credentialCacheHmacKey,
  decryptCredential,
  encryptCredential,
  type KeyConfiguration,
  rewrapCredential,
  unauthenticatedCacheHmacKey,
} from "../src/crypto.js";

function syntheticKek(byte: number): string {
  return Buffer.alloc(32, byte).toString("base64");
}

function makeEnv(active: string, keys: Record<string, string>): KeyConfiguration {
  return {
    VAULT_ACTIVE_KEK: active,
    VAULT_KEK_KEYS: JSON.stringify(keys),
  };
}

const ownerA = "a".repeat(64);
const ownerB = "b".repeat(64);
const secret = ["synthetic", "byok", "credential", "value"].join("_");
const kek1 = syntheticKek(0x11);
const kek2 = syntheticKek(0x22);
const envDual = makeEnv("v1", { v1: kek1, v2: kek2 });

function flipBase64Byte(b64: string, index = 0): string {
  const bytes = Buffer.from(b64, "base64");
  bytes[index] = ((bytes[index] ?? 0) ^ 0xff) & 0xff;
  return bytes.toString("base64");
}

describe("envelope credential encryption", () => {
  it("roundtrips with independent DEKs and nonces and omits plaintext", async () => {
    const first = await encryptCredential("generic-api", ownerA, 1, secret, envDual);
    const second = await encryptCredential("generic-api", ownerA, 1, secret, envDual);
    expect(await decryptCredential("generic-api", ownerA, first, envDual)).toBe(secret);
    expect(first.ciphertext).not.toBe(second.ciphertext);
    expect(first.wrappedDek).not.toBe(second.wrappedDek);
    expect(first.nonce).not.toBe(second.nonce);
    expect(first.wrapNonce).not.toBe(second.wrapNonce);
    expect(JSON.stringify(first)).not.toContain(secret);
  });

  it("rejects cross-owner, cross-integration, and version AAD transplants", async () => {
    const envelope = await encryptCredential("service-a", ownerA, 1, secret, envDual);
    await expect(decryptCredential("service-a", ownerB, envelope, envDual)).rejects.toThrow();
    await expect(decryptCredential("service-b", ownerA, envelope, envDual)).rejects.toThrow();
    await expect(
      decryptCredential("service-a", ownerA, { ...envelope, version: 2 }, envDual),
    ).rejects.toThrow();
    await expect(
      decryptCredential("service-a", ownerA, { ...envelope, kekId: "v2" }, envDual),
    ).rejects.toThrow();
  });

  it("rejects tampered nonce, wrapNonce, ciphertext, and wrappedDek", async () => {
    const envelope = await encryptCredential("service-a", ownerA, 1, secret, envDual);
    await expect(
      decryptCredential(
        "service-a",
        ownerA,
        { ...envelope, nonce: flipBase64Byte(envelope.nonce) },
        envDual,
      ),
    ).rejects.toThrow();
    await expect(
      decryptCredential(
        "service-a",
        ownerA,
        { ...envelope, wrapNonce: flipBase64Byte(envelope.wrapNonce) },
        envDual,
      ),
    ).rejects.toThrow();
    await expect(
      decryptCredential(
        "service-a",
        ownerA,
        { ...envelope, ciphertext: flipBase64Byte(envelope.ciphertext) },
        envDual,
      ),
    ).rejects.toThrow();
    await expect(
      decryptCredential(
        "service-a",
        ownerA,
        { ...envelope, wrappedDek: flipBase64Byte(envelope.wrappedDek) },
        envDual,
      ),
    ).rejects.toThrow();
  });

  it("fails closed on missing, unknown, oversized, or malformed KEK configurations", async () => {
    const tooManyKeys: Record<string, string> = {};
    for (let i = 0; i < 9; i++) {
      tooManyKeys[`k${i}`] = syntheticKek(i + 1);
    }
    const invalidConfigs: KeyConfiguration[] = [
      { VAULT_ACTIVE_KEK: "v1" },
      { VAULT_ACTIVE_KEK: "v1", VAULT_KEK_KEYS: "{" },
      { VAULT_ACTIVE_KEK: "v1", VAULT_KEK_KEYS: "{}" },
      { VAULT_ACTIVE_KEK: "v1", VAULT_KEK_KEYS: "[]" },
      { VAULT_ACTIVE_KEK: "v1", VAULT_KEK_KEYS: JSON.stringify({ v1: Buffer.alloc(16, 1).toString("base64") }) },
      { VAULT_ACTIVE_KEK: "missing", VAULT_KEK_KEYS: JSON.stringify({ v1: kek1 }) },
      { VAULT_ACTIVE_KEK: "k0", VAULT_KEK_KEYS: JSON.stringify(tooManyKeys) },
      { VAULT_ACTIVE_KEK: "toString", VAULT_KEK_KEYS: JSON.stringify({ v1: kek1 }) },
      { VAULT_ACTIVE_KEK: "__proto__", VAULT_KEK_KEYS: JSON.stringify({ v1: kek1 }) },
    ];
    for (const cfg of invalidConfigs) {
      await expect(encryptCredential("service-a", ownerA, 1, secret, cfg)).rejects.toThrow(
        "key_unavailable",
      );
    }
  });

  it("rejects unknown kekId during decryption", async () => {
    const envelope = await encryptCredential("service-a", ownerA, 1, secret, envDual);
    await expect(
      decryptCredential("service-a", ownerA, { ...envelope, kekId: "unknown" }, envDual),
    ).rejects.toThrow("key_unavailable");
  });

  it("rejects invalid owner IDs, integration IDs, versions, and credentials", async () => {
    for (const badIntegration of ["", "Upper", "-leading", "a".repeat(33), "has space", "a/b"]) {
      await expect(
        encryptCredential(badIntegration, ownerA, 1, secret, envDual),
      ).rejects.toThrow("invalid_context");
    }
    for (const badOwner of ["", "short", "G".repeat(64), "a".repeat(63), "A".repeat(64)]) {
      await expect(
        encryptCredential("service-a", badOwner, 1, secret, envDual),
      ).rejects.toThrow("invalid_context");
    }
    for (const badVersion of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(
        encryptCredential("service-a", ownerA, badVersion, secret, envDual),
      ).rejects.toThrow("invalid_context");
    }
    for (const badSecret of ["", "short", "has space in value!", "line1\nline2-padding", "x".repeat(513)]) {
      await expect(
        encryptCredential("service-a", ownerA, 1, badSecret, envDual),
      ).rejects.toThrow("invalid_credential");
    }
  });

  it("rewraps onto the active KEK without changing version or ciphertext", async () => {
    const original = await encryptCredential("service-a", ownerA, 3, secret, envDual);
    const envV2 = makeEnv("v2", { v1: kek1, v2: kek2 });
    const rewrapped = await rewrapCredential("service-a", ownerA, original, envV2);

    expect(rewrapped.version).toBe(original.version);
    expect(rewrapped.ciphertext).toBe(original.ciphertext);
    expect(rewrapped.nonce).toBe(original.nonce);
    expect(rewrapped.kekId).toBe("v2");

    const v2Only = makeEnv("v2", { v2: kek2 });
    expect(await decryptCredential("service-a", ownerA, rewrapped, v2Only)).toBe(secret);
    await expect(decryptCredential("service-a", ownerA, original, v2Only)).rejects.toThrow(
      "key_unavailable",
    );
  });

  it("derives non-extractable, owner-scoped HMAC keys for blinded cache entries", async () => {
    const credA = await encryptCredential("service-a", ownerA, 1, secret, envDual);
    const credB = await encryptCredential("service-a", ownerB, 1, secret, envDual);
    const keyA = await credentialCacheHmacKey("service-a", ownerA, credA, envDual);
    const keyB = await credentialCacheHmacKey("service-a", ownerB, credB, envDual);
    expect(keyA.extractable).toBe(false);
    expect(keyB.extractable).toBe(false);

    const payload = new TextEncoder().encode("203.0.113.10");
    const sigA = Buffer.from(await crypto.subtle.sign("HMAC", keyA, payload)).toString("hex");
    const sigB = Buffer.from(await crypto.subtle.sign("HMAC", keyB, payload)).toString("hex");
    expect(sigA).not.toBe(sigB);

    const unauthKey = await unauthenticatedCacheHmacKey("service-a", ownerA);
    expect(unauthKey.extractable).toBe(false);
    const sigUnauth = Buffer.from(await crypto.subtle.sign("HMAC", unauthKey, payload)).toString("hex");
    expect(sigUnauth).not.toBe(sigA);
  });

  it("rejects malformed wrapNonce or truncated wrappedDek in credentialCacheHmacKey", async () => {
    const cred = await encryptCredential("service-a", ownerA, 1, secret, envDual);
    await expect(
      credentialCacheHmacKey(
        "service-a",
        ownerA,
        { ...cred, wrapNonce: Buffer.alloc(8, 1).toString("base64") },
        envDual,
      ),
    ).rejects.toThrow("invalid_credential");

    await expect(
      credentialCacheHmacKey(
        "service-a",
        ownerA,
        { ...cred, wrappedDek: Buffer.alloc(8, 1).toString("base64") },
        envDual,
      ),
    ).rejects.toThrow("invalid_credential");
  });
});
