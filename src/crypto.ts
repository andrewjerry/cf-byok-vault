export interface EncryptedCredential {
  readonly version: number;
  readonly kekId: string;
  readonly wrappedDek: string;
  readonly wrapNonce: string;
  readonly ciphertext: string;
  readonly nonce: string;
}

export interface KeyConfiguration {
  /** JSON object mapping key IDs (max 8) to base64-encoded 32-byte AES-256 keys. */
  readonly VAULT_KEK_KEYS?: string;
  /** Active KEK identifier used for new encryptions and rewraps. */
  readonly VAULT_ACTIVE_KEK: string;
}

export type AadStage = "credential" | "dek";

const encoder = new TextEncoder();
const fatalDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export const INTEGRATION_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,31}$/u;
export const OWNER_ID_PATTERN = /^[a-f0-9]{64}$/u;
export const KEK_ID_PATTERN = /^[a-zA-Z0-9_-]{1,32}$/u;
// Reject whitespace, control characters, and non-ASCII bytes while allowing common token alphabets.
const CREDENTIAL_PATTERN = /^[\x21-\x7e]{16,512}$/u;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/u;
const MAX_KEK_JSON_LENGTH = 4096;
const MAX_KEK_COUNT = 8;
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;

export function validIntegrationId(value: unknown): value is string {
  return typeof value === "string" && INTEGRATION_ID_PATTERN.test(value);
}

export function validOwnerId(value: unknown): value is string {
  return typeof value === "string" && OWNER_ID_PATTERN.test(value);
}

function assertIntegrationId(integrationId: string): void {
  if (!validIntegrationId(integrationId)) throw new Error("invalid_context");
}

function assertOwnerId(ownerId: string): void {
  if (!validOwnerId(ownerId)) throw new Error("invalid_context");
}

function assertVersion(version: number): void {
  if (!Number.isSafeInteger(version) || version < 1) throw new Error("invalid_context");
}

function assertEncryptedCredentialShape(value: unknown): asserts value is EncryptedCredential {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("invalid_credential");
  }
  const record = value as Record<string, unknown>;
  if (
    typeof record.version !== "number" ||
    !Number.isSafeInteger(record.version) ||
    record.version < 1 ||
    typeof record.kekId !== "string" ||
    !KEK_ID_PATTERN.test(record.kekId) ||
    typeof record.wrappedDek !== "string" ||
    typeof record.wrapNonce !== "string" ||
    typeof record.ciphertext !== "string" ||
    typeof record.nonce !== "string"
  ) {
    throw new Error("invalid_credential");
  }
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] as number);
  }
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  if (value.length === 0 || value.length % 4 !== 0 || !BASE64_PATTERN.test(value)) {
    throw new Error("invalid_encoding");
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    throw new Error("invalid_encoding");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Binds credential ciphertexts and wrapped DEKs to their exact ownership and lifecycle context.
 * The "credential" stage omits kekId so rewrapping a DEK onto a new KEK preserves the ciphertext.
 */
function buildAad(
  integrationId: string,
  ownerId: string,
  version: number,
  stage: AadStage,
  kekId?: string,
): Uint8Array<ArrayBuffer> {
  assertIntegrationId(integrationId);
  assertOwnerId(ownerId);
  assertVersion(version);
  return new Uint8Array(
    encoder.encode(JSON.stringify([integrationId, ownerId, version, stage, kekId ?? ""])),
  );
}

let cachedKekSource: string | undefined;
const cachedKeks = new Map<string, Promise<CryptoKey>>();

async function loadKek(env: KeyConfiguration, id: string): Promise<CryptoKey> {
  if (
    typeof id !== "string" ||
    !KEK_ID_PATTERN.test(id) ||
    !env.VAULT_KEK_KEYS ||
    env.VAULT_KEK_KEYS.length > MAX_KEK_JSON_LENGTH
  ) {
    throw new Error("key_unavailable");
  }
  if (cachedKekSource !== env.VAULT_KEK_KEYS) {
    cachedKekSource = env.VAULT_KEK_KEYS;
    cachedKeks.clear();
  }
  const existing = cachedKeks.get(id);
  if (existing) return existing;

  let parsed: unknown;
  try {
    parsed = JSON.parse(env.VAULT_KEK_KEYS);
  } catch {
    throw new Error("key_unavailable");
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    Object.keys(parsed).length > MAX_KEK_COUNT
  ) {
    throw new Error("key_unavailable");
  }
  // Use own property descriptor to prevent prototype-chain lookups (e.g. "__proto__", "toString").
  const value: unknown = Object.getOwnPropertyDescriptor(parsed, id)?.value;
  if (typeof value !== "string") throw new Error("key_unavailable");

  let material: Uint8Array<ArrayBuffer>;
  try {
    material = fromBase64(value);
  } catch {
    throw new Error("key_unavailable");
  }
  if (material.byteLength !== 32) throw new Error("key_unavailable");

  const imported = crypto.subtle
    .importKey("raw", material, "AES-GCM", false, ["encrypt", "decrypt", "wrapKey", "unwrapKey"])
    .catch((error: unknown) => {
      if (cachedKeks.get(id) === imported) cachedKeks.delete(id);
      throw error;
    });
  cachedKeks.set(id, imported);
  return imported;
}

export async function encryptCredential(
  integrationId: string,
  ownerId: string,
  version: number,
  value: string,
  env: KeyConfiguration,
): Promise<EncryptedCredential> {
  assertIntegrationId(integrationId);
  assertOwnerId(ownerId);
  assertVersion(version);
  if (typeof value !== "string" || !CREDENTIAL_PATTERN.test(value)) {
    throw new Error("invalid_credential");
  }
  const dek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
  const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_BYTES));
  const wrapNonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_BYTES));
  const master = await loadKek(env, env.VAULT_ACTIVE_KEK);
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: buildAad(integrationId, ownerId, version, "credential"),
    },
    dek,
    encoder.encode(value),
  );
  const wrappedDek = await crypto.subtle.wrapKey("raw", dek, master, {
    name: "AES-GCM",
    iv: wrapNonce,
    additionalData: buildAad(integrationId, ownerId, version, "dek", env.VAULT_ACTIVE_KEK),
  });
  return {
    version,
    kekId: env.VAULT_ACTIVE_KEK,
    wrappedDek: toBase64(new Uint8Array(wrappedDek)),
    wrapNonce: toBase64(wrapNonce),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
    nonce: toBase64(nonce),
  };
}

export async function decryptCredential(
  integrationId: string,
  ownerId: string,
  value: EncryptedCredential,
  env: KeyConfiguration,
): Promise<string> {
  assertIntegrationId(integrationId);
  assertOwnerId(ownerId);
  assertEncryptedCredentialShape(value);

  const wrapNonce = fromBase64(value.wrapNonce);
  const nonce = fromBase64(value.nonce);
  const wrappedDek = fromBase64(value.wrappedDek);
  const ciphertext = fromBase64(value.ciphertext);
  if (
    wrapNonce.byteLength !== GCM_NONCE_BYTES ||
    nonce.byteLength !== GCM_NONCE_BYTES ||
    wrappedDek.byteLength < GCM_TAG_BYTES ||
    ciphertext.byteLength < GCM_TAG_BYTES
  ) {
    throw new Error("invalid_credential");
  }

  const dek = await crypto.subtle.unwrapKey(
    "raw",
    wrappedDek,
    await loadKek(env, value.kekId),
    {
      name: "AES-GCM",
      iv: wrapNonce,
      additionalData: buildAad(integrationId, ownerId, value.version, "dek", value.kekId),
    },
    "AES-GCM",
    false,
    ["encrypt", "decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: buildAad(integrationId, ownerId, value.version, "credential"),
    },
    dek,
    ciphertext,
  );
  return fatalDecoder.decode(plaintext);
}

export async function rewrapCredential(
  integrationId: string,
  ownerId: string,
  value: EncryptedCredential,
  env: KeyConfiguration,
): Promise<EncryptedCredential> {
  assertIntegrationId(integrationId);
  assertOwnerId(ownerId);
  assertEncryptedCredentialShape(value);

  const wrapNonceIn = fromBase64(value.wrapNonce);
  const wrappedDekIn = fromBase64(value.wrappedDek);
  if (wrapNonceIn.byteLength !== GCM_NONCE_BYTES || wrappedDekIn.byteLength < GCM_TAG_BYTES) {
    throw new Error("invalid_credential");
  }

  const dek = await crypto.subtle.unwrapKey(
    "raw",
    wrappedDekIn,
    await loadKek(env, value.kekId),
    {
      name: "AES-GCM",
      iv: wrapNonceIn,
      additionalData: buildAad(integrationId, ownerId, value.version, "dek", value.kekId),
    },
    "AES-GCM",
    true,
    ["encrypt", "decrypt"],
  );
  const wrapNonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_BYTES));
  const wrapped = await crypto.subtle.wrapKey("raw", dek, await loadKek(env, env.VAULT_ACTIVE_KEK), {
    name: "AES-GCM",
    iv: wrapNonce,
    additionalData: buildAad(integrationId, ownerId, value.version, "dek", env.VAULT_ACTIVE_KEK),
  });
  const rewrapped: EncryptedCredential = {
    ...value,
    kekId: env.VAULT_ACTIVE_KEK,
    wrapNonce: toBase64(wrapNonce),
    wrappedDek: toBase64(new Uint8Array(wrapped)),
  };
  // Verify full decryption under the active KEK before allowing callers to retire the old KEK.
  await decryptCredential(integrationId, ownerId, rewrapped, env);
  return rewrapped;
}

/** Non-extractable, purpose-separated HMAC key derived from the credential DEK for blinded cache keys. */
export async function credentialCacheHmacKey(
  integrationId: string,
  ownerId: string,
  value: EncryptedCredential,
  env: KeyConfiguration,
  domainPrefix = "cf-byok-vault",
): Promise<CryptoKey> {
  assertIntegrationId(integrationId);
  assertOwnerId(ownerId);
  assertEncryptedCredentialShape(value);
  const wrapNonce = fromBase64(value.wrapNonce);
  const wrappedDek = fromBase64(value.wrappedDek);
  if (wrapNonce.byteLength !== GCM_NONCE_BYTES || wrappedDek.byteLength < GCM_TAG_BYTES) {
    throw new Error("invalid_credential");
  }
  const source = await crypto.subtle.unwrapKey(
    "raw",
    wrappedDek,
    await loadKek(env, value.kekId),
    {
      name: "AES-GCM",
      iv: wrapNonce,
      additionalData: buildAad(integrationId, ownerId, value.version, "dek", value.kekId),
    },
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: buildAad(integrationId, ownerId, value.version, "credential"),
      info: encoder.encode(`${domainPrefix}:${integrationId}:cache-identity:v1`),
    },
    source,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"],
  );
}

/** Non-extractable HMAC key for unauthenticated integrations to avoid storing raw observables as keys. */
export async function unauthenticatedCacheHmacKey(
  integrationId: string,
  ownerId: string,
): Promise<CryptoKey> {
  assertIntegrationId(integrationId);
  assertOwnerId(ownerId);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(JSON.stringify([integrationId, ownerId, "unauthenticated"])),
  );
  return crypto.subtle.importKey("raw", digest, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}
