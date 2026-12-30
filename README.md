# cf-byok-vault

[![CI](https://github.com/andrewjerry/cf-byok-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/cf-byok-vault/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/cf-byok-vault)](https://github.com/andrewjerry/cf-byok-vault/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-brightgreen.svg)](package.json)

Zero-dependency multi-tenant BYOK credential vault using WebCrypto AES-256-GCM AAD envelope encryption, multi-KEK rotation, and Cloudflare Durable Object isolation so tenant API keys remain encrypted at rest and scoped to a single owner.

## Quickstart

```bash
npm install cf-byok-vault
```

```js
import { createHttpJsonAdapter, MemoryVaultStorage, VaultBroker } from "cf-byok-vault";

const env = {
  VAULT_ACTIVE_KEK: "v1",
  VAULT_KEK_KEYS: JSON.stringify({ v1: Buffer.alloc(32, 0x41).toString("base64") }),
};

const broker = new VaultBroker({
  storage: new MemoryVaultStorage(),
  env,
  integrationId: "example-api",
  ownerId: "a".repeat(64),
});

await broker.saveCredential("demo_tenant_credential_placeholder");
const adapter = createHttpJsonAdapter({ id: "example-api", baseUrl: "https://api.example.com/v1" });
const res = await broker.executeWithCredential(adapter, { path: "/status" });
```

Run the included end-to-end example with `npm run quickstart`:

```text
1. saved: {"connected":true,"version":1,"kekId":"v1"}
2. execute: {"ok":true,"url":"https://api.example.com/v1/status","auth":"Bearer [REDACTED]"}
3. rotated: {"version":1,"kekId":"v2"}
4. cross-owner AAD transplant rejected: true
5. revoked: {"connected":false,"version":2,"blocked":true}
```

Subpath exports: `cf-byok-vault`, `cf-byok-vault/crypto`, and `cf-byok-vault/cloudflare`. See [`examples/wrangler.example.jsonc`](examples/wrangler.example.jsonc) for a reference Durable Object binding.

## Scope & Non-Goals

**Does:**
- Encrypt, decrypt, and rewrap per-owner BYOK credentials using AES-256-GCM envelope encryption with `[integrationId, ownerId, version, stage, kekId]` bound as AAD and multi-KEK rotation (`VAULT_KEK_KEYS`, `VAULT_ACTIVE_KEK`).
- Isolate per-owner vault lifecycle (`saveCredential`, `rotateCredential`, `revokeCredential`, `getConnectionStatus`, `executeWithCredential`, `purgeOwnerCache`) over a storage-agnostic `VaultStorage` interface with an in-memory store and a `ByokVaultDurableObject` base class.
- Provide an HTTPS-only `createHttpJsonAdapter` with late-bound credential injection and secret redaction on error paths.

**Does not:**
- Ship vendor-specific API adapters, billing/entitlement checks, or telemetry pipelines.
- Generate, distribute, or KMS-provision key-encryption keys (`VAULT_KEK_KEYS`).
- Provide HTTP routing, authentication middleware, or user-to-owner authorization (callers must authenticate and authorize `ownerId` before calling the vault).

## Design Notes

- **Two-stage AAD binding:** Credential ciphertexts bind `[integrationId, ownerId, version, "credential", ""]`, while wrapped DEKs bind `[integrationId, ownerId, version, "dek", kekId]`. Rewrapping a DEK onto a new KEK leaves the ciphertext untouched and verifies full decryption before returning, preventing cross-owner/cross-integration transplants and proving old KEK retirement readiness.
- **Fail-closed key ring & ID validation:** Key lookup uses `Object.getOwnPropertyDescriptor` (blocking prototype-chain names like `__proto__` and `toString`), caps key rings at 8 base64-encoded 32-byte keys, and rejects malformed owner IDs, integration IDs, nonces, or encodings before invoking WebCrypto.
- **Late-bound execution & cache purging:** Credentials are decrypted only inside `executeWithCredential`, errors redact the raw secret string, and `revokeCredential` atomically increments the generation version and deletes all `cache:*` keys in 128-key chunks to match Durable Object bulk-delete limits.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
