# cf-byok-vault

[![CI](https://github.com/andrewjerry/cf-byok-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/cf-byok-vault/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/cf-byok-vault)](https://www.npmjs.com/package/cf-byok-vault)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Zero-dependency multi-tenant BYOK credential vault for Cloudflare Workers. Keeps tenant API keys AES-256-GCM envelope-encrypted at rest with multi-KEK rotation and per-owner Durable Object isolation.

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

Run the end-to-end example with `npm run quickstart`:

```text
1. saved: {"connected":true,"version":1,"kekId":"v1"}
2. execute: {"ok":true,"url":"https://api.example.com/v1/status","auth":"Bearer [REDACTED]"}
3. rotated: {"version":1,"kekId":"v2"}
4. cross-owner AAD transplant rejected: true
5. revoked: {"connected":false,"version":2,"blocked":true}
```

Subpath exports: `cf-byok-vault`, `cf-byok-vault/crypto`, and `cf-byok-vault/cloudflare`. See [`examples/wrangler.example.jsonc`](examples/wrangler.example.jsonc) for a reference Durable Object binding.

## What's included

- AES-256-GCM envelope encryption, decryption, and rewrapping with `[integrationId, ownerId, version, stage, kekId]` bound as AAD and multi-KEK rotation (`VAULT_KEK_KEYS`, `VAULT_ACTIVE_KEK`).
- Per-owner lifecycle management (`saveCredential`, `rotateCredential`, `revokeCredential`, `getConnectionStatus`, `executeWithCredential`, `purgeOwnerCache`) over a storage-agnostic `VaultStorage` interface with `MemoryVaultStorage` and `ByokVaultDurableObject`.
- HTTPS-only `createHttpJsonAdapter` with late-bound credential injection and secret redaction across error messages, stack traces, and causes.

Vendor-specific API adapters, billing checks, KMS provisioning for `VAULT_KEK_KEYS`, HTTP routing, and user-to-owner auth middleware are out of scope.

## Design notes

- **Two-stage AAD binding:** Credential ciphertexts bind `[integrationId, ownerId, version, "credential", ""]`, while wrapped DEKs bind `[integrationId, ownerId, version, "dek", kekId]`. Rewrapping a DEK onto a new KEK leaves the ciphertext untouched and verifies full decryption before returning, blocking cross-owner/cross-integration transplants and confirming the old KEK can be retired.
- **Fail-closed key ring & ID validation:** Key lookup uses `Object.getOwnPropertyDescriptor` (blocking prototype-chain names like `__proto__` and `toString`), caps key rings at 8 base64-encoded 32-byte keys, and rejects malformed owner IDs, integration IDs, nonces (`12` bytes), wrapped DEKs (`>= 16` bytes), or encodings before calling WebCrypto.
- **Late-bound execution & cache purging:** Credentials are decrypted only inside `executeWithCredential`. Errors redact the raw secret from `message` and `stack`, and drop non-string/non-Error `cause` values. `revokeCredential` atomically increments the generation version and deletes all `cache:*` keys in 128-key chunks to match Durable Object bulk-delete limits.

## Related

- [`cf-worker-security-kit`](https://github.com/andrewjerry/cf-worker-security-kit): WebCrypto JWT, webhook, HMAC token, and streaming body-limit primitives for Cloudflare Workers.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
