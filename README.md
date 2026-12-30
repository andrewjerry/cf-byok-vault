# cf-byok-vault

Multi-tenant BYOK credential vault using Web Crypto AES-256-GCM AAD envelope encryption, KEK rotation, and Cloudflare Durable Objects.

**Target format:** TypeScript library + Cloudflare Workers / Durable Objects reference architecture

## Planned Capabilities

- AES-256-GCM envelope encryption binding tenant, integration, version, stage, and KEK ID as AAD
- Non-extractable HKDF-to-HMAC key derivation for blinded storage keys
- Zero-downtime multi-KEK rotation with decrypt-before-retire verification
- Per-owner Durable Object generation fencing, sliding-window quotas, and circuit breaking

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
