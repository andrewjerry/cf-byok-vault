import { type AdapterExecuteOptions, type IntegrationAdapter, redactSecret } from "./adapter.js";
import { DEFAULT_MAX_CACHE_ENTRIES, purgeCache } from "./cache-entries.js";
import { type ConnectionRecord, readConnection } from "./connection-state.js";
import {
  decryptCredential,
  encryptCredential,
  type KeyConfiguration,
  rewrapCredential,
  validIntegrationId,
  validOwnerId,
} from "./crypto.js";
import { type ControlPolicy, OwnerControl } from "./owner-control.js";
import type { VaultStorage } from "./storage.js";

export interface ConnectionStatus {
  readonly integrationId: string;
  readonly ownerId: string;
  readonly connected: boolean;
  readonly version: number;
  readonly kekId: string | null;
  readonly retired: boolean;
}

export interface SaveCredentialOptions {
  readonly expectedVersion?: number;
}

export interface RotateCredentialOptions {
  /** When omitted, rewraps the existing DEK onto VAULT_ACTIVE_KEK without changing version. */
  readonly newSecret?: string;
}

export interface RevokeCredentialOptions {
  readonly expectedVersion?: number;
  /** When true, permanently retires this owner slot and blocks future credential saves. */
  readonly retire?: boolean;
}

export interface VaultBrokerConfig {
  readonly storage: VaultStorage;
  readonly env: KeyConfiguration;
  readonly integrationId: string;
  readonly ownerId: string;
  readonly now?: () => number;
  readonly maxCacheEntries?: number;
  readonly controlPolicy?: Partial<ControlPolicy>;
}

/**
 * Isolated per-owner, per-integration BYOK credential vault coordinator.
 * All secrets remain AES-256-GCM envelope-encrypted at rest and are decrypted strictly
 * within the scope of executeWithCredential().
 */
export class VaultBroker {
  private readonly storage: VaultStorage;
  private readonly env: KeyConfiguration;
  readonly integrationId: string;
  readonly ownerId: string;
  private readonly now: () => number;
  private readonly maxCacheEntries: number;
  readonly control: OwnerControl;

  constructor(config: VaultBrokerConfig) {
    if (!validIntegrationId(config.integrationId)) {
      throw new Error("invalid_integration_id");
    }
    if (!validOwnerId(config.ownerId)) {
      throw new Error("invalid_owner_id");
    }
    this.storage = config.storage;
    this.env = config.env;
    this.integrationId = config.integrationId;
    this.ownerId = config.ownerId;
    this.now = config.now ?? Date.now;
    this.maxCacheEntries = config.maxCacheEntries ?? DEFAULT_MAX_CACHE_ENTRIES;
    this.control = new OwnerControl(this.storage, this.now, config.controlPolicy, true);
  }

  async getConnectionStatus(): Promise<ConnectionStatus> {
    const record = await readConnection(this.storage, this.ownerId, this.integrationId);
    return {
      integrationId: this.integrationId,
      ownerId: this.ownerId,
      connected: record?.credential != null,
      version: record?.version ?? 0,
      kekId: record?.credential?.kekId ?? null,
      retired: record?.retired === true,
    };
  }

  async saveCredential(
    secret: string,
    options: SaveCredentialOptions = {},
  ): Promise<ConnectionStatus> {
    const existing = await readConnection(this.storage, this.ownerId, this.integrationId);
    if (existing?.retired) throw new Error("owner_retired");
    const currentVersion = existing?.version ?? 0;
    if (options.expectedVersion !== undefined && options.expectedVersion !== currentVersion) {
      throw new Error("version_conflict");
    }
    const nextVersion = currentVersion + 1;
    if (!Number.isSafeInteger(nextVersion)) throw new Error("version_overflow");

    const encrypted = await encryptCredential(
      this.integrationId,
      this.ownerId,
      nextVersion,
      secret,
      this.env,
    );

    const record: ConnectionRecord = {
      integrationId: this.integrationId,
      ownerId: this.ownerId,
      version: nextVersion,
      credential: encrypted,
    };

    await this.storage.transaction(async (tx) => {
      const fresh = await readConnection(tx, this.ownerId, this.integrationId);
      if (fresh?.retired) throw new Error("owner_retired");
      if ((fresh?.version ?? 0) !== currentVersion) throw new Error("version_conflict");
      await purgeCache(tx, Number.POSITIVE_INFINITY, this.maxCacheEntries);
      await tx.put("integration-id", this.integrationId);
      await tx.put("connection", record);
    });

    return {
      integrationId: this.integrationId,
      ownerId: this.ownerId,
      connected: true,
      version: nextVersion,
      kekId: encrypted.kekId,
      retired: false,
    };
  }

  async rotateCredential(options: RotateCredentialOptions = {}): Promise<ConnectionStatus> {
    if (options.newSecret !== undefined) {
      return this.saveCredential(options.newSecret);
    }

    const existing = await readConnection(this.storage, this.ownerId, this.integrationId);
    if (existing?.retired) throw new Error("owner_retired");
    if (!existing?.credential) {
      return {
        integrationId: this.integrationId,
        ownerId: this.ownerId,
        connected: false,
        version: existing?.version ?? 0,
        kekId: null,
        retired: false,
      };
    }

    const rewrapped = await rewrapCredential(
      this.integrationId,
      this.ownerId,
      existing.credential,
      this.env,
    );

    const updated = await this.storage.transaction(async (tx) => {
      const fresh = await readConnection(tx, this.ownerId, this.integrationId);
      if (fresh?.retired) throw new Error("owner_retired");
      // Preserve concurrent revocations or secret replacements instead of overwriting them.
      if (!fresh?.credential || fresh.version !== existing.version) {
        return fresh;
      }
      const next: ConnectionRecord = {
        integrationId: this.integrationId,
        ownerId: this.ownerId,
        version: fresh.version,
        credential: rewrapped,
      };
      await tx.put("integration-id", this.integrationId);
      await tx.put("connection", next);
      return next;
    });

    return {
      integrationId: this.integrationId,
      ownerId: this.ownerId,
      connected: updated?.credential != null,
      version: updated?.version ?? existing.version,
      kekId: updated?.credential?.kekId ?? null,
      retired: updated?.retired === true,
    };
  }

  async revokeCredential(options: RevokeCredentialOptions = {}): Promise<ConnectionStatus> {
    const retired = options.retire === true;
    const nextRecord = await this.storage.transaction(async (tx) => {
      const existing = await readConnection(tx, this.ownerId, this.integrationId);
      const currentVersion = existing?.version ?? 0;
      if (options.expectedVersion !== undefined && options.expectedVersion !== currentVersion) {
        throw new Error("version_conflict");
      }
      const nextVersion = existing?.retired ? currentVersion : currentVersion + 1;
      if (!Number.isSafeInteger(nextVersion)) throw new Error("version_overflow");

      await purgeCache(tx, Number.POSITIVE_INFINITY, this.maxCacheEntries);
      if (retired) await tx.delete("control");

      const record: ConnectionRecord = {
        integrationId: this.integrationId,
        ownerId: this.ownerId,
        version: nextVersion,
        credential: null,
        ...(retired || existing?.retired ? { retired: true as const } : {}),
      };
      await tx.put("integration-id", this.integrationId);
      await tx.put("connection", record);
      return record;
    });

    return {
      integrationId: this.integrationId,
      ownerId: this.ownerId,
      connected: false,
      version: nextRecord.version,
      kekId: null,
      retired: nextRecord.retired === true,
    };
  }

  async purgeOwnerCache(deadlineAt = Number.POSITIVE_INFINITY): Promise<number> {
    return this.storage.transaction(async (tx) =>
      purgeCache(tx, deadlineAt, this.maxCacheEntries),
    );
  }

  async executeWithCredential<TRequest, TResponse>(
    adapter: IntegrationAdapter<TRequest, TResponse>,
    request: TRequest,
    options: AdapterExecuteOptions = {},
  ): Promise<TResponse> {
    if (adapter.id !== this.integrationId) {
      throw new Error("integration_mismatch");
    }
    const record = await readConnection(this.storage, this.ownerId, this.integrationId);
    if (record?.retired) throw new Error("owner_retired");
    if (!record?.credential) throw new Error("not_connected");

    const secret = await decryptCredential(
      this.integrationId,
      this.ownerId,
      record.credential,
      this.env,
    );

    try {
      return await adapter.execute(request, secret, options);
    } catch (error: unknown) {
      if (error instanceof Error) {
        const sanitizedMessage = redactSecret(error.message, secret);
        const sanitizedStack =
          typeof error.stack === "string" ? redactSecret(error.stack, secret) : undefined;
        const hasCause = "cause" in error && error.cause !== undefined;
        const safeCause =
          error.cause instanceof Error
            ? new Error(redactSecret(error.cause.message, secret))
            : typeof error.cause === "string"
              ? redactSecret(error.cause, secret)
              : undefined;
        if (sanitizedMessage !== error.message || sanitizedStack !== error.stack || hasCause) {
          const safeError =
            safeCause !== undefined
              ? new Error(sanitizedMessage, { cause: safeCause })
              : new Error(sanitizedMessage);
          safeError.name = error.name;
          if (sanitizedStack !== undefined) {
            safeError.stack = sanitizedStack;
          }
          throw safeError;
        }
      }
      throw error;
    }
  }
}
