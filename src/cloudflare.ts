import type { AdapterExecuteOptions, IntegrationAdapter } from "./adapter.js";
import { brokerNamespaceKey } from "./connection-state.js";
import type { KeyConfiguration } from "./crypto.js";
import type { ControlPolicy } from "./owner-control.js";
import type { VaultStorage } from "./storage.js";
import {
  type ConnectionStatus,
  type RevokeCredentialOptions,
  type RotateCredentialOptions,
  type SaveCredentialOptions,
  VaultBroker,
} from "./vault-broker.js";

export interface DurableObjectIdLike {
  equals(other: DurableObjectIdLike): boolean;
  toString(): string;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): DurableObjectIdLike;
}

export interface DurableObjectStateLike {
  readonly id: DurableObjectIdLike;
  readonly storage: VaultStorage;
}

export interface ByokVaultEnv extends KeyConfiguration {
  readonly BYOK_VAULT?: DurableObjectNamespaceLike;
}

/**
 * Reference Durable Object base class binding a single VaultBroker to one (integrationId, ownerId)
 * Durable Object instance. Extend this class in a Worker and export it as your Durable Object.
 */
export class ByokVaultDurableObject {
  protected readonly state: DurableObjectStateLike;
  protected readonly env: ByokVaultEnv;
  private broker: VaultBroker | null = null;
  private readonly controlPolicy: Partial<ControlPolicy> | undefined;

  constructor(
    state: DurableObjectStateLike,
    env: ByokVaultEnv,
    controlPolicy?: Partial<ControlPolicy>,
  ) {
    this.state = state;
    this.env = env;
    this.controlPolicy = controlPolicy;
  }

  protected initBroker(integrationId: string, ownerId: string): VaultBroker {
    const expectedName = brokerNamespaceKey(integrationId, ownerId);
    if (this.env.BYOK_VAULT) {
      const expectedId = this.env.BYOK_VAULT.idFromName(expectedName);
      if (!this.state.id.equals(expectedId)) {
        throw new Error("owner_id_mismatch");
      }
    }
    if (
      this.broker &&
      (this.broker.integrationId !== integrationId || this.broker.ownerId !== ownerId)
    ) {
      throw new Error("broker_already_bound");
    }
    this.broker ??= new VaultBroker({
      storage: this.state.storage,
      env: this.env,
      integrationId,
      ownerId,
      ...(this.controlPolicy ? { controlPolicy: this.controlPolicy } : {}),
    });
    return this.broker;
  }

  async getConnectionStatus(integrationId: string, ownerId: string): Promise<ConnectionStatus> {
    return this.initBroker(integrationId, ownerId).getConnectionStatus();
  }

  async saveCredential(
    integrationId: string,
    ownerId: string,
    secret: string,
    options?: SaveCredentialOptions,
  ): Promise<ConnectionStatus> {
    return this.initBroker(integrationId, ownerId).saveCredential(secret, options);
  }

  async rotateCredential(
    integrationId: string,
    ownerId: string,
    options?: RotateCredentialOptions,
  ): Promise<ConnectionStatus> {
    return this.initBroker(integrationId, ownerId).rotateCredential(options);
  }

  async revokeCredential(
    integrationId: string,
    ownerId: string,
    options?: RevokeCredentialOptions,
  ): Promise<ConnectionStatus> {
    return this.initBroker(integrationId, ownerId).revokeCredential(options);
  }

  async purgeOwnerCache(
    integrationId: string,
    ownerId: string,
    deadlineAt?: number,
  ): Promise<number> {
    return this.initBroker(integrationId, ownerId).purgeOwnerCache(deadlineAt);
  }

  async executeWithCredential<TRequest, TResponse>(
    integrationId: string,
    ownerId: string,
    adapter: IntegrationAdapter<TRequest, TResponse>,
    request: TRequest,
    options?: AdapterExecuteOptions,
  ): Promise<TResponse> {
    return this.initBroker(integrationId, ownerId).executeWithCredential(adapter, request, options);
  }

  async alarm(): Promise<void> {
    if (this.broker) {
      await this.broker.control.maintain();
    }
  }
}

export { brokerNamespaceKey };
