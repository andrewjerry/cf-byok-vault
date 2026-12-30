import { type EncryptedCredential, validIntegrationId, validOwnerId } from "./crypto.js";
import type { VaultStorageOperations } from "./storage.js";

export interface ConnectionRecord {
  readonly integrationId: string;
  readonly ownerId: string;
  readonly version: number;
  readonly credential: EncryptedCredential | null;
  readonly retired?: true;
}

export function brokerNamespaceKey(integrationId: string, ownerId: string): string {
  if (!validIntegrationId(integrationId) || !validOwnerId(ownerId)) {
    throw new Error("invalid_context");
  }
  return `${integrationId}:${ownerId}`;
}

export async function readConnection(
  storage: Pick<VaultStorageOperations, "get">,
  ownerId: string,
  expectedIntegrationId?: string,
): Promise<ConnectionRecord | undefined> {
  if (!validOwnerId(ownerId)) throw new Error("invalid_context");
  if (expectedIntegrationId !== undefined && !validIntegrationId(expectedIntegrationId)) {
    throw new Error("invalid_context");
  }
  const record = await storage.get<ConnectionRecord>("connection");
  if (
    record !== undefined &&
    (typeof record !== "object" ||
      record === null ||
      Array.isArray(record) ||
      record.ownerId !== ownerId ||
      !validIntegrationId(record.integrationId) ||
      (expectedIntegrationId !== undefined && record.integrationId !== expectedIntegrationId) ||
      !Number.isSafeInteger(record.version) ||
      record.version < 0 ||
      (record.retired !== undefined && (record.retired !== true || record.credential !== null)) ||
      (record.credential !== null &&
        (typeof record.credential !== "object" ||
          record.credential.version !== record.version)))
  ) {
    throw new Error("invalid_connection");
  }
  return record;
}
