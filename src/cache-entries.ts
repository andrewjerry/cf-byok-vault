import type { VaultStorageOperations, VaultTransaction } from "./storage.js";

export const DEFAULT_MAX_CACHE_ENTRIES = 1000;
// Cloudflare Durable Object bulk delete accepts at most 128 keys per call.
const DO_BULK_DELETE_LIMIT = 128;

export async function deleteCacheKeys(
  storage: Pick<VaultStorageOperations, "delete">,
  keys: readonly string[],
  deadlineAt = Number.POSITIVE_INFINITY,
): Promise<number> {
  let deleted = 0;
  for (let offset = 0; offset < keys.length; offset += DO_BULK_DELETE_LIMIT) {
    if (Date.now() >= deadlineAt) throw new Error("deadline");
    deleted += await storage.delete(keys.slice(offset, offset + DO_BULK_DELETE_LIMIT));
  }
  return deleted;
}

export async function purgeCache(
  transaction: VaultTransaction,
  deadlineAt = Number.POSITIVE_INFINITY,
  maxCacheEntries = DEFAULT_MAX_CACHE_ENTRIES,
): Promise<number> {
  const pageLimit = Math.max(1, maxCacheEntries);
  let cursor: string | undefined;
  let totalDeleted = 0;
  for (;;) {
    if (Date.now() >= deadlineAt) throw new Error("deadline");
    const records = await transaction.list({
      prefix: "cache:",
      limit: pageLimit,
      ...(cursor !== undefined ? { startAfter: cursor } : {}),
    });
    if (records.size === 0) break;
    const keys = [...records.keys()];
    totalDeleted += await deleteCacheKeys(transaction, keys, deadlineAt);
    if (records.size < pageLimit) break;
    cursor = keys.at(-1);
  }
  if (Date.now() >= deadlineAt) throw new Error("deadline");
  await transaction.delete("cache-clean-cursor");
  return totalDeleted;
}
