export interface VaultListOptions {
  readonly prefix?: string;
  readonly limit?: number;
  readonly startAfter?: string;
}

export interface VaultStorageOperations {
  get<T = unknown>(key: string): Promise<T | undefined>;
  get<T = unknown>(keys: readonly string[]): Promise<Map<string, T>>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  delete(keys: readonly string[]): Promise<number>;
  list<T = unknown>(options?: VaultListOptions): Promise<Map<string, T>>;
}

export interface VaultTransaction extends VaultStorageOperations {
  rollback(): void;
}

/**
 * Storage contract matching the subset of Cloudflare DurableObjectStorage used by the vault.
 * Enables running identical vault logic against in-memory storage in tests and Node.js.
 */
export interface VaultStorage extends VaultStorageOperations {
  transaction<T>(closure: (tx: VaultTransaction) => Promise<T>): Promise<T>;
}

function cloneValue<T>(value: T): T {
  return structuredClone(value);
}

class MemoryTransaction implements VaultTransaction {
  private readonly overlay = new Map<string, unknown>();
  private readonly tombstones = new Set<string>();
  private rolledBack = false;

  constructor(private readonly backing: Map<string, unknown>) {}

  async get<T = unknown>(key: string): Promise<T | undefined>;
  async get<T = unknown>(keys: readonly string[]): Promise<Map<string, T>>;
  async get<T = unknown>(keyOrKeys: string | readonly string[]): Promise<T | undefined | Map<string, T>> {
    if (typeof keyOrKeys === "string") {
      if (this.tombstones.has(keyOrKeys)) return undefined;
      if (this.overlay.has(keyOrKeys)) return cloneValue(this.overlay.get(keyOrKeys) as T);
      const raw = this.backing.get(keyOrKeys);
      return raw === undefined ? undefined : cloneValue(raw as T);
    }
    const result = new Map<string, T>();
    for (const key of keyOrKeys) {
      if (this.tombstones.has(key)) continue;
      if (this.overlay.has(key)) {
        result.set(key, cloneValue(this.overlay.get(key) as T));
      } else if (this.backing.has(key)) {
        result.set(key, cloneValue(this.backing.get(key) as T));
      }
    }
    return result;
  }

  async put<T>(key: string, value: T): Promise<void> {
    this.tombstones.delete(key);
    this.overlay.set(key, cloneValue(value));
  }

  async delete(key: string): Promise<boolean>;
  async delete(keys: readonly string[]): Promise<number>;
  async delete(keyOrKeys: string | readonly string[]): Promise<boolean | number> {
    if (typeof keyOrKeys === "string") {
      const existed =
        this.overlay.has(keyOrKeys) ||
        (!this.tombstones.has(keyOrKeys) && this.backing.has(keyOrKeys));
      this.overlay.delete(keyOrKeys);
      this.tombstones.add(keyOrKeys);
      return existed;
    }
    let count = 0;
    for (const key of keyOrKeys) {
      const existed = this.overlay.has(key) || (!this.tombstones.has(key) && this.backing.has(key));
      if (existed) count += 1;
      this.overlay.delete(key);
      this.tombstones.add(key);
    }
    return count;
  }

  async list<T = unknown>(options?: VaultListOptions): Promise<Map<string, T>> {
    const merged = new Map<string, unknown>();
    for (const [k, v] of this.backing) {
      if (!this.tombstones.has(k)) merged.set(k, v);
    }
    for (const [k, v] of this.overlay) {
      merged.set(k, v);
    }
    const prefix = options?.prefix ?? "";
    const startAfter = options?.startAfter;
    const keys = [...merged.keys()]
      .filter((k) => k.startsWith(prefix) && (startAfter === undefined || k > startAfter))
      .sort();
    const limit = options?.limit ?? keys.length;
    const result = new Map<string, T>();
    for (let i = 0; i < Math.min(keys.length, Math.max(0, limit)); i++) {
      const k = keys[i] as string;
      result.set(k, cloneValue(merged.get(k) as T));
    }
    return result;
  }

  rollback(): void {
    this.rolledBack = true;
  }

  commit(): void {
    if (this.rolledBack) return;
    for (const key of this.tombstones) {
      this.backing.delete(key);
    }
    for (const [key, value] of this.overlay) {
      this.backing.set(key, value);
    }
  }
}

/**
 * In-memory VaultStorage with serialized, rollback-safe transactions and clone-on-IO semantics.
 */
export class MemoryVaultStorage implements VaultStorage {
  private readonly store = new Map<string, unknown>();
  private queue: Promise<void> = Promise.resolve();

  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn);
    this.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async get<T = unknown>(key: string): Promise<T | undefined>;
  async get<T = unknown>(keys: readonly string[]): Promise<Map<string, T>>;
  async get<T = unknown>(keyOrKeys: string | readonly string[]): Promise<T | undefined | Map<string, T>> {
    if (typeof keyOrKeys === "string") {
      const raw = this.store.get(keyOrKeys);
      return raw === undefined ? undefined : cloneValue(raw as T);
    }
    const result = new Map<string, T>();
    for (const key of keyOrKeys) {
      if (this.store.has(key)) {
        result.set(key, cloneValue(this.store.get(key) as T));
      }
    }
    return result;
  }

  async put<T>(key: string, value: T): Promise<void> {
    this.store.set(key, cloneValue(value));
  }

  async delete(key: string): Promise<boolean>;
  async delete(keys: readonly string[]): Promise<number>;
  async delete(keyOrKeys: string | readonly string[]): Promise<boolean | number> {
    if (typeof keyOrKeys === "string") {
      return this.store.delete(keyOrKeys);
    }
    let count = 0;
    for (const key of keyOrKeys) {
      if (this.store.delete(key)) count += 1;
    }
    return count;
  }

  async list<T = unknown>(options?: VaultListOptions): Promise<Map<string, T>> {
    const prefix = options?.prefix ?? "";
    const startAfter = options?.startAfter;
    const keys = [...this.store.keys()]
      .filter((k) => k.startsWith(prefix) && (startAfter === undefined || k > startAfter))
      .sort();
    const limit = options?.limit ?? keys.length;
    const result = new Map<string, T>();
    for (let i = 0; i < Math.min(keys.length, Math.max(0, limit)); i++) {
      const k = keys[i] as string;
      result.set(k, cloneValue(this.store.get(k) as T));
    }
    return result;
  }

  async transaction<T>(closure: (tx: VaultTransaction) => Promise<T>): Promise<T> {
    return this.serialize(async () => {
      const tx = new MemoryTransaction(this.store);
      const result = await closure(tx);
      tx.commit();
      return result;
    });
  }
}
