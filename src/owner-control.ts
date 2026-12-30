import type { ConnectionRecord } from "./connection-state.js";
import type { VaultStorage } from "./storage.js";

export type ResetSource = "provider" | "retry_after" | "midnight_utc";

export interface RateLimitInfo {
  readonly resetAt: string;
  readonly resetSource: ResetSource;
}

export type ControlOutcomeState = "available" | "auth_failed" | "limited" | "timeout" | "unavailable";

export interface ControlAttemptOutcome {
  readonly state: ControlOutcomeState;
  readonly attempted: boolean;
  readonly rateLimit?: RateLimitInfo;
  readonly retryAfterSeconds?: number;
  readonly remainingRequests?: number;
  readonly resetAtEpochMs?: number;
}

export interface ControlPolicy {
  readonly maxDailyChecks: number;
  readonly quotaWindowMs: number;
  readonly circuitFailures: number;
  readonly circuitPauseMs: number;
  readonly halfOpenLeaseMs: number;
}

export const DEFAULT_CONTROL_POLICY: ControlPolicy = {
  maxDailyChecks: 1000,
  quotaWindowMs: 86_400_000,
  circuitFailures: 5,
  circuitPauseMs: 300_000,
  halfOpenLeaseMs: 30_000,
};

interface ChargeBucket {
  readonly end: number;
  count: number;
}

export interface ControlState {
  upstreamRateLimit?: RateLimitInfo;
  buckets: ChargeBucket[];
  authVersion: number | null;
  pauseUntil: number;
  remaining: number | null;
  resetAt: number | null;
  circuitVersion: number;
  failures: number;
  openUntil: number;
  probeUntil: number;
  probeId: number | null;
  sequence: number;
}

export interface Reservation {
  readonly bucketEnd: number;
  readonly version: number;
  readonly probeId: number | null;
}

export type ReservationFailure =
  | { readonly state: "not_connected" }
  | { readonly state: "auth_failed" }
  | { readonly state: "limited"; readonly rateLimit?: RateLimitInfo }
  | { readonly state: "circuit_open" }
  | { readonly state: "timeout" }
  | { readonly state: "unavailable" };

export type ReservationResult = { readonly reservation: Reservation } | ReservationFailure;

export type ConnectionHealth = "ready" | "invalid_key" | "quota_exhausted" | "unavailable";

export function validRateLimitInfo(value: unknown): value is RateLimitInfo {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Object.keys(descriptors).length !== 2) return false;
  const resetAt = descriptors.resetAt?.value;
  const resetSource = descriptors.resetSource?.value;
  if (typeof resetAt !== "string" || resetAt.length !== 24) return false;
  const parsed = Date.parse(resetAt);
  if (!Number.isFinite(parsed) || new Date(parsed).toISOString() !== resetAt) return false;
  return (
    resetSource === "provider" || resetSource === "retry_after" || resetSource === "midnight_utc"
  );
}

function defaultRateLimitFromSignals(
  signals: Pick<ControlAttemptOutcome, "resetAtEpochMs" | "retryAfterSeconds">,
  now: number,
  quotaWindowMs: number,
): RateLimitInfo {
  const resetMs =
    signals.resetAtEpochMs ??
    (signals.retryAfterSeconds !== undefined
      ? now + signals.retryAfterSeconds * 1000
      : (Math.floor(now / quotaWindowMs) + 1) * quotaWindowMs);
  return {
    resetAt: new Date(resetMs).toISOString(),
    resetSource:
      signals.resetAtEpochMs !== undefined
        ? "provider"
        : signals.retryAfterSeconds !== undefined
          ? "retry_after"
          : "midnight_utc",
  };
}

function freshControlState(version: number): ControlState {
  return {
    buckets: [],
    authVersion: null,
    pauseUntil: 0,
    remaining: null,
    resetAt: null,
    circuitVersion: version,
    failures: 0,
    openUntil: 0,
    probeUntil: 0,
    probeId: null,
    sequence: 0,
  };
}

export function preparedControlState(
  value: ControlState | undefined,
  version: number,
  now: number,
  policy: ControlPolicy = DEFAULT_CONTROL_POLICY,
): ControlState {
  const maxBuckets = Math.max(1, Math.ceil(policy.quotaWindowMs / 60_000));
  const state = value === undefined ? freshControlState(version) : value;
  if (
    typeof state !== "object" ||
    state === null ||
    Array.isArray(state) ||
    !Array.isArray(state.buckets) ||
    state.buckets.length > maxBuckets ||
    state.buckets.some(
      (bucket) =>
        !Number.isSafeInteger(bucket.end) ||
        bucket.end % 60_000 !== 0 ||
        !Number.isSafeInteger(bucket.count) ||
        bucket.count < 1,
    ) ||
    !Number.isSafeInteger(state.sequence) ||
    state.sequence < 0 ||
    !Number.isSafeInteger(state.circuitVersion) ||
    state.circuitVersion < 0 ||
    (state.authVersion !== null &&
      (!Number.isSafeInteger(state.authVersion) || state.authVersion < 0)) ||
    (state.probeId !== null &&
      (!Number.isSafeInteger(state.probeId) ||
        state.probeId < 1 ||
        state.probeId > state.sequence)) ||
    !Number.isSafeInteger(state.failures) ||
    state.failures < 0 ||
    state.failures > policy.circuitFailures ||
    !Number.isFinite(state.pauseUntil) ||
    !Number.isFinite(state.openUntil) ||
    !Number.isFinite(state.probeUntil) ||
    (state.remaining !== null &&
      (!Number.isSafeInteger(state.remaining) ||
        state.remaining < 0 ||
        state.remaining > policy.maxDailyChecks)) ||
    (state.resetAt !== null && !Number.isFinite(state.resetAt))
  ) {
    throw new Error("invalid_control");
  }
  if (state.upstreamRateLimit !== undefined && !validRateLimitInfo(state.upstreamRateLimit)) {
    throw new Error("invalid_control");
  }
  state.buckets = state.buckets.filter((bucket) => bucket.end > now - policy.quotaWindowMs);
  if (state.resetAt !== null && state.resetAt <= now) {
    state.remaining = null;
    state.resetAt = null;
  }
  if (state.upstreamRateLimit && Date.parse(state.upstreamRateLimit.resetAt) <= now) {
    delete state.upstreamRateLimit;
  }
  // Reset circuit and auth health whenever the credential generation changes.
  if (state.circuitVersion !== version) {
    state.circuitVersion = version;
    state.failures = 0;
    state.openUntil = 0;
    state.probeUntil = 0;
    state.probeId = null;
    state.authVersion = null;
  }
  return state;
}

function validateCurrentConnection(
  connection: ConnectionRecord | undefined,
  ownerId: string,
  version: number,
  requireStoredCredential: boolean,
): "not_connected" | "unavailable" | null {
  if (connection?.retired) return "unavailable";
  if (requireStoredCredential) {
    if (!connection?.credential) return "not_connected";
    return connection.ownerId === ownerId && connection.version === version ? null : "unavailable";
  }
  return (!connection || connection.ownerId === ownerId) && (connection?.version ?? 0) === version
    ? null
    : "unavailable";
}

export function applyControlFinish(
  connection: ConnectionRecord | undefined,
  state: ControlState,
  ownerId: string,
  reservation: Reservation,
  outcome: ControlAttemptOutcome,
  otherActive: number,
  now: number,
  policy: ControlPolicy = DEFAULT_CONTROL_POLICY,
  requireStoredCredential = true,
): { mutated: boolean; connectionValid: boolean } {
  if (connection?.retired) return { mutated: false, connectionValid: false };
  if (!outcome.attempted) {
    const bucket = state.buckets.find((entry) => entry.end === reservation.bucketEnd);
    if (bucket) bucket.count -= 1;
    state.buckets = state.buckets.filter((entry) => entry.count > 0);
    if (reservation.probeId !== null && state.probeId === reservation.probeId) {
      state.probeUntil = 0;
      state.probeId = null;
    }
    return {
      mutated: true,
      connectionValid:
        validateCurrentConnection(connection, ownerId, reservation.version, requireStoredCredential) ===
        null,
    };
  }
  if (
    validateCurrentConnection(connection, ownerId, reservation.version, requireStoredCredential) !==
    null
  ) {
    return { mutated: true, connectionValid: false };
  }
  if (outcome.state !== "auth_failed" && outcome.remainingRequests !== undefined) {
    const remaining = Math.min(
      policy.maxDailyChecks,
      Math.max(0, outcome.remainingRequests - Math.max(0, otherActive)),
    );
    state.remaining = state.remaining === null ? remaining : Math.min(state.remaining, remaining);
    state.resetAt =
      state.resetAt === null
        ? (outcome.resetAtEpochMs ?? now + policy.quotaWindowMs)
        : Math.max(state.resetAt, outcome.resetAtEpochMs ?? state.resetAt);
  }
  if (outcome.state !== "auth_failed" && outcome.remainingRequests === 0) {
    state.upstreamRateLimit = defaultRateLimitFromSignals(outcome, now, policy.quotaWindowMs);
    state.resetAt = Date.parse(state.upstreamRateLimit.resetAt);
  }
  if (reservation.probeId !== null && state.probeId === reservation.probeId) {
    state.probeUntil = 0;
    state.probeId = null;
  }
  if (outcome.state === "available") {
    state.failures = 0;
    state.openUntil = 0;
    state.probeUntil = 0;
    state.probeId = null;
  } else if (outcome.state === "auth_failed") {
    state.authVersion = reservation.version;
  } else if (outcome.state === "limited") {
    if (outcome.rateLimit) {
      state.upstreamRateLimit = outcome.rateLimit;
      state.remaining = 0;
      state.resetAt = Date.parse(outcome.rateLimit.resetAt);
    }
    state.pauseUntil = Math.max(
      state.pauseUntil,
      outcome.rateLimit
        ? Date.parse(outcome.rateLimit.resetAt)
        : now + (outcome.retryAfterSeconds ?? 60) * 1000,
    );
  } else if (outcome.state === "timeout" || outcome.state === "unavailable") {
    state.failures = Math.min(policy.circuitFailures, state.failures + 1);
    if (state.failures >= policy.circuitFailures && state.openUntil <= now) {
      state.openUntil = now + policy.circuitPauseMs;
    }
  }
  return { mutated: true, connectionValid: true };
}

/** Authoritative per-owner sliding-window quota and circuit-breaker state machine. */
export class OwnerControl {
  private readonly policy: ControlPolicy;

  constructor(
    private readonly storage: VaultStorage,
    private readonly now: () => number = Date.now,
    policy?: Partial<ControlPolicy>,
    private readonly requireStoredCredential = true,
  ) {
    this.policy = { ...DEFAULT_CONTROL_POLICY, ...policy };
  }

  async connectionHealth(version: number, limit = this.policy.maxDailyChecks): Promise<ConnectionHealth> {
    const now = this.now();
    const state = preparedControlState(
      await this.storage.get<ControlState>("control"),
      version,
      now,
      this.policy,
    );
    if (state.authVersion === version) return "invalid_key";
    if (
      state.pauseUntil > now ||
      state.remaining === 0 ||
      state.upstreamRateLimit ||
      state.buckets.reduce((total, bucket) => total + bucket.count, 0) >= limit
    ) {
      return "quota_exhausted";
    }
    if (state.openUntil > now || state.probeUntil > now) return "unavailable";
    return "ready";
  }

  async reserve(
    ownerId: string,
    version: number,
    limit = this.policy.maxDailyChecks,
    deadlineAt = Number.POSITIVE_INFINITY,
  ): Promise<ReservationResult> {
    if (this.now() >= deadlineAt) return { state: "timeout" };
    return this.storage.transaction(async (tx) => {
      const now = this.now();
      if (now >= deadlineAt) return { state: "timeout" };
      const meta = await tx.get<ConnectionRecord | ControlState>(["connection", "control"]);
      const connection = meta.get("connection") as ConnectionRecord | undefined;
      const invalid = validateCurrentConnection(
        connection,
        ownerId,
        version,
        this.requireStoredCredential,
      );
      if (invalid) return { state: invalid };

      const state = preparedControlState(
        meta.get("control") as ControlState | undefined,
        version,
        now,
        this.policy,
      );
      if (state.authVersion === version) return { state: "auth_failed" };
      if (state.upstreamRateLimit) {
        return { state: "limited", rateLimit: state.upstreamRateLimit };
      }
      if (
        state.pauseUntil > now ||
        state.remaining === 0 ||
        state.buckets.reduce((total, bucket) => total + bucket.count, 0) >= limit
      ) {
        return { state: "limited" };
      }
      if (state.openUntil > now || state.probeUntil > now) {
        return { state: "circuit_open" };
      }

      state.sequence += 1;
      if (!Number.isSafeInteger(state.sequence)) throw new Error("invalid_sequence");
      const probing = state.failures >= this.policy.circuitFailures;
      if (probing) {
        state.probeUntil = now + this.policy.halfOpenLeaseMs;
        state.probeId = state.sequence;
      }
      const bucketEnd = (Math.floor(now / 60_000) + 1) * 60_000;
      const bucket = state.buckets.find((entry) => entry.end === bucketEnd);
      if (bucket) bucket.count += 1;
      else state.buckets.push({ end: bucketEnd, count: 1 });
      if (state.remaining !== null) state.remaining = Math.max(0, state.remaining - 1);

      await tx.put("control", state);
      return {
        reservation: {
          bucketEnd,
          version,
          probeId: probing ? state.sequence : null,
        },
      };
    });
  }

  async finish(
    ownerId: string,
    reservation: Reservation,
    outcome: ControlAttemptOutcome,
    otherActive = 0,
  ): Promise<void> {
    await this.storage.transaction(async (tx) => {
      const now = this.now();
      const meta = await tx.get<ConnectionRecord | ControlState>(["connection", "control"]);
      const connection = meta.get("connection") as ConnectionRecord | undefined;
      if (connection?.retired) return;
      const version = connection?.version ?? reservation.version;
      const state = preparedControlState(
        meta.get("control") as ControlState | undefined,
        version,
        now,
        this.policy,
      );
      const result = applyControlFinish(
        connection,
        state,
        ownerId,
        reservation,
        outcome,
        otherActive,
        now,
        this.policy,
        this.requireStoredCredential,
      );
      if (result.mutated) await tx.put("control", state);
    });
  }

  async maintain(): Promise<void> {
    await this.storage.transaction(async (tx) => {
      const now = this.now();
      const stored = await tx.get<ConnectionRecord | ControlState>(["connection", "control"]);
      const connection = stored.get("connection") as ConnectionRecord | undefined;
      const state = stored.get("control") as ControlState | undefined;
      if (!state) return;
      const clean = preparedControlState(
        state,
        connection?.version ?? state.circuitVersion,
        now,
        this.policy,
      );
      if (
        !connection?.credential &&
        clean.buckets.length === 0 &&
        clean.pauseUntil <= now &&
        clean.remaining === null
      ) {
        await tx.delete("control");
      } else {
        await tx.put("control", clean);
      }
    });
  }
}
