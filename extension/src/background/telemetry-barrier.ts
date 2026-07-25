// telemetry-barrier.ts — deterministic completion fence for extension telemetry.
//
// Production telemetry continues to run exactly as before. The service worker
// records the promises that already represent those operations; a trusted
// extension page can later ask this fence to wait for them and the sensor queue.

export type TelemetryOperationKind = 'usage' | 'sensor';

export type TelemetryBarrierErrorCode =
  | 'telemetry_timeout'
  | 'usage_post_failed'
  | 'sensor_enqueue_failed'
  | 'sensor_flush_failed';

export class TelemetryBarrierError extends Error {
  constructor(readonly code: TelemetryBarrierErrorCode) {
    super(code);
    this.name = 'TelemetryBarrierError';
  }
}

export interface TelemetryBarrierResult {
  pending_usage_posts: 0;
  queued_sensor_events: 0;
  sensor_flushes: number;
}

export interface TelemetryBarrierDependencies {
  flushSensorEvents: () => Promise<void>;
  queuedSensorEvents: () => Promise<number>;
  timeoutMs: number;
}

export class TelemetryBarrier {
  private readonly pending = new Map<Promise<void>, TelemetryOperationKind>();
  private readonly failures = new Set<TelemetryOperationKind>();
  private revision = 0;

  track<T>(
    kind: TelemetryOperationKind,
    operation: Promise<T>,
    accepted: (value: T) => boolean = () => true,
  ): Promise<T> {
    this.revision++;
    let watcher: Promise<void>;
    watcher = operation.then(
      value => {
        try {
          if (!accepted(value)) this.failures.add(kind);
        } catch {
          this.failures.add(kind);
        }
      },
      () => {
        this.failures.add(kind);
      },
    ).then(() => {
      this.pending.delete(watcher);
    });
    this.pending.set(watcher, kind);
    return operation;
  }

  get pendingUsagePosts(): number {
    let count = 0;
    for (const kind of this.pending.values()) {
      if (kind === 'usage') count++;
    }
    return count;
  }

  async waitForCompletion({
    flushSensorEvents,
    queuedSensorEvents,
    timeoutMs,
  }: TelemetryBarrierDependencies): Promise<TelemetryBarrierResult> {
    const deadline = Date.now() + timeoutMs;
    let sensorFlushes = 0;

    for (;;) {
      await this.waitForTrackedOperations(deadline);
      const stableRevision = this.revision;
      const before = await this.beforeDeadline(queuedSensorEvents(), deadline);
      this.requireQueueLength(before);

      try {
        // Always await flush(), even when storage currently says zero. An
        // existing flush removes its batch from storage before its POST ends.
        await this.beforeDeadline(flushSensorEvents(), deadline);
      } catch (error) {
        if (error instanceof TelemetryBarrierError) throw error;
        throw new TelemetryBarrierError('sensor_flush_failed');
      }
      sensorFlushes++;

      await this.waitForTrackedOperations(deadline);
      const after = await this.beforeDeadline(queuedSensorEvents(), deadline);
      this.requireQueueLength(after);

      if (before > 0 && after >= before && stableRevision === this.revision) {
        throw new TelemetryBarrierError('sensor_flush_failed');
      }
      if (after > 0 || stableRevision !== this.revision || this.pending.size > 0) continue;

      this.throwTrackedFailure();
      return {
        pending_usage_posts: 0,
        queued_sensor_events: 0,
        sensor_flushes: sensorFlushes,
      };
    }
  }

  private async waitForTrackedOperations(deadline: number): Promise<void> {
    while (this.pending.size > 0) {
      await this.beforeDeadline(Promise.all([...this.pending.keys()]).then(() => undefined), deadline);
    }
  }

  private throwTrackedFailure(): void {
    if (this.failures.has('usage')) {
      throw new TelemetryBarrierError('usage_post_failed');
    }
    if (this.failures.has('sensor')) {
      throw new TelemetryBarrierError('sensor_enqueue_failed');
    }
  }

  private requireQueueLength(value: number): void {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TelemetryBarrierError('sensor_flush_failed');
    }
  }

  private beforeDeadline<T>(operation: Promise<T>, deadline: number): Promise<T> {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return Promise.reject(new TelemetryBarrierError('telemetry_timeout'));
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new TelemetryBarrierError('telemetry_timeout')),
        remaining,
      );
      operation.then(
        value => {
          clearTimeout(timer);
          resolve(value);
        },
        error => {
          clearTimeout(timer);
          reject(error);
        },
      );
    });
  }
}
