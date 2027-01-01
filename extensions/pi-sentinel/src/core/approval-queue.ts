/**
 * Runs an async task with a hard wall-clock timeout and optional parent AbortSignal propagation.
 */
export async function runWithTimeout<T>(
  timeoutMs: number,
  parentSignal: AbortSignal | undefined,
  task: (combinedSignal: AbortSignal) => Promise<T>,
): Promise<{ readonly timedOut: false; readonly value: T } | { readonly timedOut: true }> {
  const controller = new AbortController();
  const onParentAbort = () => controller.abort();
  if (parentSignal) {
    if (parentSignal.aborted) {
      controller.abort();
    } else {
      parentSignal.addEventListener("abort", onParentAbort, { once: true });
    }
  }

  let timer: NodeJS.Timeout | undefined;
  try {
    return await new Promise<
      { readonly timedOut: false; readonly value: T } | { readonly timedOut: true }
    >((resolve, reject) => {
      let settled = false;
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        controller.abort();
        resolve({ timedOut: true });
      }, timeoutMs);

      task(controller.signal).then(
        (value) => {
          if (settled) return;
          settled = true;
          resolve({ timedOut: false, value });
        },
        (error) => {
          if (settled) return;
          settled = true;
          reject(error);
        },
      );
    });
  } finally {
    if (timer) clearTimeout(timer);
    if (parentSignal) {
      parentSignal.removeEventListener("abort", onParentAbort);
    }
  }
}

/**
 * Serializes interactive approval requests through a single FIFO ApprovalQueue so concurrent
 * tool calls never show overlapping dialogs or share a single approval decision.
 */
export class ApprovalQueue {
  private tail: Promise<void> = Promise.resolve();

  enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.tail.then(task, task);
    this.tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**
   * Atomically reserves a FIFO slot while enforcing a hard wall-clock deadline (and AbortSignal)
   * while waiting for earlier items. If the deadline expires before this item's turn arrives,
   * returns early immediately and releases the reserved slot as a no-op once earlier items finish.
   */
  enqueueWithDeadline<T>(
    deadlineAt: number,
    signal: AbortSignal | undefined,
    onEarlyExit: (reason: "timeout" | "aborted") => T,
    task: () => Promise<T>,
  ): Promise<T> {
    if (signal?.aborted) {
      return Promise.resolve(onEarlyExit("aborted"));
    }
    const remainingBeforeQueueMs = deadlineAt - Date.now();
    if (remainingBeforeQueueMs <= 0) {
      return Promise.resolve(onEarlyExit("timeout"));
    }

    const prev = this.tail;
    let releaseSlot!: () => void;
    this.tail = new Promise<void>((resolve) => {
      releaseSlot = resolve;
    });

    let abandoned = false;

    return new Promise<T>((resolve, reject) => {
      let settled = false;
      let timer: NodeJS.Timeout | undefined;

      const onAbort = () => {
        abandoned = true;
        settle(onEarlyExit("aborted"));
      };

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer);
          timer = undefined;
        }
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
      };

      const settle = (value: T) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(value);
      };

      const settleReject = (error: unknown) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(error);
      };

      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      timer = setTimeout(() => {
        abandoned = true;
        settle(onEarlyExit("timeout"));
      }, remainingBeforeQueueMs);

      void prev.finally(async () => {
        try {
          if (abandoned) {
            return;
          }
          cleanup();
          if (signal?.aborted) {
            settle(onEarlyExit("aborted"));
            return;
          }
          if (Date.now() >= deadlineAt) {
            settle(onEarlyExit("timeout"));
            return;
          }
          const result = await task();
          settle(result);
        } catch (error) {
          settleReject(error);
        } finally {
          releaseSlot();
        }
      });
    });
  }
}
