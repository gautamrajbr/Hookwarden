/**
 * Request budget per PSP connection, so reconciliation never starves the live checkout quota.
 * Spaces requests evenly at `perMinute * factor`; `factor` shrinks on 429 and recovers slowly.
 */
export class RateBudget {
  private next = 0;
  private perMinute: number;
  factor: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;

  constructor(
    perMinute: number,
    factor = 1,
    opts: { sleep?: (ms: number) => Promise<void>; now?: () => number } = {},
  ) {
    this.perMinute = perMinute;
    this.factor = factor;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.now = opts.now ?? Date.now;
  }

  get intervalMs(): number {
    return 60_000 / Math.max(0.01, this.perMinute * this.factor);
  }

  async take(): Promise<void> {
    const now = this.now();
    const wait = this.next - now;
    this.next = Math.max(now, this.next) + this.intervalMs;
    if (wait > 0) await this.sleep(wait);
  }

  /** Provider said slow down: halve the rate (floor 10%) and pause. */
  throttle(pauseMs: number): void {
    this.factor = Math.max(0.1, this.factor * 0.5);
    this.next = Math.max(this.next, this.now() + pauseMs);
  }

  /** Clean run: recover 10% toward full speed. */
  recover(): void {
    this.factor = Math.min(1, this.factor * 1.1);
  }
}
