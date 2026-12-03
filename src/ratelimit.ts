// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MAIGUS

import type { RateLimit } from "./types.js";

/** In-memory fixed-window rate limiter. Single process only. */
export class RateLimiter {
  // Each window keeps its own length, so the clean-up never judges a 1-hour window by a 1-minute rule.
  private windows = new Map<string, { start: number; count: number; windowMs: number }>();

  /** Returns null if allowed, or the number of seconds to wait. */
  hit(key: string, limit: RateLimit, nowMs: number): number | null {
    const w = this.windows.get(key);
    const windowMs = limit.windowSeconds * 1000;
    if (!w || nowMs - w.start >= w.windowMs) {
      this.windows.set(key, { start: nowMs, count: 1, windowMs });
      this.gc(nowMs);
      return null;
    }
    if (w.count >= limit.max) return Math.max(1, Math.ceil((w.start + w.windowMs - nowMs) / 1000));
    w.count += 1;
    return null;
  }

  /** Drops only the windows that have really expired, each by its own length. */
  private gc(nowMs: number): void {
    if (this.windows.size < 10_000) return;
    for (const [k, w] of this.windows) if (nowMs - w.start >= w.windowMs) this.windows.delete(k);
  }
}
