import type { NextFunction, Request, Response } from "express";

interface Bucket {
  timestamps: number[];
}

export interface RateLimitOptions {
  name: string;
  windowMs: number;
  maxRequests: number;
  message?: string;
}

/**
 * Lightweight in-memory sliding-window rate limiter keyed by client IP.
 */
export function createRateLimiter(opts: RateLimitOptions) {
  const buckets = new Map<string, Bucket>();
  const cleanupEvery = Math.max(opts.windowMs, 60_000);
  const timer = setInterval(() => {
    const cutoff = Date.now() - opts.windowMs;
    for (const [ip, bucket] of buckets.entries()) {
      const kept = bucket.timestamps.filter((t) => t > cutoff);
      if (kept.length === 0) buckets.delete(ip);
      else bucket.timestamps = kept;
    }
  }, cleanupEvery);
  timer.unref?.();

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip || req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const cutoff = now - opts.windowMs;
    const entry = buckets.get(key) || { timestamps: [] };
    entry.timestamps = entry.timestamps.filter((t) => t > cutoff);

    if (entry.timestamps.length >= opts.maxRequests) {
      const oldest = entry.timestamps[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + opts.windowMs - now) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));
      res.status(429).json({
        error:
          opts.message ||
          `Rate limit reached for ${opts.name}. Try again in ${retryAfterSec}s.`,
        code: "RATE_LIMITED",
        retryAfterSec,
      });
      return;
    }

    entry.timestamps.push(now);
    buckets.set(key, entry);
    next();
  };
}
