/**
 * Lightweight fixed-window rate limiter.
 *
 * This is an in-process, best-effort limiter: it protects a single server
 * instance and is a meaningful defense for self-hosted / single-instance
 * deployments and as defense-in-depth everywhere. In a multi-instance or
 * serverless (e.g. Vercel) deployment, counters are not shared across
 * instances — back it with a shared store (Redis/Upstash/DynamoDB+TTL) for a
 * hard global guarantee. See README "Production hardening".
 */

type Bucket = { count: number; resetAt: number };

const buckets = new Map<string, Bucket>();
const MAX_TRACKED_KEYS = 10_000;

export type RateLimitResult = {
  allowed: boolean;
  retryAfterSeconds: number;
};

function cleanup(now: number) {
  for (const [key, bucket] of buckets) {
    if (bucket.resetAt <= now) buckets.delete(key);
  }
}

/**
 * Records a hit against `key` and reports whether it is within `limit` per
 * `windowMs`. Callers should choose a key that includes both the action and a
 * client identifier, e.g. `login:1.2.3.4`.
 */
export function rateLimit(
  key: string,
  limit: number,
  windowMs: number
): RateLimitResult {
  const now = Date.now();

  // Opportunistically bound memory so a flood of unique keys can't grow the map
  // without limit.
  if (buckets.size > MAX_TRACKED_KEYS) cleanup(now);

  const bucket = buckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfterSeconds: 0 };
  }

  if (bucket.count >= limit) {
    return {
      allowed: false,
      retryAfterSeconds: Math.ceil((bucket.resetAt - now) / 1000),
    };
  }

  bucket.count += 1;
  return { allowed: true, retryAfterSeconds: 0 };
}

/**
 * Best-effort client identifier from proxy headers. On Vercel/most proxies
 * `x-forwarded-for` is set to the real client IP as the first entry.
 */
export function clientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim();
    if (first) return first;
  }
  return req.headers.get("x-real-ip")?.trim() || "unknown";
}
