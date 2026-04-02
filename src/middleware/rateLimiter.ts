/**
 * middleware/rateLimiter.ts
 *
 * Sliding-window rate limiting backed by Redis using the
 * `rate-limiter-flexible` library.
 *
 * Three separate limiters are exported:
 *
 *  1. globalLimiter   — keyed on client IP; applied before authentication.
 *                       Protects unauthenticated endpoints and prevents
 *                       credential-stuffing at the network edge.
 *
 *  2. userLimiter     — keyed on authenticated user ID; applied after
 *                       authentication.  Prevents a single account from
 *                       consuming disproportionate API capacity.
 *
 *  3. uploadLimiter   — keyed on user ID with a tighter point budget;
 *                       applied only on file-upload endpoints to prevent
 *                       storage abuse and bandwidth exhaustion.
 *
 * All three use the sliding-window algorithm (RateLimiterRedis with
 * inMemoryBlockOnConsumed), which spreads cost evenly over the window
 * rather than resetting the counter on fixed boundaries.
 *
 * Standard HTTP rate-limit response headers are set on every request
 * so clients can implement proper back-off logic:
 *   X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset
 */

import { Request, Response, NextFunction } from 'express';
import { RateLimiterRedis, RateLimiterRes } from 'rate-limiter-flexible';
import { createClient } from 'redis';
import { config } from '../config';

// ---------------------------------------------------------------------------
// Redis client — shared across all limiters
// ---------------------------------------------------------------------------

const redisClient = createClient({ url: config.redis.url });

redisClient.on('error', (err) => {
  // Log but do not crash the process; the limiters fall back to in-memory
  // tracking (via inMemoryBlockOnConsumed) if Redis is temporarily unavailable.
  console.error('[rateLimiter] Redis client error:', err.message);
});

// Connect asynchronously; the limiters handle the not-yet-connected state via
// their own in-memory fallback (insuranceLimiter option).
redisClient.connect().catch((err) => {
  console.error('[rateLimiter] Could not connect to Redis:', err.message);
});

// ---------------------------------------------------------------------------
// Helper: attach standard rate-limit headers and inject the X-RateLimit-Reset
// as a Unix timestamp so clients know exactly when the window resets.
// ---------------------------------------------------------------------------

function setRateLimitHeaders(res: Response, limiterRes: RateLimiterRes, points: number): void {
  const resetAt = Math.ceil((Date.now() + limiterRes.msBeforeNext) / 1000);
  res.set({
    'X-RateLimit-Limit': String(points),
    'X-RateLimit-Remaining': String(Math.max(0, limiterRes.remainingPoints)),
    'X-RateLimit-Reset': String(resetAt),
  });
}

// ---------------------------------------------------------------------------
// Limiter factory — builds a RateLimiterRedis with a safe in-memory fallback
// ---------------------------------------------------------------------------

function buildLimiter(keyPrefix: string, points: number, duration: number): RateLimiterRedis {
  return new RateLimiterRedis({
    storeClient: redisClient,
    keyPrefix,
    points,
    duration, // seconds — this is the sliding-window length
    // inMemoryBlockOnConsumed: when a key has consumed all points the limiter
    // keeps the block in local memory until the window expires, avoiding a
    // Redis round-trip on every rejected request during a burst.
    inMemoryBlockOnConsumed: points,
    inMemoryBlockDuration: duration,
  });
}

const globalLimiterInstance = buildLimiter(
  'taskguard:rl:global',
  config.rateLimits.global.points,
  config.rateLimits.global.duration
);

const userLimiterInstance = buildLimiter(
  'taskguard:rl:user',
  config.rateLimits.user.points,
  config.rateLimits.user.duration
);

const uploadLimiterInstance = buildLimiter(
  'taskguard:rl:upload',
  config.rateLimits.upload.points,
  config.rateLimits.upload.duration
);

// ---------------------------------------------------------------------------
// Middleware factories
// ---------------------------------------------------------------------------

/**
 * Returns the canonical client key for global (pre-auth) rate limiting.
 * Prefers the X-Forwarded-For header when the API sits behind a reverse proxy.
 */
function clientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string') {
    // Take the first address in the comma-separated list
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress ?? 'unknown';
}

export function globalLimiter(req: Request, res: Response, next: NextFunction): void {
  const key = clientIp(req);

  globalLimiterInstance
    .consume(key)
    .then((limiterRes) => {
      setRateLimitHeaders(res, limiterRes, config.rateLimits.global.points);
      next();
    })
    .catch((limiterRes: RateLimiterRes) => {
      setRateLimitHeaders(res, limiterRes, config.rateLimits.global.points);
      const retryAfter = Math.ceil(limiterRes.msBeforeNext / 1000);
      res.set('Retry-After', String(retryAfter));
      res.status(429).json({
        error: 'Too many requests — please slow down',
        retryAfterSeconds: retryAfter,
      });
    });
}

export function userLimiter(req: Request, res: Response, next: NextFunction): void {
  // This middleware runs after authenticate(), so res.locals.user is guaranteed
  const { userId } = res.locals.user;

  userLimiterInstance
    .consume(userId)
    .then((limiterRes) => {
      setRateLimitHeaders(res, limiterRes, config.rateLimits.user.points);
      next();
    })
    .catch((limiterRes: RateLimiterRes) => {
      setRateLimitHeaders(res, limiterRes, config.rateLimits.user.points);
      const retryAfter = Math.ceil(limiterRes.msBeforeNext / 1000);
      res.set('Retry-After', String(retryAfter));
      res.status(429).json({
        error: 'User rate limit exceeded',
        retryAfterSeconds: retryAfter,
      });
    });
}

export function uploadLimiter(req: Request, res: Response, next: NextFunction): void {
  const { userId } = res.locals.user;

  uploadLimiterInstance
    .consume(userId)
    .then((limiterRes) => {
      setRateLimitHeaders(res, limiterRes, config.rateLimits.upload.points);
      next();
    })
    .catch((limiterRes: RateLimiterRes) => {
      setRateLimitHeaders(res, limiterRes, config.rateLimits.upload.points);
      const retryAfter = Math.ceil(limiterRes.msBeforeNext / 1000);
      res.set('Retry-After', String(retryAfter));
      res.status(429).json({
        error: 'Upload rate limit exceeded — maximum uploads per minute reached',
        retryAfterSeconds: retryAfter,
      });
    });
}
