/**
 * index.ts — application entry point
 *
 * Wires together all middleware, routers, and error handlers and starts
 * the HTTP server.  The order of middleware registration matters:
 *
 *  1. Security headers          (Helmet-style manual headers)
 *  2. Body parsing              (size-limited JSON only)
 *  3. Global IP-based rate limit (before any auth work is done)
 *  4. Routers                   (auth + tenant isolation applied per-router)
 *  5. 404 fallback
 *  6. Global error handler      (last resort for unhandled errors)
 */

import express, { Request, Response, NextFunction } from 'express';
import { config } from './config';
import { globalLimiter } from './middleware/rateLimiter';
import { tasksRouter } from './routes/tasks';
import { proxyRouter } from './routes/proxy';

const app = express();

// ---------------------------------------------------------------------------
// 1. Security response headers
//    Applied to every response before any application logic runs.
// ---------------------------------------------------------------------------

app.use((_req: Request, res: Response, next: NextFunction) => {
  // Prevent browsers from sniffing the content type
  res.set('X-Content-Type-Options', 'nosniff');
  // Block framing to prevent clickjacking
  res.set('X-Frame-Options', 'DENY');
  // Instruct the browser not to send the Referrer header to external sites
  res.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  // Disable the legacy XSS filter (modern browsers don't need it and it can
  // introduce its own vulnerabilities)
  res.set('X-XSS-Protection', '0');
  // HSTS: require HTTPS for 1 year, include subdomains
  res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

// ---------------------------------------------------------------------------
// 2. Body parsing — JSON only, limited to 256 KB
//    This prevents memory-exhaustion via oversized JSON payloads before
//    any route handler or validation runs.
// ---------------------------------------------------------------------------

app.use(express.json({ limit: '256kb' }));

// Reject requests with non-JSON content types on endpoints that expect JSON
app.use((req: Request, res: Response, next: NextFunction) => {
  // Allow GET/HEAD/DELETE/OPTIONS without a Content-Type check
  const methodsWithBody = ['POST', 'PUT', 'PATCH'];
  if (
    methodsWithBody.includes(req.method) &&
    req.headers['content-type'] !== undefined &&
    !req.headers['content-type'].startsWith('application/json') &&
    // Multipart requests (file uploads) are handled separately by multer
    !req.headers['content-type'].startsWith('multipart/form-data')
  ) {
    res.status(415).json({ error: 'Content-Type must be application/json' });
    return;
  }
  next();
});

// ---------------------------------------------------------------------------
// 3. Global IP-based rate limiter
//    Applied before authentication to limit unauthenticated request floods.
// ---------------------------------------------------------------------------

app.use(globalLimiter);

// ---------------------------------------------------------------------------
// 4. Routers
// ---------------------------------------------------------------------------

// Health check — no auth required, excluded from rate-limit accounting
app.get('/health', (_req: Request, res: Response) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Task routes: /:tenantId/tasks[/:taskId[/attachment]]
app.use('/:tenantId/tasks', tasksRouter);

// Proxy routes: /api/proxy/...
app.use('/api/proxy', proxyRouter);

// ---------------------------------------------------------------------------
// 5. 404 fallback
// ---------------------------------------------------------------------------

app.use((_req: Request, res: Response) => {
  res.status(404).json({ error: 'Not found' });
});

// ---------------------------------------------------------------------------
// 6. Global error handler
//    Catches anything not handled by route-level error handlers.
//    Never exposes stack traces or internal error details in production.
// ---------------------------------------------------------------------------

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  const isDev = config.server.nodeEnv === 'development';

  if (err instanceof SyntaxError && 'body' in err) {
    // Malformed JSON body
    res.status(400).json({ error: 'Malformed JSON in request body' });
    return;
  }

  console.error('[error]', err);

  res.status(500).json({
    error: 'An unexpected error occurred',
    ...(isDev && err instanceof Error ? { detail: err.message, stack: err.stack } : {}),
  });
});

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

const server = app.listen(config.server.port, () => {
  console.log(
    `[TaskGuard API] Listening on port ${config.server.port} ` +
      `(${config.server.nodeEnv})`
  );
});

// Graceful shutdown: allow in-flight requests to complete
process.on('SIGTERM', () => {
  console.log('[TaskGuard API] SIGTERM received — shutting down gracefully');
  server.close(() => {
    console.log('[TaskGuard API] Server closed');
    process.exit(0);
  });
});

export default app;
