/**
 * middleware/tenantIsolation.ts
 *
 * Enforces hard multi-tenant boundaries at the middleware layer.
 *
 * Every request that reaches this middleware must:
 *   1. Carry a valid JWT (the `authenticate` middleware ran first).
 *   2. Include a `tenant_id` path parameter or query parameter that
 *      exactly matches the `tenant_id` claim in the token.
 *
 * If the tenant IDs do not match, the request is rejected with 403.
 * The client never learns whether the tenant ID it supplied belongs
 * to a real tenant — the error message is intentionally generic to
 * prevent tenant enumeration.
 *
 * Usage:
 *   router.use('/:tenantId/...', authenticate, tenantIsolation, ...)
 *
 * The middleware reads `req.params.tenantId` first, then falls back to
 * `req.query.tenant_id`, so it works with both path-scoped and
 * query-param-scoped routes.
 */

import { Request, Response, NextFunction } from 'express';

export function tenantIsolation(req: Request, res: Response, next: NextFunction): void {
  // tenant_id from the verified JWT — source of truth
  const tokenTenantId = res.locals.user.tenantId;

  // tenant_id supplied by the client in the URL
  const requestedTenantId =
    (req.params['tenantId'] as string | undefined) ??
    (req.query['tenant_id'] as string | undefined);

  if (!requestedTenantId) {
    // No tenant context in the request — this is a configuration error in the
    // router rather than a client error, but we still reject safely.
    res.status(400).json({ error: 'Tenant context is required' });
    return;
  }

  if (requestedTenantId !== tokenTenantId) {
    // Log the attempt server-side for audit purposes; never expose details
    // to the client.
    console.warn(
      `[tenantIsolation] Cross-tenant access attempt: ` +
        `user ${res.locals.user.userId} (tenant ${tokenTenantId}) ` +
        `requested tenant ${requestedTenantId} — IP: ${req.ip}`
    );

    // Return 403, not 404.  Using 404 here would silently confirm whether
    // the requested tenant exists; 403 is the correct semantic.
    res.status(403).json({ error: 'Access denied' });
    return;
  }

  next();
}
