/**
 * utils/ownershipCheck.ts
 *
 * IDOR (Insecure Direct Object Reference) prevention helpers.
 *
 * The core rule: every resource lookup must be gated by an ownership
 * check BEFORE any data is returned or mutated.  The check compares
 * the resource's `owner_id` (and, for multi-tenant resources, its
 * `tenant_id`) against the authenticated user's claims.
 *
 * Why a hard error rather than a silent 404?
 * - 404 on ownership failure leaks whether the resource ID exists.
 * - 403 is semantically correct and still doesn't reveal data.
 * - Logging the attempt with context helps detect scanning/enumeration.
 *
 * The helpers are plain functions (not Express middleware) because they
 * operate on already-fetched domain objects, keeping the pattern
 * framework-agnostic and easily unit-testable.
 */

import { AuthenticatedUser } from '../middleware/auth';

/**
 * Minimal interface that any resource must satisfy to be checked.
 * The actual database row or in-memory object may have additional
 * fields — TypeScript's structural typing allows this.
 */
export interface OwnedResource {
  id: string;
  owner_id: string;
  tenant_id: string;
}

export class OwnershipError extends Error {
  public readonly statusCode: number;
  public readonly resourceId: string;

  constructor(resourceId: string, reason: string) {
    super(reason);
    this.name = 'OwnershipError';
    this.statusCode = 403;
    this.resourceId = resourceId;
  }
}

/**
 * Asserts that `user` owns `resource` within the same tenant.
 *
 * Throws `OwnershipError` (403) if:
 *   - The resource's tenant_id does not match the user's tenant_id
 *   - The resource's owner_id does not match the user's userId
 *
 * Both checks are performed unconditionally (no short-circuit) so that
 * the error message does not reveal which specific check failed — a
 * subtle information-leakage vector.
 *
 * @param resource  The fetched domain object (must have id, owner_id, tenant_id)
 * @param user      The authenticated user from res.locals
 * @param requestIp Optional client IP for audit logging
 */
export function assertOwnership(
  resource: OwnedResource,
  user: AuthenticatedUser,
  requestIp?: string
): void {
  const tenantMatch = resource.tenant_id === user.tenantId;
  const ownerMatch = resource.owner_id === user.userId;

  if (!tenantMatch || !ownerMatch) {
    // Log enough detail to reconstruct the incident in an audit log
    // without exposing it in the HTTP response.
    console.warn(
      `[ownershipCheck] Unauthorized access attempt: ` +
        `user=${user.userId} tenant=${user.tenantId} ` +
        `resource_id=${resource.id} resource_owner=${resource.owner_id} ` +
        `resource_tenant=${resource.tenant_id} ip=${requestIp ?? 'unknown'}`
    );

    throw new OwnershipError(resource.id, 'Access denied');
  }
}

/**
 * Variant that returns a boolean instead of throwing.
 * Useful when the caller wants to branch rather than propagate an error.
 */
export function checkOwnership(resource: OwnedResource, user: AuthenticatedUser): boolean {
  return resource.tenant_id === user.tenantId && resource.owner_id === user.userId;
}

/**
 * Express error handler that converts OwnershipError into a 403 response.
 * Register this AFTER route handlers so it catches errors propagated via next(err).
 */
import { Request, Response, NextFunction } from 'express';

export function ownershipErrorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  if (err instanceof OwnershipError) {
    res.status(403).json({ error: 'Access denied' });
    return;
  }
  next(err);
}
