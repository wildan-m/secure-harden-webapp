/**
 * middleware/auth.ts
 *
 * Verifies the Bearer JWT on each request and attaches the decoded
 * claims to `res.locals.user`.  Downstream middleware and route
 * handlers rely on these claims — they are never re-read from the
 * client after this point.
 *
 * JWT shape expected:
 * {
 *   sub:        string   — user's unique ID (UUID)
 *   tenant_id:  string   — tenant the user belongs to
 *   email:      string
 *   iat:        number
 *   exp:        number
 * }
 */

import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config';

export interface AuthenticatedUser {
  userId: string;
  tenantId: string;
  email: string;
}

// Extend Express's res.locals typing for TypeScript
declare module 'express-serve-static-core' {
  interface Locals {
    user: AuthenticatedUser;
  }
}

export function authenticate(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing or malformed Authorization header' });
    return;
  }

  const token = authHeader.slice(7); // strip "Bearer "

  try {
    const decoded = jwt.verify(token, config.auth.jwtSecret) as jwt.JwtPayload;

    // Validate that all required claims are present and are strings
    const userId = decoded['sub'];
    const tenantId = decoded['tenant_id'];
    const email = decoded['email'];

    if (
      typeof userId !== 'string' ||
      typeof tenantId !== 'string' ||
      typeof email !== 'string'
    ) {
      res.status(401).json({ error: 'Token is missing required claims' });
      return;
    }

    // Attach to res.locals — available to all subsequent middleware and handlers
    res.locals.user = { userId, tenantId, email };
    next();
  } catch (err) {
    if (err instanceof jwt.TokenExpiredError) {
      res.status(401).json({ error: 'Token has expired' });
    } else if (err instanceof jwt.JsonWebTokenError) {
      res.status(401).json({ error: 'Invalid token' });
    } else {
      next(err);
    }
  }
}
