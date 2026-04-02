/**
 * routes/proxy.ts
 *
 * Secure server-side proxy to the OpenAI API.
 *
 * Why proxy instead of calling OpenAI directly from the client?
 * ---------------------------------------------------------------
 * If the API key is bundled in a client-side app or mobile app it can be
 * extracted trivially.  By routing requests through this proxy:
 *  - The OPENAI_API_KEY never leaves the server.
 *  - All outbound requests are authenticated with the server's key.
 *  - Per-user rate limits (userLimiter) apply before any token is spent.
 *  - The request body is validated with Zod before being forwarded,
 *    preventing prompt-injection via oversized or structurally malformed
 *    payloads.
 *  - Sensitive response fields (e.g. system_fingerprint) can be stripped
 *    server-side before the client sees the response.
 *
 * Supported routes:
 *   POST /api/proxy/ai/chat      → POST /v1/chat/completions
 *   POST /api/proxy/ai/embed     → POST /v1/embeddings
 */

import { Router, Request, Response, NextFunction } from 'express';
import axios, { AxiosError } from 'axios';
import { z } from 'zod';
import { authenticate } from '../middleware/auth';
import { userLimiter } from '../middleware/rateLimiter';
import { validateBody } from '../validators/taskSchemas';
import { config } from '../config';

export const proxyRouter = Router();

// Apply auth and rate limiting to every proxy route
proxyRouter.use(authenticate, userLimiter);

// ---------------------------------------------------------------------------
// Validation schemas for outbound payloads
// ---------------------------------------------------------------------------

const chatRequestSchema = z.object({
  model: z
    .string()
    .regex(/^[a-zA-Z0-9._-]{1,64}$/, 'Invalid model identifier')
    .default('gpt-4o-mini'),

  messages: z
    .array(
      z.object({
        role: z.enum(['system', 'user', 'assistant']),
        content: z
          .string()
          .min(1, 'Message content cannot be empty')
          .max(32_000, 'Message content too long'),
      })
    )
    .min(1, 'At least one message is required')
    .max(50, 'Too many messages in a single request'),

  temperature: z.number().min(0).max(2).optional(),

  max_tokens: z
    .number()
    .int()
    .min(1)
    .max(4096)
    .optional(),
});

const embedRequestSchema = z.object({
  model: z
    .string()
    .regex(/^[a-zA-Z0-9._-]{1,64}$/, 'Invalid model identifier')
    .default('text-embedding-3-small'),

  input: z
    .union([
      z.string().min(1).max(8191),
      z.array(z.string().min(1).max(8191)).min(1).max(100),
    ]),
});

// ---------------------------------------------------------------------------
// Helper: forward a validated payload to OpenAI and relay the response
// ---------------------------------------------------------------------------

async function forwardToOpenAI(
  endpoint: string,
  payload: Record<string, unknown>,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const response = await axios.post(
      `${config.proxy.openaiBaseUrl}${endpoint}`,
      payload,
      {
        headers: {
          // Inject the server-side key — the client never sees this value
          Authorization: `Bearer ${config.proxy.openaiApiKey}`,
          'Content-Type': 'application/json',
        },
        // 30 s timeout prevents hung connections from accumulating
        timeout: 30_000,
      }
    );

    // Strip any fields that expose internal implementation details
    const { system_fingerprint, ...safeData } = response.data as Record<string, unknown>;
    void system_fingerprint; // intentionally unused

    res.status(response.status).json(safeData);
  } catch (err) {
    const axiosError = err as AxiosError;

    if (axiosError.response) {
      // OpenAI returned an error response — relay the status and a sanitised
      // message.  We do NOT relay the raw error body because it may contain
      // details about our account, quota, or internal API state.
      const status = axiosError.response.status;
      const data = axiosError.response.data as { error?: { message?: string } };
      const message = data?.error?.message ?? 'Upstream service error';

      res.status(status >= 500 ? 502 : status).json({ error: message });
    } else if (axiosError.code === 'ECONNABORTED') {
      res.status(504).json({ error: 'Upstream service timed out' });
    } else {
      next(err);
    }
  }
}

// ---------------------------------------------------------------------------
// POST /api/proxy/ai/chat
// ---------------------------------------------------------------------------

proxyRouter.post(
  '/ai/chat',
  validateBody(chatRequestSchema),
  (req: Request, res: Response, next: NextFunction): void => {
    const payload = res.locals['validatedBody'];
    forwardToOpenAI('/chat/completions', payload, res, next).catch(next);
  }
);

// ---------------------------------------------------------------------------
// POST /api/proxy/ai/embed
// ---------------------------------------------------------------------------

proxyRouter.post(
  '/ai/embed',
  validateBody(embedRequestSchema),
  (req: Request, res: Response, next: NextFunction): void => {
    const payload = res.locals['validatedBody'];
    forwardToOpenAI('/embeddings', payload, res, next).catch(next);
  }
);
