/**
 * validators/taskSchemas.ts
 *
 * Zod schemas for every task-related request body and query parameter.
 *
 * Validation is intentionally strict:
 *  - String fields have explicit min/max lengths to prevent oversized payloads.
 *  - Enum fields are closed — any value not in the enum list is rejected.
 *  - Optional fields use `.optional()` rather than defaulting to undefined,
 *    keeping the difference between "not supplied" and "explicitly null" clear.
 *  - UUIDs are validated with `z.string().uuid()` — raw numeric IDs are never
 *    accepted, which eliminates a class of sequential-ID enumeration attacks.
 *
 * Helper `validateBody` and `validateQuery` are Express middleware factories
 * that run the schema and attach the parsed, type-safe value to `res.locals`.
 */

import { z } from 'zod';
import { Request, Response, NextFunction } from 'express';

// ---------------------------------------------------------------------------
// Reusable primitives
// ---------------------------------------------------------------------------

const uuidField = z.string().uuid('Must be a valid UUID');

const priorityEnum = z.enum(['low', 'medium', 'high', 'critical']);

const statusEnum = z.enum(['todo', 'in_progress', 'blocked', 'done', 'archived']);

// ---------------------------------------------------------------------------
// Task schemas
// ---------------------------------------------------------------------------

export const createTaskSchema = z.object({
  title: z
    .string()
    .min(1, 'Title is required')
    .max(200, 'Title must be at most 200 characters')
    .trim(),

  description: z
    .string()
    .max(10_000, 'Description must be at most 10,000 characters')
    .trim()
    .optional(),

  priority: priorityEnum.default('medium'),

  status: statusEnum.default('todo'),

  due_date: z
    .string()
    .datetime({ message: 'due_date must be an ISO 8601 datetime string' })
    .optional(),

  assignee_id: uuidField.optional(),

  tags: z
    .array(z.string().max(50, 'Each tag must be at most 50 characters').trim())
    .max(10, 'A task may have at most 10 tags')
    .optional(),
});

export type CreateTaskInput = z.infer<typeof createTaskSchema>;

export const updateTaskSchema = createTaskSchema
  .partial()
  // At least one field must be provided on a PATCH request
  .refine(
    (data) => Object.keys(data).length > 0,
    { message: 'Request body must contain at least one field to update' }
  );

export type UpdateTaskInput = z.infer<typeof updateTaskSchema>;

export const listTasksQuerySchema = z.object({
  status: statusEnum.optional(),
  priority: priorityEnum.optional(),
  assignee_id: uuidField.optional(),

  // Cursor-based pagination — prevents OFFSET-based full-table scans
  cursor: z
    .string()
    .max(500, 'Cursor value too long')
    .optional(),

  limit: z
    .string()
    .regex(/^\d+$/, 'limit must be a positive integer')
    .transform(Number)
    .pipe(z.number().int().min(1).max(100))
    .default('25'),
});

export type ListTasksQuery = z.infer<typeof listTasksQuerySchema>;

// ---------------------------------------------------------------------------
// Generic middleware factories
// ---------------------------------------------------------------------------

/**
 * Validates `req.body` against `schema`.
 * On success, the parsed value is written to `res.locals.validatedBody`.
 * On failure, responds with 422 and a structured list of validation errors.
 */
export function validateBody<T extends z.ZodTypeAny>(schema: T) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.body);

    if (!result.success) {
      res.status(422).json({
        error: 'Validation failed',
        issues: result.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      });
      return;
    }

    res.locals['validatedBody'] = result.data;
    next();
  };
}

/**
 * Validates `req.query` against `schema`.
 * On success, the parsed value is written to `res.locals.validatedQuery`.
 */
export function validateQuery<T extends z.ZodTypeAny>(schema: T) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req.query);

    if (!result.success) {
      res.status(422).json({
        error: 'Invalid query parameters',
        issues: result.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      });
      return;
    }

    res.locals['validatedQuery'] = result.data;
    next();
  };
}
