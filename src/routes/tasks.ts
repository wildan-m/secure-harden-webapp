/**
 * routes/tasks.ts
 *
 * Task CRUD endpoints, scoped under /:tenantId/tasks.
 *
 * Every endpoint applies the full security stack:
 *   authenticate  → verify JWT
 *   tenantIsolation → ensure :tenantId matches token claim
 *   userLimiter   → per-user sliding-window rate limit
 *   validateBody / validateQuery → Zod input validation
 *   assertOwnership → IDOR check before returning/mutating any resource
 *
 * Storage is an in-process Map (acting as a stand-in for a real database).
 * In production this layer would be replaced by parameterised SQL queries
 * with row-level security policies that mirror the ownership checks here.
 */

import { Router, Request, Response, NextFunction } from 'express';
import { v4 as uuidv4 } from 'uuid';
import { authenticate } from '../middleware/auth';
import { tenantIsolation } from '../middleware/tenantIsolation';
import { userLimiter, uploadLimiter } from '../middleware/rateLimiter';
import { uploadSingle, handleUploadErrors } from '../middleware/uploadLimits';
import {
  createTaskSchema,
  updateTaskSchema,
  listTasksQuerySchema,
  validateBody,
  validateQuery,
  CreateTaskInput,
  UpdateTaskInput,
  ListTasksQuery,
} from '../validators/taskSchemas';
import { assertOwnership, ownershipErrorHandler, OwnedResource } from '../utils/ownershipCheck';

// ---------------------------------------------------------------------------
// In-memory store (replace with DB layer in production)
// ---------------------------------------------------------------------------

interface Task extends OwnedResource {
  title: string;
  description?: string;
  priority: 'low' | 'medium' | 'high' | 'critical';
  status: 'todo' | 'in_progress' | 'blocked' | 'done' | 'archived';
  due_date?: string;
  assignee_id?: string;
  tags?: string[];
  attachment_key?: string;  // object-storage key for uploaded file
  created_at: string;
  updated_at: string;
}

const tasks = new Map<string, Task>();

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export const tasksRouter = Router({ mergeParams: true });

// Apply auth and tenant isolation to every route in this router
tasksRouter.use(authenticate, tenantIsolation, userLimiter);

// ---------------------------------------------------------------------------
// GET /:tenantId/tasks
// List all tasks that belong to the authenticated user within the tenant
// ---------------------------------------------------------------------------

tasksRouter.get(
  '/',
  validateQuery(listTasksQuerySchema),
  (req: Request, res: Response): void => {
    const { userId, tenantId } = res.locals.user;
    const query: ListTasksQuery = res.locals['validatedQuery'];

    let results = Array.from(tasks.values()).filter(
      (t) => t.owner_id === userId && t.tenant_id === tenantId
    );

    // Apply optional filters
    if (query.status) results = results.filter((t) => t.status === query.status);
    if (query.priority) results = results.filter((t) => t.priority === query.priority);
    if (query.assignee_id) results = results.filter((t) => t.assignee_id === query.assignee_id);

    // Cursor-based pagination (keyed on task ID for simplicity)
    const limit = query.limit;
    if (query.cursor) {
      const cursorIndex = results.findIndex((t) => t.id === query.cursor);
      if (cursorIndex !== -1) {
        results = results.slice(cursorIndex + 1);
      }
    }

    const page = results.slice(0, limit);
    const nextCursor = page.length === limit ? page[page.length - 1].id : null;

    res.json({ data: page, next_cursor: nextCursor, count: page.length });
  }
);

// ---------------------------------------------------------------------------
// POST /:tenantId/tasks
// Create a new task owned by the authenticated user
// ---------------------------------------------------------------------------

tasksRouter.post(
  '/',
  validateBody(createTaskSchema),
  (req: Request, res: Response): void => {
    const { userId, tenantId } = res.locals.user;
    const input: CreateTaskInput = res.locals['validatedBody'];

    const now = new Date().toISOString();
    const task: Task = {
      id: uuidv4(),
      owner_id: userId,
      tenant_id: tenantId,
      title: input.title,
      description: input.description,
      priority: input.priority,
      status: input.status,
      due_date: input.due_date,
      assignee_id: input.assignee_id,
      tags: input.tags,
      created_at: now,
      updated_at: now,
    };

    tasks.set(task.id, task);
    res.status(201).json({ data: task });
  }
);

// ---------------------------------------------------------------------------
// GET /:tenantId/tasks/:taskId
// Fetch a single task — ownership verified before any data is returned
// ---------------------------------------------------------------------------

tasksRouter.get(
  '/:taskId',
  (req: Request, res: Response, next: NextFunction): void => {
    const { taskId } = req.params;
    const task = tasks.get(taskId);

    if (!task) {
      res.status(404).json({ error: 'Task not found' });
      return;
    }

    // IDOR check: throws OwnershipError (403) if user does not own this task
    try {
      assertOwnership(task, res.locals.user, req.ip);
    } catch (err) {
      next(err);
      return;
    }

    res.json({ data: task });
  }
);

// ---------------------------------------------------------------------------
// PATCH /:tenantId/tasks/:taskId
// Partial update — ownership verified before mutation
// ---------------------------------------------------------------------------

tasksRouter.patch(
  '/:taskId',
  validateBody(updateTaskSchema),
  (req: Request, res: Response, next: NextFunction): void => {
    const { taskId } = req.params;
    const task = tasks.get(taskId);

    if (!task) {
      res.status(404).json({ error: 'Task not found' });
      return;
    }

    try {
      assertOwnership(task, res.locals.user, req.ip);
    } catch (err) {
      next(err);
      return;
    }

    const updates: UpdateTaskInput = res.locals['validatedBody'];
    const updated: Task = {
      ...task,
      ...updates,
      updated_at: new Date().toISOString(),
    };

    tasks.set(taskId, updated);
    res.json({ data: updated });
  }
);

// ---------------------------------------------------------------------------
// DELETE /:tenantId/tasks/:taskId
// Hard delete — ownership verified before removal
// ---------------------------------------------------------------------------

tasksRouter.delete(
  '/:taskId',
  (req: Request, res: Response, next: NextFunction): void => {
    const { taskId } = req.params;
    const task = tasks.get(taskId);

    if (!task) {
      res.status(404).json({ error: 'Task not found' });
      return;
    }

    try {
      assertOwnership(task, res.locals.user, req.ip);
    } catch (err) {
      next(err);
      return;
    }

    tasks.delete(taskId);
    res.status(204).send();
  }
);

// ---------------------------------------------------------------------------
// POST /:tenantId/tasks/:taskId/attachment
// Upload a file attachment — rate-limited separately from normal task writes
// ---------------------------------------------------------------------------

tasksRouter.post(
  '/:taskId/attachment',
  uploadLimiter,   // tighter per-user upload budget
  uploadSingle,    // multer: enforces size limit and MIME whitelist
  (req: Request, res: Response, next: NextFunction): void => {
    const { taskId } = req.params;
    const task = tasks.get(taskId);

    if (!task) {
      res.status(404).json({ error: 'Task not found' });
      return;
    }

    try {
      assertOwnership(task, res.locals.user, req.ip);
    } catch (err) {
      next(err);
      return;
    }

    if (!req.file) {
      res.status(400).json({ error: 'No file received' });
      return;
    }

    // In production: stream req.file.buffer to object storage (S3, GCS, etc.)
    // and store the returned key.  Here we record the original name and size.
    const attachmentKey = `${task.tenant_id}/${task.id}/${uuidv4()}-${req.file.originalname}`;

    const updated: Task = {
      ...task,
      attachment_key: attachmentKey,
      updated_at: new Date().toISOString(),
    };
    tasks.set(taskId, updated);

    res.json({
      data: {
        attachment_key: attachmentKey,
        filename: req.file.originalname,
        size: req.file.size,
        mimetype: req.file.mimetype,
      },
    });
  }
);

// Register the ownership error handler last so it catches errors from all
// route handlers above.
tasksRouter.use(ownershipErrorHandler);
tasksRouter.use(handleUploadErrors);
