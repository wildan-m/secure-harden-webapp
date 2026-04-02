/**
 * middleware/uploadLimits.ts
 *
 * Multer configuration that enforces strict file-upload policies:
 *
 *  - Hard ceiling on individual file size (default 5 MB, configurable).
 *  - Whitelist of accepted MIME types — anything else is rejected before
 *    the file is written to disk.
 *  - In-memory storage: files are buffered in RAM and never written to the
 *    local filesystem by multer, which eliminates path-traversal risks from
 *    user-supplied filenames.  The caller is responsible for streaming the
 *    buffer to durable storage (e.g. object storage).
 *  - Field name is pinned to "attachment" to prevent unexpected fields from
 *    being accepted.
 *
 * Two named exports are provided:
 *   uploadSingle  — accepts exactly one "attachment" field per request.
 *   uploadMany    — accepts up to MAX_FILES "attachment" fields per request.
 */

import { Request } from 'express';
import multer, { FileFilterCallback } from 'multer';
import { config } from '../config';

const MAX_FILES = 5;

// ---------------------------------------------------------------------------
// MIME-type filter — called synchronously by multer for each incoming file
// ---------------------------------------------------------------------------

function fileFilter(
  _req: Request,
  file: Express.Multer.File,
  cb: FileFilterCallback
): void {
  if (config.uploads.allowedMimeTypes.includes(file.mimetype)) {
    cb(null, true);
  } else {
    // Passing an Error causes multer to reject the upload and propagate the
    // error to Express's error handler (status 400).
    cb(
      new Error(
        `File type "${file.mimetype}" is not allowed. ` +
          `Accepted types: ${config.uploads.allowedMimeTypes.join(', ')}`
      )
    );
  }
}

// ---------------------------------------------------------------------------
// Storage: memory only — no files land on the container filesystem
// ---------------------------------------------------------------------------

const storage = multer.memoryStorage();

// ---------------------------------------------------------------------------
// Multer instance
// ---------------------------------------------------------------------------

const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: config.uploads.maxFileSizeBytes,
    // Limit the number of non-file fields to prevent large field sets that
    // could be used in denial-of-service style header-inflation attacks.
    fields: 20,
    parts: MAX_FILES + 20, // files + fields
  },
});

// ---------------------------------------------------------------------------
// Named middleware exports
// ---------------------------------------------------------------------------

/** Accepts exactly one file in the "attachment" field. */
export const uploadSingle = upload.single('attachment');

/** Accepts up to MAX_FILES files in the "attachment" field. */
export const uploadMany = upload.array('attachment', MAX_FILES);

// ---------------------------------------------------------------------------
// Multer error handler — converts multer errors to structured JSON responses
// ---------------------------------------------------------------------------

import { Response, NextFunction } from 'express';

export function handleUploadErrors(
  err: unknown,
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(413).json({
        error: `File exceeds the maximum allowed size of ${config.uploads.maxFileSizeBytes} bytes`,
      });
      return;
    }
    if (err.code === 'LIMIT_FILE_COUNT') {
      res.status(400).json({ error: `No more than ${MAX_FILES} files may be uploaded at once` });
      return;
    }
    res.status(400).json({ error: `Upload error: ${err.message}` });
    return;
  }

  if (err instanceof Error && err.message.startsWith('File type')) {
    res.status(415).json({ error: err.message });
    return;
  }

  next(err);
}
