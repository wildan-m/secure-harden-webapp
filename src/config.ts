/**
 * config.ts
 *
 * Centralised, type-safe configuration loaded once at startup.
 * Every value is read from environment variables; the process exits
 * immediately if a required variable is absent, preventing the server
 * from starting in a misconfigured state.
 */

import dotenv from 'dotenv';
dotenv.config();

function requireEnv(key: string): string {
  const value = process.env[key];
  if (!value) {
    console.error(`[config] Missing required environment variable: ${key}`);
    process.exit(1);
  }
  return value;
}

function optionalEnv(key: string, fallback: string): string {
  return process.env[key] ?? fallback;
}

function optionalInt(key: string, fallback: number): number {
  const raw = process.env[key];
  if (!raw) return fallback;
  const parsed = parseInt(raw, 10);
  if (isNaN(parsed)) {
    console.error(`[config] Environment variable ${key} must be an integer, got: "${raw}"`);
    process.exit(1);
  }
  return parsed;
}

export const config = {
  server: {
    port: optionalInt('PORT', 3000),
    nodeEnv: optionalEnv('NODE_ENV', 'development'),
  },

  auth: {
    jwtSecret: requireEnv('JWT_SECRET'),
  },

  redis: {
    url: optionalEnv('REDIS_URL', 'redis://localhost:6379'),
  },

  rateLimits: {
    // Global sliding-window — applied before auth
    global: {
      points: optionalInt('RATE_LIMIT_GLOBAL_POINTS', 200),
      duration: optionalInt('RATE_LIMIT_GLOBAL_DURATION', 60),
    },
    // Per-authenticated-user
    user: {
      points: optionalInt('RATE_LIMIT_USER_POINTS', 60),
      duration: optionalInt('RATE_LIMIT_USER_DURATION', 60),
    },
    // Upload endpoint — tighter budget
    upload: {
      points: optionalInt('RATE_LIMIT_UPLOAD_POINTS', 10),
      duration: optionalInt('RATE_LIMIT_UPLOAD_DURATION', 60),
    },
  },

  uploads: {
    maxFileSizeBytes: optionalInt('MAX_FILE_SIZE_BYTES', 5 * 1024 * 1024), // 5 MB default
    allowedMimeTypes: optionalEnv(
      'ALLOWED_MIME_TYPES',
      'image/jpeg,image/png,image/webp,application/pdf'
    )
      .split(',')
      .map((t) => t.trim()),
  },

  proxy: {
    openaiApiKey: requireEnv('OPENAI_API_KEY'),
    openaiBaseUrl: optionalEnv('OPENAI_API_BASE_URL', 'https://api.openai.com/v1'),
  },
} as const;

export type Config = typeof config;
