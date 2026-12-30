import { RlsConfigurationError } from './errors.js';
import type {
  PgClient,
  RateLimitConfig,
  RateLimitOptions,
  RateLimitResult,
  RateLimitWindow,
} from './types.js';

const DEFAULT_RATE_LIMIT_FUNCTION = 'public.increment_rate_limit_counter';
const FUNCTION_NAME_PATTERN = /^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/;

function getWindowStart(window: RateLimitWindow, now: Date): Date {
  const start = new Date(now.getTime());
  if (window === 'minute') {
    start.setUTCSeconds(0, 0);
  } else {
    start.setUTCMinutes(0, 0, 0);
  }
  return start;
}

/**
 * Atomically increments a tenant-scoped sliding-window counter in PostgreSQL
 * and returns whether the request exceeds `config.limit`.
 *
 * Fails closed (`limited: true, degraded: true`) by default on database errors
 * or unexpected payloads. Pass `{ failClosed: false }` only for non-critical
 * paths where availability takes priority over throttling.
 */
export async function checkRateLimit(
  client: PgClient,
  tenantId: string,
  subjectId: string,
  config: RateLimitConfig,
  options: RateLimitOptions = {},
): Promise<RateLimitResult> {
  if (!Number.isInteger(config.limit) || config.limit <= 0) {
    throw new RlsConfigurationError(
      'INVALID_RATE_LIMIT_CONFIG',
      'Rate limit must be a positive integer',
    );
  }
  if (typeof config.action !== 'string' || config.action.trim() === '') {
    throw new RlsConfigurationError(
      'INVALID_RATE_LIMIT_CONFIG',
      'Rate limit action must be a non-empty string',
    );
  }
  if (typeof tenantId !== 'string' || tenantId.trim() === '') {
    throw new RlsConfigurationError(
      'MISSING_TENANT_ID',
      'tenantId must be a non-empty string for rate limiting',
    );
  }
  if (typeof subjectId !== 'string' || subjectId.trim() === '') {
    throw new RlsConfigurationError(
      'INVALID_RATE_LIMIT_CONFIG',
      'subjectId must be a non-empty string for rate limiting',
    );
  }

  const functionName = options.functionName ?? DEFAULT_RATE_LIMIT_FUNCTION;
  if (!FUNCTION_NAME_PATTERN.test(functionName)) {
    throw new RlsConfigurationError(
      'INVALID_FUNCTION_NAME',
      `Invalid rate-limit function name: must match ${FUNCTION_NAME_PATTERN.source}`,
    );
  }

  const failClosed = options.failClosed ?? true;
  const windowStart = getWindowStart(config.window, options.now ?? new Date());

  try {
    const result = await client.query<{ count: unknown }>(
      `SELECT ${functionName}($1::uuid, $2::text, $3::text, $4::timestamptz) AS count`,
      [tenantId.trim(), subjectId.trim(), config.action.trim(), windowStart.toISOString()],
    );

    const rawCount = result.rows[0]?.count;
    const count =
      typeof rawCount === 'number'
        ? rawCount
        : typeof rawCount === 'string' && /^\d+$/.test(rawCount)
          ? Number.parseInt(rawCount, 10)
          : Number.NaN;

    if (!Number.isFinite(count) || count < 1) {
      return {
        limited: failClosed,
        count: null,
        limit: config.limit,
        windowStart,
        degraded: true,
      };
    }

    return {
      limited: count > config.limit,
      count,
      limit: config.limit,
      windowStart,
      degraded: false,
    };
  } catch {
    return {
      limited: failClosed,
      count: null,
      limit: config.limit,
      windowStart,
      degraded: true,
    };
  }
}
