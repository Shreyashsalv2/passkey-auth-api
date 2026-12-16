import type { RequestHandler } from 'express';
import type { Config } from '../config.js';
import { AppError } from '../errors.js';

/**
 * Strict CORS plus a CSRF guard.
 *
 * - Only origins on the allow-list (the app's own origin plus ALLOWED_ORIGINS) get CORS
 *   headers; any other cross-origin preflight is refused with 403.
 * - State-changing requests (POST, PUT, PATCH, DELETE) that carry an Origin header from
 *   anywhere else are rejected. This backs up the SameSite=Strict refresh cookie.
 */
export function originGuard(config: Config, extraOrigins: string[] = []): RequestHandler {
  const allowed = new Set([config.origin, ...extraOrigins]);
  return (req, res, next) => {
    const origin = req.get('origin');
    res.vary('Origin');
    if (!origin) return next();

    const ok = allowed.has(origin);
    if (ok) {
      res.set('Access-Control-Allow-Origin', origin);
      res.set('Access-Control-Allow-Credentials', 'true');
    }
    if (req.method === 'OPTIONS') {
      if (!ok) return next(new AppError(403, 'origin_not_allowed', 'Origin not allowed'));
      res.set('Access-Control-Allow-Methods', 'GET, POST, DELETE');
      res.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.set('Access-Control-Max-Age', '600');
      res.status(204).end();
      return;
    }
    if (!ok && !['GET', 'HEAD'].includes(req.method)) {
      return next(new AppError(403, 'origin_not_allowed', 'Origin not allowed'));
    }
    next();
  };
}
