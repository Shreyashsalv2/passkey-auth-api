import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import type { Config } from '../config.js';
import { AppError } from '../errors.js';
import type { TokenService } from './tokens.js';

declare module 'express-serve-static-core' {
  interface Request {
    userId?: string;
  }
}

/** Requires a valid `Authorization: Bearer <access token>` header. */
export function requireAuth(tokens: TokenService): RequestHandler {
  return async (req: Request, _res: Response, next: NextFunction) => {
    try {
      const header = req.get('authorization') ?? '';
      const match = /^Bearer ([A-Za-z0-9_.-]+)$/.exec(header);
      if (!match?.[1]) throw new AppError(401, 'missing_token', 'Bearer access token required');
      req.userId = await tokens.verifyAccessToken(match[1]);
      next();
    } catch (err) {
      next(err);
    }
  };
}

/** Per-IP limit on the sign-in routes, to slow down enumeration and brute force. */
export function authRateLimiter(config: Config): RequestHandler {
  return rateLimit({
    windowMs: config.authRateLimit.windowMs,
    limit: config.authRateLimit.limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (_req, res) => {
      res.status(429).json({ error: { code: 'rate_limited', message: 'Too many requests, try again later' } });
    },
  });
}

/** Wraps an async handler so rejected promises reach the error handler. */
export function asyncHandler(fn: (req: Request, res: Response) => Promise<void>): RequestHandler {
  return (req, res, next) => {
    fn(req, res).catch(next);
  };
}
