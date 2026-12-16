import type { ErrorRequestHandler, RequestHandler } from 'express';
import { ZodError } from 'zod';

/** An error that is safe to show to the client, with a stable machine-readable code. */
export class AppError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export const notFound: RequestHandler = (_req, _res, next) => {
  next(new AppError(404, 'not_found', 'Route not found'));
};

/**
 * One error format for every failure: { error: { code, message } }.
 * Unknown errors become a generic 500 so stack traces and internals never leak.
 */
export const errorHandler: ErrorRequestHandler = (err, _req, res, _next) => {
  if (err instanceof AppError) {
    res.status(err.status).json({ error: { code: err.code, message: err.message } });
    return;
  }
  if (err instanceof ZodError) {
    const issues = err.issues.map((i) => ({ path: i.path.join('.'), message: i.message }));
    res.status(400).json({ error: { code: 'invalid_request', message: 'Request validation failed', issues } });
    return;
  }
  // body-parser errors carry a status and a type
  const status = typeof err?.status === 'number' ? err.status : 500;
  if (err?.type === 'entity.too.large') {
    res.status(413).json({ error: { code: 'payload_too_large', message: 'Request body too large' } });
    return;
  }
  if (err?.type === 'entity.parse.failed') {
    res.status(400).json({ error: { code: 'invalid_json', message: 'Malformed JSON body' } });
    return;
  }
  if (status >= 500 && process.env.NODE_ENV !== 'test') console.error(err);
  res.status(status >= 400 && status < 500 ? status : 500).json({
    error: { code: status >= 500 ? 'internal_error' : 'bad_request', message: status >= 500 ? 'Internal server error' : 'Bad request' },
  });
};
