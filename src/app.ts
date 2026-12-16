import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import helmet from 'helmet';
import { loadConfig, type Config } from './config.js';
import { errorHandler, notFound } from './errors.js';
import { openApiSpec } from './openapi.js';
import { authRouter } from './routes/auth.js';
import { meRouter } from './routes/me.js';
import { originGuard } from './security/origin.js';
import { loadKeys, TokenService, type KeyMaterial } from './security/tokens.js';
import { MemoryStore } from './store/memory.js';
import type { Store } from './store/types.js';

export interface AppOptions {
  config?: Partial<Config>;
  store?: Store;
  keys?: KeyMaterial;
  now?: () => number;
  env?: NodeJS.ProcessEnv;
}

const publicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

export async function createApp(opts: AppOptions = {}): Promise<Express> {
  const env = opts.env ?? process.env;
  const config = loadConfig(env, opts.config);
  const now = opts.now ?? Date.now;
  const store = opts.store ?? new MemoryStore(now);
  const keys = opts.keys ?? (await loadKeys(env));
  const tokens = new TokenService(config, keys, store, now);
  const deps = { config, store, tokens, now };
  const extraOrigins = (env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);

  const app = express();
  app.disable('x-powered-by');
  // Behind one proxy (Vercel / a load balancer): use its X-Forwarded-For for rate limiting.
  app.set('trust proxy', 1);

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'self'"],
        },
      },
      strictTransportSecurity: config.secureCookies ? { maxAge: 63072000, includeSubDomains: true } : false,
      referrerPolicy: { policy: 'no-referrer' },
    }),
  );
  app.use('/api', originGuard(config, extraOrigins));
  app.use('/api', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  app.use(express.json({ limit: '16kb', strict: true }));
  app.use(cookieParser());

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', storage: 'memory', rpId: config.rpId });
  });
  app.get('/api/.well-known/jwks.json', (_req, res) => {
    res.set('Cache-Control', 'public, max-age=300');
    res.json({ keys: [keys.publicJwk] });
  });
  app.get('/api/openapi.json', (_req, res) => {
    res.json(openApiSpec(config.origin));
  });
  app.use('/api/auth', authRouter(deps));
  app.use('/api/me', meRouter(deps));

  // Local development serves the demo page; on Vercel, public/ is served by the CDN.
  app.use(express.static(publicDir, { index: 'index.html', extensions: ['html'] }));

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
