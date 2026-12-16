import request from 'supertest';
import type { Express } from 'express';
import { createApp } from '../../src/app.js';
import type { Config } from '../../src/config.js';
import { MemoryStore } from '../../src/store/memory.js';
import { SoftAuthenticator } from './softAuthenticator.js';

export const ORIGIN = 'http://localhost:3000';
export const RP_ID = 'localhost';

export interface Harness {
  app: Express;
  store: MemoryStore;
  clock: { t: number };
  advance(ms: number): void;
}

export async function makeHarness(config: Partial<Config> = {}): Promise<Harness> {
  const clock = { t: Date.UTC(2026, 0, 1) };
  const now = () => clock.t;
  const store = new MemoryStore(now);
  const app = await createApp({
    env: { ORIGIN, NODE_ENV: 'test' },
    store,
    now,
    config: { authRateLimit: { windowMs: 60_000, limit: 1000 }, ...config },
  });
  return { app, store, clock, advance: (ms) => (clock.t += ms) };
}

/** Pulls the refresh_token value out of a Set-Cookie header. */
export function refreshCookie(res: request.Response): string | undefined {
  const raw = res.headers['set-cookie'] as unknown as string[] | undefined;
  const line = raw?.find((c) => c.startsWith('refresh_token='));
  const value = line?.split(';')[0]?.slice('refresh_token='.length);
  return value || undefined;
}

/** Full sign-up: options -> authenticator.create -> verify. */
export async function signUp(app: Express, username: string, auth = new SoftAuthenticator(RP_ID, ORIGIN)) {
  const opt = await request(app).post('/api/auth/register/options').send({ username }).expect(200);
  const response = auth.create(opt.body.options);
  const res = await request(app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response });
  return { res, auth, accessToken: res.body.accessToken as string, cookie: refreshCookie(res) };
}

export async function signIn(app: Express, auth: SoftAuthenticator, username?: string, overrides = {}) {
  const opt = await request(app).post('/api/auth/login/options').send(username ? { username } : {}).expect(200);
  const response = auth.get(opt.body.options, overrides);
  const res = await request(app).post('/api/auth/login/verify').send({ flowId: opt.body.flowId, response });
  return { res, accessToken: res.body.accessToken as string, cookie: refreshCookie(res), options: opt.body.options };
}
