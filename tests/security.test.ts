import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { MemoryStore } from '../src/store/memory.js';
import { makeHarness } from './helpers/harness.js';

describe('HTTP hardening', () => {
  it('sets security headers and hides the framework', async () => {
    const { app } = await makeHarness();
    const res = await request(app).get('/api/health').expect(200);
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['content-security-policy']).toContain("default-src 'self'");
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('rate-limits the sign-in routes per client', async () => {
    const { app } = await makeHarness({ authRateLimit: { windowMs: 60_000, limit: 3 } });
    for (let i = 0; i < 3; i++) await request(app).post('/api/auth/login/options').send({}).expect(200);
    const res = await request(app).post('/api/auth/login/options').send({});
    expect(res.status).toBe(429);
    expect(res.body.error.code).toBe('rate_limited');
    expect(res.headers['ratelimit-policy']).toBeDefined();
    // Non-auth routes are unaffected.
    await request(app).get('/api/health').expect(200);
  });

  it('rejects state-changing requests from other origins (CSRF)', async () => {
    const { app } = await makeHarness();
    const res = await request(app).post('/api/auth/refresh').set('Origin', 'https://evil.example');
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('origin_not_allowed');
  });

  it('answers CORS preflight only for allowed origins', async () => {
    const { app } = await makeHarness();
    const bad = await request(app).options('/api/me').set('Origin', 'https://evil.example');
    expect(bad.status).toBe(403);
    expect(bad.headers['access-control-allow-origin']).toBeUndefined();
    const good = await request(app).options('/api/me').set('Origin', 'http://localhost:3000');
    expect(good.status).toBe(204);
    expect(good.headers['access-control-allow-origin']).toBe('http://localhost:3000');
  });

  it('rejects unknown fields instead of ignoring them', async () => {
    const { app } = await makeHarness();
    const res = await request(app).post('/api/auth/register/options').send({ username: 'alice', isAdmin: true });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_request');
  });

  it('rejects oversized and malformed bodies', async () => {
    const { app } = await makeHarness();
    const big = await request(app).post('/api/auth/register/options').send({ username: 'x'.repeat(20_000) });
    expect(big.status).toBe(413);
    const bad = await request(app).post('/api/auth/register/options').set('Content-Type', 'application/json').send('{"username":');
    expect(bad.status).toBe(400);
    expect(bad.body.error.code).toBe('invalid_json');
  });

  it('uses one error format, including for unknown routes', async () => {
    const { app } = await makeHarness();
    const res = await request(app).get('/api/nope').expect(404);
    expect(res.body).toEqual({ error: { code: 'not_found', message: 'Route not found' } });
  });

  it('publishes an OpenAPI document', async () => {
    const { app } = await makeHarness();
    const res = await request(app).get('/api/openapi.json').expect(200);
    expect(res.body.openapi).toBe('3.1.0');
    expect(Object.keys(res.body.paths)).toContain('/api/auth/login/verify');
  });
});

describe('MemoryStore challenges', () => {
  const challenge = (expiresAt: number) => ({ challenge: 'c', purpose: 'authentication' as const, expiresAt });

  it('returns a challenge once, then forgets it', async () => {
    const s = new MemoryStore(() => 0);
    await s.putChallenge('h', challenge(10));
    expect(await s.takeChallenge('h')).toBeDefined();
    expect(await s.takeChallenge('h')).toBeUndefined();
  });

  it('does not return expired challenges', async () => {
    let t = 0;
    const s = new MemoryStore(() => t);
    await s.putChallenge('h', challenge(10));
    t = 10;
    expect(await s.takeChallenge('h')).toBeUndefined();
  });

  it('caps the number of pending challenges', async () => {
    const s = new MemoryStore(() => 0);
    for (let i = 0; i < 10_001; i++) await s.putChallenge(`h${i}`, challenge(100));
    expect(await s.takeChallenge('h0')).toBeUndefined(); // oldest evicted
    expect(await s.takeChallenge('h10000')).toBeDefined();
  });
});
