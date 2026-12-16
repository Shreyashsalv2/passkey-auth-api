import { decodeJwt, decodeProtectedHeader } from 'jose';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { makeHarness, refreshCookie, signUp } from './helpers/harness.js';

const refresh = (app: Parameters<typeof request>[0], cookie?: string) =>
  request(app).post('/api/auth/refresh').set('Cookie', cookie ? [`refresh_token=${cookie}`] : []);

describe('access tokens', () => {
  it('are short-lived ES256 JWTs with issuer, audience and type', async () => {
    const { app } = await makeHarness();
    const { accessToken, res } = await signUp(app, 'alice');
    const header = decodeProtectedHeader(accessToken);
    const claims = decodeJwt(accessToken);
    expect(header.alg).toBe('ES256');
    expect(header.typ).toBe('at+jwt');
    expect(claims.sub).toBe(res.body.user.id);
    expect(claims.iss).toBe('http://localhost:3000');
    expect(claims.aud).toBe('passkey-auth-api');
    expect(claims.exp! - claims.iat!).toBe(15 * 60);
    // No personal data in the token.
    expect(JSON.stringify(claims)).not.toContain('alice');
  });

  it('are verifiable with the published JWKS', async () => {
    const { app } = await makeHarness();
    const { accessToken } = await signUp(app, 'bob');
    const jwks = await request(app).get('/api/.well-known/jwks.json').expect(200);
    expect(jwks.body.keys).toHaveLength(1);
    expect(jwks.body.keys[0].kid).toBe(decodeProtectedHeader(accessToken).kid);
    expect(jwks.body.keys[0].d).toBeUndefined(); // private part never published
  });

  it('protect /api/me', async () => {
    const { app } = await makeHarness();
    const { accessToken } = await signUp(app, 'carol');
    await request(app).get('/api/me').expect(401);
    await request(app).get('/api/me').set('Authorization', 'Bearer not.a.jwt').expect(401);
    const me = await request(app).get('/api/me').set('Authorization', `Bearer ${accessToken}`).expect(200);
    expect(me.body.username).toBe('carol');
    expect(me.body.passkeyCount).toBe(1);
  });

  it('are rejected after they expire', async () => {
    const h = await makeHarness();
    const { accessToken } = await signUp(h.app, 'dave');
    h.advance(15 * 60 * 1000 + 1000);
    const res = await request(h.app).get('/api/me').set('Authorization', `Bearer ${accessToken}`);
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('invalid_token');
  });

  it('are rejected if signed by a different key', async () => {
    const a = await makeHarness();
    const b = await makeHarness();
    const { accessToken } = await signUp(a.app, 'erin');
    await request(b.app).get('/api/me').set('Authorization', `Bearer ${accessToken}`).expect(401);
  });

  it('reject alg=none tokens', async () => {
    const { app, } = await makeHarness();
    const { accessToken } = await signUp(app, 'frank');
    const [, payload] = accessToken.split('.');
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'at+jwt' })).toString('base64url');
    await request(app).get('/api/me').set('Authorization', `Bearer ${header}.${payload}.`).expect(401);
  });
});

describe('refresh tokens', () => {
  it('rotate on every use', async () => {
    const { app } = await makeHarness();
    const { cookie } = await signUp(app, 'grace');
    const r1 = await refresh(app, cookie).expect(200);
    const next = refreshCookie(r1);
    expect(next).toBeTruthy();
    expect(next).not.toBe(cookie);
    expect(r1.body.user.username).toBe('grace');
    await refresh(app, next).expect(200);
  });

  it('revoke the whole session when an old token is reused', async () => {
    const { app } = await makeHarness();
    const { cookie: stolen } = await signUp(app, 'heidi');
    const legit = refreshCookie(await refresh(app, stolen).expect(200));
    // Attacker replays the old token: rejected, and the family is revoked...
    const replay = await refresh(app, stolen);
    expect(replay.status).toBe(401);
    expect(replay.body.error.code).toBe('refresh_token_reused');
    // ...so the real user's newer token stops working too.
    await refresh(app, legit).expect(401);
  });

  it('are only stored as hashes', async () => {
    const h = await makeHarness();
    const { cookie } = await signUp(h.app, 'ivan');
    const { sha256 } = await import('../src/security/tokens.js');
    expect(await h.store.getRefreshToken(cookie!)).toBeUndefined();
    expect(await h.store.getRefreshToken(sha256(cookie!))).toBeDefined();
  });

  it('expire', async () => {
    const h = await makeHarness();
    const { cookie } = await signUp(h.app, 'judy');
    h.advance(7 * 24 * 60 * 60 * 1000 + 1);
    await refresh(h.app, cookie).expect(401);
  });

  it('are required', async () => {
    const { app } = await makeHarness();
    const res = await refresh(app).expect(401);
    expect(res.body.error.code).toBe('missing_refresh_token');
  });

  it('stop working after logout', async () => {
    const { app } = await makeHarness();
    const { cookie } = await signUp(app, 'kim');
    const out = await request(app).post('/api/auth/logout').set('Cookie', [`refresh_token=${cookie}`]).expect(204);
    expect(String(out.headers['set-cookie'])).toMatch(/refresh_token=;/);
    await refresh(app, cookie).expect(401);
  });
});
