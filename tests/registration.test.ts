import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { makeHarness, ORIGIN, RP_ID, signUp } from './helpers/harness.js';
import { SoftAuthenticator } from './helpers/softAuthenticator.js';

describe('passkey registration', () => {
  it('creates an account and starts a session', async () => {
    const { app } = await makeHarness();
    const { res, cookie } = await signUp(app, 'alice');
    expect(res.status).toBe(201);
    expect(res.body.user.username).toBe('alice');
    expect(res.body.tokenType).toBe('Bearer');
    expect(res.body.accessToken.split('.')).toHaveLength(3);
    expect(cookie).toBeTruthy();
    const setCookie = String(res.headers['set-cookie']);
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/SameSite=Strict/);
    expect(setCookie).toMatch(/Path=\/api\/auth/);
  });

  it('returns options that require a discoverable credential and no attestation', async () => {
    const { app } = await makeHarness();
    const res = await request(app).post('/api/auth/register/options').send({ username: 'bob' }).expect(200);
    expect(res.body.flowId).toMatch(/^[0-9a-f-]{36}$/);
    expect(res.body.options.rp.id).toBe(RP_ID);
    expect(res.body.options.attestation).toBe('none');
    expect(res.body.options.authenticatorSelection.residentKey).toBe('required');
    // The WebAuthn user handle is random, never the username.
    expect(Buffer.from(res.body.options.user.id, 'base64url').toString()).not.toContain('bob');
  });

  it('normalises usernames and rejects taken ones', async () => {
    const { app } = await makeHarness();
    await signUp(app, 'carol');
    const res = await request(app).post('/api/auth/register/options').send({ username: '  CAROL ' });
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('username_taken');
  });

  it('rejects invalid usernames with a validation error', async () => {
    const { app } = await makeHarness();
    for (const username of ['ab', 'a'.repeat(33), 'bad name', '<script>']) {
      const res = await request(app).post('/api/auth/register/options').send({ username });
      expect(res.status).toBe(400);
      expect(res.body.error.code).toBe('invalid_request');
    }
  });

  it('rejects a response signed for a different origin', async () => {
    const { app } = await makeHarness();
    const opt = await request(app).post('/api/auth/register/options').send({ username: 'dave' });
    const response = new SoftAuthenticator(RP_ID, ORIGIN).create(opt.body.options, { origin: 'https://evil.example' });
    const res = await request(app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('registration_failed');
  });

  it('rejects a response for a different RP ID', async () => {
    const { app } = await makeHarness();
    const opt = await request(app).post('/api/auth/register/options').send({ username: 'erin' });
    const response = new SoftAuthenticator(RP_ID, ORIGIN).create(opt.body.options, { rpId: 'evil.example' });
    const res = await request(app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response });
    expect(res.status).toBe(400);
  });

  it('rejects a response that answers a different challenge', async () => {
    const { app } = await makeHarness();
    const opt = await request(app).post('/api/auth/register/options').send({ username: 'frank' });
    const response = new SoftAuthenticator(RP_ID, ORIGIN).create(opt.body.options, { challenge: 'AAAAAAAAAAAAAAAAAAAAAA' });
    const res = await request(app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response });
    expect(res.status).toBe(400);
  });

  it('accepts each challenge only once', async () => {
    const { app } = await makeHarness();
    const opt = await request(app).post('/api/auth/register/options').send({ username: 'grace' });
    const response = new SoftAuthenticator(RP_ID, ORIGIN).create(opt.body.options);
    await request(app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response }).expect(201);
    const replay = await request(app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response });
    expect(replay.status).toBe(400);
    expect(replay.body.error.code).toBe('invalid_flow');
  });

  it('expires challenges after the configured TTL', async () => {
    const h = await makeHarness();
    const opt = await request(h.app).post('/api/auth/register/options').send({ username: 'heidi' });
    const response = new SoftAuthenticator(RP_ID, ORIGIN).create(opt.body.options);
    h.advance(5 * 60 * 1000 + 1);
    const res = await request(h.app).post('/api/auth/register/verify').send({ flowId: opt.body.flowId, response });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_flow');
  });

  it('does not let two open sign-ups claim the same username', async () => {
    const { app } = await makeHarness();
    const a = await request(app).post('/api/auth/register/options').send({ username: 'ivan' });
    const b = await request(app).post('/api/auth/register/options').send({ username: 'ivan' });
    const auth = new SoftAuthenticator(RP_ID, ORIGIN);
    await request(app).post('/api/auth/register/verify').send({ flowId: a.body.flowId, response: auth.create(a.body.options) }).expect(201);
    const second = await request(app).post('/api/auth/register/verify').send({ flowId: b.body.flowId, response: auth.create(b.body.options) });
    expect(second.status).toBe(409);
  });
});
