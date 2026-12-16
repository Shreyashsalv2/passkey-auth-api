import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { makeHarness, ORIGIN, RP_ID, signIn, signUp } from './helpers/harness.js';
import { SoftAuthenticator } from './helpers/softAuthenticator.js';

describe('passkey sign-in', () => {
  it('signs in with a username', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'alice');
    const { res, cookie } = await signIn(app, auth, 'alice');
    expect(res.status).toBe(200);
    expect(res.body.user.username).toBe('alice');
    expect(cookie).toBeTruthy();
  });

  it('signs in without a username (discoverable passkey)', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'bob');
    const { res, options } = await signIn(app, auth);
    expect(options.allowCredentials).toEqual([]);
    expect(res.status).toBe(200);
    expect(res.body.user.username).toBe('bob');
  });

  it('does not reveal whether a username exists', async () => {
    const { app } = await makeHarness();
    await signUp(app, 'carol');
    const unknown = await request(app).post('/api/auth/login/options').send({ username: 'nobody' });
    expect(unknown.status).toBe(200);
    expect(Object.keys(unknown.body).sort()).toEqual(['flowId', 'options']);
    expect(unknown.body.options.allowCredentials).toEqual([]);
  });

  it('records the last-used time after sign-in', async () => {
    const h = await makeHarness();
    const { auth, res } = await signUp(h.app, 'dave');
    h.advance(1000);
    await signIn(h.app, auth, 'dave');
    const [passkey] = await h.store.listPasskeys(res.body.user.id);
    expect(passkey?.lastUsedAt).toBe(h.clock.t);
  });

  it('rejects a tampered signature', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'erin');
    const { res } = await signIn(app, auth, 'erin', { tamper: true });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('authentication_failed');
  });

  it('rejects an assertion made for another origin (phishing site)', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'frank');
    const { res } = await signIn(app, auth, 'frank', { origin: 'https://login-example.evil' });
    expect(res.status).toBe(401);
  });

  it('rejects an assertion for the wrong challenge', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'grace');
    const { res } = await signIn(app, auth, 'grace', { challenge: 'AAAAAAAAAAAAAAAAAAAAAA' });
    expect(res.status).toBe(401);
  });

  it('rejects an unknown credential', async () => {
    const { app } = await makeHarness();
    await signUp(app, 'heidi');
    const stranger = new SoftAuthenticator(RP_ID, ORIGIN);
    stranger.create({ challenge: 'x', user: { id: 'eA' } });
    const { res } = await signIn(app, stranger);
    expect(res.status).toBe(401);
  });

  it("rejects another user's passkey on a username-bound sign-in", async () => {
    const { app } = await makeHarness();
    await signUp(app, 'ivan');
    const { auth: judyAuth } = await signUp(app, 'judy');
    const { res } = await signIn(app, judyAuth, 'ivan');
    expect(res.status).toBe(401);
  });

  it('rejects a signature counter that goes backwards (cloned authenticator)', async () => {
    const { app } = await makeHarness();
    const auth = new SoftAuthenticator(RP_ID, ORIGIN, { counterStep: 1 });
    await signUp(app, 'mallory', auth);
    expect((await signIn(app, auth, 'mallory', { counter: 10 })).res.status).toBe(200);
    expect((await signIn(app, auth, 'mallory', { counter: 5 })).res.status).toBe(401);
  });

  it('cannot replay a sign-in flow', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'oscar');
    const opt = await request(app).post('/api/auth/login/options').send({ username: 'oscar' });
    const response = auth.get(opt.body.options);
    await request(app).post('/api/auth/login/verify').send({ flowId: opt.body.flowId, response }).expect(200);
    const replay = await request(app).post('/api/auth/login/verify').send({ flowId: opt.body.flowId, response });
    expect(replay.status).toBe(400);
    expect(replay.body.error.code).toBe('invalid_flow');
  });

  it('will not accept a registration flow id for sign-in', async () => {
    const { app } = await makeHarness();
    const { auth } = await signUp(app, 'peggy');
    const reg = await request(app).post('/api/auth/register/options').send({ username: 'other' });
    const response = auth.get(reg.body.options);
    const res = await request(app).post('/api/auth/login/verify').send({ flowId: reg.body.flowId, response });
    expect(res.status).toBe(400);
  });
});
