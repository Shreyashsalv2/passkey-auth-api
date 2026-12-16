import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { makeHarness, signIn, signUp } from './helpers/harness.js';

const bearer = (t: string) => ({ Authorization: `Bearer ${t}` });

describe('managing passkeys', () => {
  it('lists passkeys without exposing public keys or counters', async () => {
    const { app } = await makeHarness();
    const { accessToken } = await signUp(app, 'alice');
    const res = await request(app).get('/api/me/passkeys').set(bearer(accessToken)).expect(200);
    expect(res.body.passkeys).toHaveLength(1);
    const [p] = res.body.passkeys;
    expect(Object.keys(p).sort()).toEqual(['backedUp', 'createdAt', 'deviceType', 'id', 'lastUsedAt', 'transports']);
  });

  it('adds a second passkey, then removes one', async () => {
    const { app } = await makeHarness();
    const { accessToken, auth } = await signUp(app, 'bob');
    const opt = await request(app).post('/api/me/passkeys/options').set(bearer(accessToken)).expect(200);
    // Existing passkey is excluded so the same authenticator is not registered twice.
    expect(opt.body.options.excludeCredentials).toHaveLength(1);
    const response = auth.create(opt.body.options);
    await request(app).post('/api/me/passkeys/verify').set(bearer(accessToken)).send({ flowId: opt.body.flowId, response }).expect(201);

    const list = await request(app).get('/api/me/passkeys').set(bearer(accessToken)).expect(200);
    expect(list.body.passkeys).toHaveLength(2);

    // The new passkey can sign in.
    expect((await signIn(app, auth, 'bob', { credentialIndex: 1 })).res.status).toBe(200);

    await request(app).delete(`/api/me/passkeys/${list.body.passkeys[0].id}`).set(bearer(accessToken)).expect(204);
    const after = await request(app).get('/api/me/passkeys').set(bearer(accessToken)).expect(200);
    expect(after.body.passkeys).toHaveLength(1);
  });

  it('refuses to remove the last passkey', async () => {
    const { app } = await makeHarness();
    const { accessToken, auth } = await signUp(app, 'carol');
    const id = auth.credentials[0]!.id.toString('base64url');
    const res = await request(app).delete(`/api/me/passkeys/${id}`).set(bearer(accessToken));
    expect(res.status).toBe(409);
    expect(res.body.error.code).toBe('last_passkey');
  });

  it("returns 404 for someone else's passkey", async () => {
    const { app } = await makeHarness();
    const { accessToken } = await signUp(app, 'dave');
    const { auth: erinAuth } = await signUp(app, 'erin');
    const erinKey = erinAuth.credentials[0]!.id.toString('base64url');
    await request(app).delete(`/api/me/passkeys/${erinKey}`).set(bearer(accessToken)).expect(404);
  });

  it("will not finish another user's add-passkey flow", async () => {
    const { app } = await makeHarness();
    const frank = await signUp(app, 'frank');
    const grace = await signUp(app, 'grace');
    const opt = await request(app).post('/api/me/passkeys/options').set(bearer(frank.accessToken)).expect(200);
    const response = grace.auth.create(opt.body.options);
    const res = await request(app).post('/api/me/passkeys/verify').set(bearer(grace.accessToken)).send({ flowId: opt.body.flowId, response });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_flow');
  });
});
