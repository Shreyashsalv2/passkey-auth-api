import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { AppError } from '../errors.js';
import { asyncHandler, requireAuth } from '../security/middleware.js';
import { passkeyIdParam, registerVerifyBody } from '../security/validation.js';
import type { AuthDeps } from './auth.js';

/** Endpoints for the signed-in user. Every route requires a valid access token. */
export function meRouter(deps: AuthDeps): Router {
  const { config, store, tokens, now } = deps;
  const router = Router();
  router.use(requireAuth(tokens));

  const currentUser = async (userId: string | undefined) => {
    const user = userId ? await store.getUserById(userId) : undefined;
    if (!user) throw new AppError(401, 'invalid_token', 'Account no longer exists');
    return user;
  };

  router.get(
    '/',
    asyncHandler(async (req, res) => {
      const user = await currentUser(req.userId);
      const passkeys = await store.listPasskeys(user.id);
      res.json({ id: user.id, username: user.username, createdAt: new Date(user.createdAt).toISOString(), passkeyCount: passkeys.length });
    }),
  );

  router.get(
    '/passkeys',
    asyncHandler(async (req, res) => {
      const user = await currentUser(req.userId);
      const passkeys = await store.listPasskeys(user.id);
      // Public keys and counters stay on the server; the client only needs metadata.
      res.json({
        passkeys: passkeys.map((p) => ({
          id: p.id,
          deviceType: p.deviceType,
          backedUp: p.backedUp,
          transports: p.transports ?? [],
          createdAt: new Date(p.createdAt).toISOString(),
          lastUsedAt: p.lastUsedAt ? new Date(p.lastUsedAt).toISOString() : null,
        })),
      });
    }),
  );

  // Add another passkey (e.g. a phone) to the signed-in account.
  router.post(
    '/passkeys/options',
    asyncHandler(async (req, res) => {
      const user = await currentUser(req.userId);
      const existing = await store.listPasskeys(user.id);
      const options = await generateRegistrationOptions({
        rpName: config.rpName,
        rpID: config.rpId,
        userName: user.username,
        userID: Buffer.from(user.webauthnUserId, 'base64url'),
        attestationType: 'none',
        excludeCredentials: existing.map((p) => ({ id: p.id, transports: p.transports })),
        authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
        timeout: config.challengeTtlMs,
      });
      const flowId = randomUUID();
      await store.putChallenge(flowId, {
        challenge: options.challenge,
        purpose: 'registration',
        userId: user.id,
        expiresAt: now() + config.challengeTtlMs,
      });
      res.json({ flowId, options });
    }),
  );

  router.post(
    '/passkeys/verify',
    asyncHandler(async (req, res) => {
      const user = await currentUser(req.userId);
      const { flowId, response } = registerVerifyBody.parse(req.body);
      const pending = await store.takeChallenge(flowId);
      // The flow must have been started by this same user.
      if (!pending || pending.purpose !== 'registration' || pending.userId !== user.id) {
        throw new AppError(400, 'invalid_flow', 'Registration flow expired or already used');
      }
      let verification;
      try {
        verification = await verifyRegistrationResponse({
          response: response as RegistrationResponseJSON,
          expectedChallenge: pending.challenge,
          expectedOrigin: config.origin,
          expectedRPID: config.rpId,
          requireUserVerification: false,
        });
      } catch {
        throw new AppError(400, 'registration_failed', 'Passkey registration could not be verified');
      }
      if (!verification.verified) throw new AppError(400, 'registration_failed', 'Passkey registration could not be verified');
      const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
      if (await store.getPasskey(credential.id)) throw new AppError(409, 'credential_exists', 'This passkey is already registered');
      await store.addPasskey({
        id: credential.id,
        userId: user.id,
        publicKey: credential.publicKey,
        counter: credential.counter,
        transports: credential.transports,
        deviceType: credentialDeviceType,
        backedUp: credentialBackedUp,
        createdAt: now(),
      });
      res.status(201).json({ id: credential.id });
    }),
  );

  router.delete(
    '/passkeys/:id',
    asyncHandler(async (req, res) => {
      const user = await currentUser(req.userId);
      const { id } = passkeyIdParam.parse(req.params);
      const passkey = await store.getPasskey(id);
      // Someone else's passkey gets the same 404 as a missing one (no ownership oracle).
      if (!passkey || passkey.userId !== user.id) throw new AppError(404, 'passkey_not_found', 'Passkey not found');
      const all = await store.listPasskeys(user.id);
      if (all.length <= 1) {
        throw new AppError(409, 'last_passkey', 'Cannot remove your only passkey; add another one first');
      }
      await store.deletePasskey(id);
      res.status(204).end();
    }),
  );

  return router;
}
