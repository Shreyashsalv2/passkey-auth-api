import { randomBytes, randomUUID } from 'node:crypto';
import { Router, type CookieOptions, type Response } from 'express';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { Config } from '../config.js';
import { AppError } from '../errors.js';
import { asyncHandler, authRateLimiter } from '../security/middleware.js';
import type { TokenService } from '../security/tokens.js';
import { loginOptionsBody, loginVerifyBody, registerOptionsBody, registerVerifyBody } from '../security/validation.js';
import type { Store } from '../store/types.js';

export const REFRESH_COOKIE = 'refresh_token';

export interface AuthDeps {
  config: Config;
  store: Store;
  tokens: TokenService;
  now: () => number;
}

export function refreshCookieOptions(config: Config): CookieOptions {
  return {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: 'strict',
    path: '/api/auth',
    maxAge: config.refreshTokenTtlSeconds * 1000,
  };
}

/** Issues an access token in the body and a rotating refresh token in an httpOnly cookie. */
export async function startSession(deps: AuthDeps, res: Response, user: { id: string; username: string }) {
  const accessToken = await deps.tokens.issueAccessToken(user.id);
  const refreshToken = await deps.tokens.issueRefreshToken(user.id);
  res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions(deps.config));
  return {
    accessToken,
    tokenType: 'Bearer',
    expiresIn: deps.config.accessTokenTtlSeconds,
    user: { id: user.id, username: user.username },
  };
}

const authFailed = () => new AppError(401, 'authentication_failed', 'Passkey authentication failed');

export function authRouter(deps: AuthDeps): Router {
  const { config, store, tokens, now } = deps;
  const router = Router();
  router.use(authRateLimiter(config));

  // ---- Registration (sign-up with a new passkey) ---------------------------------
  router.post(
    '/register/options',
    asyncHandler(async (req, res) => {
      const { username } = registerOptionsBody.parse(req.body);
      if (await store.getUserByUsername(username)) {
        throw new AppError(409, 'username_taken', 'That username is already registered');
      }
      // A random user handle, so the authenticator never stores the username as the ID.
      const webauthnUserId = randomBytes(32);
      const options = await generateRegistrationOptions({
        rpName: config.rpName,
        rpID: config.rpId,
        userName: username,
        userID: webauthnUserId,
        attestationType: 'none',
        authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
        timeout: config.challengeTtlMs,
      });
      const flowId = randomUUID();
      await store.putChallenge(flowId, {
        challenge: options.challenge,
        purpose: 'registration',
        username,
        webauthnUserId: Buffer.from(webauthnUserId).toString('base64url'),
        expiresAt: now() + config.challengeTtlMs,
      });
      res.json({ flowId, options });
    }),
  );

  router.post(
    '/register/verify',
    asyncHandler(async (req, res) => {
      const { flowId, response } = registerVerifyBody.parse(req.body);
      const pending = await store.takeChallenge(flowId);
      if (!pending || pending.purpose !== 'registration' || !pending.username || !pending.webauthnUserId) {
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

      // Re-check: another flow may have claimed the username while this one was open.
      if (await store.getUserByUsername(pending.username)) {
        throw new AppError(409, 'username_taken', 'That username is already registered');
      }
      const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
      if (await store.getPasskey(credential.id)) {
        throw new AppError(409, 'credential_exists', 'This passkey is already registered');
      }
      const user = { id: randomUUID(), username: pending.username, webauthnUserId: pending.webauthnUserId, createdAt: now() };
      await store.createUser(user);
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
      res.status(201).json(await startSession(deps, res, user));
    }),
  );

  // ---- Authentication (sign-in with an existing passkey) -------------------------
  router.post(
    '/login/options',
    asyncHandler(async (req, res) => {
      const { username } = loginOptionsBody.parse(req.body ?? {});
      // With a username we list that user's credentials. An unknown username gets the
      // same response shape with an empty list, so the endpoint does not reveal which
      // usernames exist. Without a username, the browser offers discoverable passkeys.
      const user = username ? await store.getUserByUsername(username) : undefined;
      const allowCredentials = user
        ? (await store.listPasskeys(user.id)).map((p) => ({ id: p.id, transports: p.transports }))
        : [];
      const options = await generateAuthenticationOptions({
        rpID: config.rpId,
        allowCredentials,
        userVerification: 'preferred',
        timeout: config.challengeTtlMs,
      });
      const flowId = randomUUID();
      await store.putChallenge(flowId, {
        challenge: options.challenge,
        purpose: 'authentication',
        username,
        userId: user?.id,
        expiresAt: now() + config.challengeTtlMs,
      });
      res.json({ flowId, options });
    }),
  );

  router.post(
    '/login/verify',
    asyncHandler(async (req, res) => {
      const { flowId, response } = loginVerifyBody.parse(req.body);
      const pending = await store.takeChallenge(flowId);
      if (!pending || pending.purpose !== 'authentication') {
        throw new AppError(400, 'invalid_flow', 'Sign-in flow expired or already used');
      }
      const passkey = await store.getPasskey(response.id);
      if (!passkey) throw authFailed();
      // A username-bound flow only accepts that user's passkeys.
      if (pending.username && pending.userId !== passkey.userId) throw authFailed();
      const user = await store.getUserById(passkey.userId);
      if (!user) throw authFailed();
      // For discoverable sign-in, the authenticator's user handle must match the account.
      if (response.response.userHandle && response.response.userHandle !== user.webauthnUserId) throw authFailed();

      let verification;
      try {
        verification = await verifyAuthenticationResponse({
          response: response as AuthenticationResponseJSON,
          expectedChallenge: pending.challenge,
          expectedOrigin: config.origin,
          expectedRPID: config.rpId,
          credential: {
            id: passkey.id,
            publicKey: new Uint8Array(passkey.publicKey),
            counter: passkey.counter,
            transports: passkey.transports,
          },
          requireUserVerification: false,
        });
      } catch {
        // Covers bad signatures, wrong origin/RP ID, and a signature counter that went
        // backwards (a sign of a cloned authenticator).
        throw authFailed();
      }
      if (!verification.verified) throw authFailed();
      await store.updatePasskeyUsage(passkey.id, verification.authenticationInfo.newCounter, now());
      res.json(await startSession(deps, res, user));
    }),
  );

  // ---- Session -------------------------------------------------------------------
  router.post(
    '/refresh',
    asyncHandler(async (req, res) => {
      const token = req.cookies?.[REFRESH_COOKIE];
      if (typeof token !== 'string' || !token) {
        throw new AppError(401, 'missing_refresh_token', 'No refresh token cookie');
      }
      try {
        const { userId, refreshToken } = await tokens.rotateRefreshToken(token);
        const user = await store.getUserById(userId);
        if (!user) throw new AppError(401, 'invalid_refresh_token', 'Refresh token is invalid or expired');
        res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions(config));
        res.json({
          accessToken: await tokens.issueAccessToken(user.id),
          tokenType: 'Bearer',
          expiresIn: config.accessTokenTtlSeconds,
          user: { id: user.id, username: user.username },
        });
      } catch (err) {
        res.clearCookie(REFRESH_COOKIE, { ...refreshCookieOptions(config), maxAge: undefined });
        throw err;
      }
    }),
  );

  router.post(
    '/logout',
    asyncHandler(async (req, res) => {
      const token = req.cookies?.[REFRESH_COOKIE];
      if (typeof token === 'string' && token) await tokens.revokeRefreshToken(token);
      res.clearCookie(REFRESH_COOKIE, { ...refreshCookieOptions(config), maxAge: undefined });
      res.status(204).end();
    }),
  );

  return router;
}
