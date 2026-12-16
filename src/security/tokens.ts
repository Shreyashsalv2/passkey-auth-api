import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { SignJWT, exportJWK, generateKeyPair, importJWK, jwtVerify, type CryptoKey, type JWK } from 'jose';
import type { Config } from '../config.js';
import { AppError } from '../errors.js';
import type { Store } from '../store/types.js';

const ALG = 'ES256';

export interface KeyMaterial {
  privateKey: CryptoKey;
  publicJwk: JWK;
  kid: string;
}

/**
 * Loads the ES256 signing key from SIGNING_JWK (a private JWK as JSON) or, if it is
 * not set, generates a fresh key pair for this process. A generated key means tokens
 * stop being valid after a restart, which matches the in-memory store's lifetime.
 */
export async function loadKeys(env: NodeJS.ProcessEnv = process.env): Promise<KeyMaterial> {
  if (env.SIGNING_JWK) {
    const jwk = JSON.parse(env.SIGNING_JWK) as JWK;
    const privateKey = (await importJWK(jwk, ALG)) as CryptoKey;
    const { d: _d, ...publicJwk } = jwk;
    const kid = jwk.kid ?? 'env-key';
    return { privateKey, publicJwk: { ...publicJwk, kid, alg: ALG, use: 'sig' }, kid };
  }
  const { privateKey, publicKey } = await generateKeyPair(ALG, { extractable: true });
  const kid = randomUUID();
  const publicJwk = { ...(await exportJWK(publicKey)), kid, alg: ALG, use: 'sig' };
  return { privateKey, publicJwk, kid };
}

export function sha256(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}

export class TokenService {
  private publicKey?: CryptoKey;

  constructor(
    private readonly config: Config,
    private readonly keys: KeyMaterial,
    private readonly store: Store,
    private readonly now: () => number = Date.now,
  ) {}

  /** Short-lived ES256 access token. Carries only the user id; no profile data. */
  async issueAccessToken(userId: string): Promise<string> {
    const iat = Math.floor(this.now() / 1000);
    return new SignJWT({})
      .setProtectedHeader({ alg: ALG, kid: this.keys.kid, typ: 'at+jwt' })
      .setSubject(userId)
      .setIssuer(this.config.issuer)
      .setAudience(this.config.audience)
      .setIssuedAt(iat)
      .setExpirationTime(iat + this.config.accessTokenTtlSeconds)
      .setJti(randomUUID())
      .sign(this.keys.privateKey);
  }

  /** Verifies signature, algorithm, issuer, audience, type and expiry. Returns the user id. */
  async verifyAccessToken(token: string): Promise<string> {
    this.publicKey ??= (await importJWK(this.keys.publicJwk, ALG)) as CryptoKey;
    try {
      const { payload } = await jwtVerify(token, this.publicKey, {
        algorithms: [ALG],
        issuer: this.config.issuer,
        audience: this.config.audience,
        typ: 'at+jwt',
        currentDate: new Date(this.now()),
      });
      if (!payload.sub) throw new Error('missing sub');
      return payload.sub;
    } catch {
      throw new AppError(401, 'invalid_token', 'Access token is invalid or expired');
    }
  }

  /** Opaque random refresh token. Only its SHA-256 hash is stored. */
  async issueRefreshToken(userId: string, familyId: string = randomUUID()): Promise<string> {
    const token = randomBytes(32).toString('base64url');
    await this.store.putRefreshToken({
      tokenHash: sha256(token),
      userId,
      familyId,
      expiresAt: this.now() + this.config.refreshTokenTtlSeconds * 1000,
    });
    return token;
  }

  /**
   * Rotates a refresh token: the presented token is marked used and a new one in the
   * same family is returned. If a token that was already used is presented again, it
   * has probably been stolen, so the whole family is revoked and both the attacker and
   * the real user must sign in again.
   */
  async rotateRefreshToken(token: string): Promise<{ userId: string; refreshToken: string }> {
    const record = await this.store.getRefreshToken(sha256(token));
    const now = this.now();
    if (!record || record.revokedAt || record.expiresAt <= now) {
      throw new AppError(401, 'invalid_refresh_token', 'Refresh token is invalid or expired');
    }
    if (record.usedAt) {
      await this.store.revokeRefreshFamily(record.familyId, now);
      throw new AppError(401, 'refresh_token_reused', 'Refresh token was already used; session revoked');
    }
    await this.store.markRefreshTokenUsed(record.tokenHash, now);
    const refreshToken = await this.issueRefreshToken(record.userId, record.familyId);
    return { userId: record.userId, refreshToken };
  }

  async revokeRefreshToken(token: string): Promise<void> {
    const record = await this.store.getRefreshToken(sha256(token));
    if (record) await this.store.revokeRefreshFamily(record.familyId, this.now());
  }
}
